"""M3 票据服务：service 白名单、ST 签发、一次性校验与审计。"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from idp.protocol import service as protocol
from sso_common import config
from sso_common.errors import TicketError
from sso_common.models import AuditLog, ServiceTicket, TgcSession, User, utcnow
from sso_common.security import sha256_hex

A, B = config.APP_A_BASE, config.APP_B_BASE
IP = "192.0.2.7"


def _issue(db: Session, tgc: TgcSession, user: User, service: str = A) -> str:
    return protocol.issue_service_ticket(
        db, tgc_session_id=tgc.id, user_id=user.id, service=service
    )


def _error(db: Session, ticket: str, service: str = A) -> TicketError:
    with pytest.raises(TicketError) as err:
        protocol.validate_service_ticket(db, ticket=ticket, service=service, ip=IP)
    return err.value


def _dump(db: Session) -> str:
    return "\n".join(db.connection().connection.driver_connection.iterdump())


# ---------------------------------------------------------------------------
# service 规范化与白名单
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (A, A),
        (A + "/", A),
        (A + "//", A),
        ("  " + A + "/  ", A),
        (B, B),
        (B + "/", B),
    ],
)
def test_normalize_service_accepts_whitelist(raw: str, expected: str) -> None:
    """白名单内地址去空白与尾斜杠后精确匹配。"""
    assert protocol.normalize_service(raw) == expected
    assert protocol.is_service_allowed(raw) is True


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "   ",
        "/",
        "http://evil.test",
        "https://evil.test",
        "//evil.test",
        A + "/../x",
        A + "/extra",
        A + "?x=1",
        A + "#fragment",
        A + ".evil.test",
        "http://app1.test:80010",
        "http://evil.test@" + A.removeprefix("http://"),
        "HTTP://app1.test:8001",
        "ftp://app1.test:8001",
        "javascript:alert(1)",
        "app1.test:8001",
        "http://[invalid",
    ],
)
def test_normalize_service_rejects(raw: str | None) -> None:
    """非 http(s)、畸形或不在白名单内的地址一律 INVALID_SERVICE。"""
    with pytest.raises(TicketError) as err:
        protocol.normalize_service(raw)
    assert err.value.code == "INVALID_SERVICE"
    assert protocol.is_service_allowed(raw) is False


# ---------------------------------------------------------------------------
# 签发
# ---------------------------------------------------------------------------


def test_issue_stores_only_hash(db: Session, user: User, tgc: TgcSession) -> None:
    """ST 形如 ST-<token>，DB 只存 64 位 SHA-256 十六进制，60 秒过期。"""
    before = utcnow()
    raw = _issue(db, tgc, user)
    after = utcnow()

    assert raw.startswith("ST-") and len(raw) > 20
    record = db.scalars(select(ServiceTicket)).one()
    assert record.ticket_hash == sha256_hex(raw)
    assert re.fullmatch(r"[0-9a-f]{64}", record.ticket_hash)
    assert (record.tgc_session_id, record.user_id, record.service) == (tgc.id, user.id, A)
    assert record.expires_at - record.issued_at == timedelta(seconds=config.ST_TTL)
    assert before + timedelta(seconds=config.ST_TTL) <= record.expires_at
    assert record.expires_at <= after + timedelta(seconds=config.ST_TTL)
    assert record.consumed_at is None and record.consumed_ip is None
    assert raw not in _dump(db)


def test_issue_normalizes_service(db: Session, user: User, tgc: TgcSession) -> None:
    """签发时落库的是规范化后的 service。"""
    _issue(db, tgc, user, service=A + "/")
    assert db.scalars(select(ServiceTicket)).one().service == A


@pytest.mark.parametrize("service", ["http://evil.test", "//evil.test", A + "/../x", ""])
def test_issue_rejects_invalid_service(
    db: Session, user: User, tgc: TgcSession, service: str
) -> None:
    """非法 service 不产生任何票据。"""
    with pytest.raises(TicketError) as err:
        _issue(db, tgc, user, service=service)
    assert err.value.code == "INVALID_SERVICE"
    assert db.scalars(select(ServiceTicket)).all() == []


# ---------------------------------------------------------------------------
# 一次性校验
# ---------------------------------------------------------------------------


def test_validate_success(db: Session, user: User, tgc: TgcSession) -> None:
    """首次校验成功：返回 ValidatedTicket、写入 consumed_at/consumed_ip 与成功审计。"""
    raw = _issue(db, tgc, user)
    result = protocol.validate_service_ticket(db, ticket=raw, service=A + "/", ip=IP)

    assert result == protocol.ValidatedTicket(
        user_id=user.id, username="tester", tgc_session_id=tgc.id, service=A
    )
    record = db.scalars(select(ServiceTicket)).one()
    db.refresh(record)
    assert record.consumed_at is not None and record.consumed_ip == IP
    log = db.scalars(select(AuditLog)).one()
    assert (log.event_type, log.result, log.user_id, log.username, log.service, log.ip) == (
        "TICKET_VALIDATED",
        "success",
        user.id,
        "tester",
        A,
        IP,
    )
    assert raw not in (log.detail or "")


def test_second_validation_is_consumed(db: Session, user: User, tgc: TgcSession) -> None:
    """同一 ST 第二次校验返回 TICKET_CONSUMED，并留下失败审计。"""
    raw = _issue(db, tgc, user)
    protocol.validate_service_ticket(db, ticket=raw, service=A, ip=IP)

    err = _error(db, raw)
    assert err.code == "TICKET_CONSUMED" and err.http_status == 400
    rejected = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "TICKET_REJECTED")
    ).one()
    assert (
        rejected.result,
        rejected.detail,
        rejected.user_id,
        rejected.username,
        rejected.service,
        rejected.ip,
    ) == ("failure", "TICKET_CONSUMED", user.id, "tester", A, IP)
    assert raw not in _dump(db)


def test_expired_ticket(
    db: Session, user: User, tgc: TgcSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """未超过 60 秒有效；恰好到期即 TICKET_EXPIRED，且过期票据同样被作废。"""
    start = utcnow().replace(microsecond=0)
    monkeypatch.setattr(protocol, "utcnow", lambda: start)
    raw_in_time = _issue(db, tgc, user)
    raw_expired = _issue(db, tgc, user)

    in_time = start + timedelta(seconds=config.ST_TTL - 1)
    monkeypatch.setattr(protocol, "utcnow", lambda: in_time)
    validated = protocol.validate_service_ticket(db, ticket=raw_in_time, service=A, ip=IP)
    assert validated.user_id == user.id

    monkeypatch.setattr(protocol, "utcnow", lambda: start + timedelta(seconds=config.ST_TTL))
    err = _error(db, raw_expired)
    assert err.code == "TICKET_EXPIRED"
    record = db.scalars(
        select(ServiceTicket).where(ServiceTicket.ticket_hash == sha256_hex(raw_expired))
    ).one()
    db.refresh(record)
    assert record.consumed_at is not None
    rejected = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "TICKET_REJECTED")
    ).one()
    assert (rejected.result, rejected.detail, rejected.username, rejected.service) == (
        "failure",
        "TICKET_EXPIRED",
        "tester",
        A,
    )
    # 过期票据已被作废，再次提交只能得到 TICKET_CONSUMED。
    monkeypatch.setattr(protocol, "utcnow", lambda: start + timedelta(seconds=config.ST_TTL + 1))
    assert _error(db, raw_expired).code == "TICKET_CONSUMED"


def test_service_mismatch_consumes_ticket(db: Session, user: User, tgc: TgcSession) -> None:
    """应用 A 的 ST 拿到应用 B 校验返回 SERVICE_MISMATCH，且票据被烧毁。"""
    raw = _issue(db, tgc, user, service=A)

    err = _error(db, raw, service=B)
    assert err.code == "SERVICE_MISMATCH"
    record = db.scalars(select(ServiceTicket)).one()
    db.refresh(record)
    assert record.consumed_at is not None and record.consumed_ip == IP
    rejected = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "TICKET_REJECTED")
    ).one()
    assert (rejected.result, rejected.service, rejected.user_id, rejected.username) == (
        "failure",
        B,
        user.id,
        "tester",
    )
    assert rejected.detail == "SERVICE_MISMATCH bound_service=" + A
    assert _error(db, raw, service=A).code == "TICKET_CONSUMED"


@pytest.mark.parametrize("ticket", ["", "ST-unknown", "not-a-ticket", "ST-" + "x" * 100])
def test_unknown_ticket(db: Session, ticket: str) -> None:
    """不存在或格式不符的票据返回 INVALID_TICKET。"""
    err = _error(db, ticket)
    assert err.code == "INVALID_TICKET"
    log = db.scalars(select(AuditLog)).one()
    assert (log.event_type, log.result, log.detail, log.user_id, log.service) == (
        "TICKET_REJECTED",
        "failure",
        "INVALID_TICKET",
        None,
        A,
    )


@pytest.mark.parametrize("bad", ["http://evil.test", "//evil.test", A + "/../x"])
def test_invalid_service_does_not_burn_ticket(
    db: Session, user: User, tgc: TgcSession, bad: str
) -> None:
    """非法 service 在任何票据操作之前被拒，合法票据仍可正常兑换。"""
    raw = _issue(db, tgc, user)

    err = _error(db, raw, service=bad)
    assert err.code == "INVALID_SERVICE"
    record = db.scalars(select(ServiceTicket)).one()
    db.refresh(record)
    assert record.consumed_at is None
    log = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "TICKET_REJECTED")
    ).one()
    assert (log.result, log.detail, log.service) == ("failure", "INVALID_SERVICE", None)
    assert bad not in (log.detail or "") and bad not in (log.service or "")
    assert protocol.validate_service_ticket(db, ticket=raw, service=A, ip=IP).service == A


def test_concurrent_validation(
    sessions: sessionmaker[Session], db: Session, user: User, tgc: TgcSession
) -> None:
    """多个独立请求同时兑换同一 ST：只有一个成功，其余 TICKET_CONSUMED。"""
    raw = _issue(db, tgc, user)

    def attempt(_: int) -> str:
        with sessions() as session:
            try:
                result = protocol.validate_service_ticket(session, ticket=raw, service=A, ip=IP)
                return f"ok:{result.user_id}"
            except TicketError as exc:
                return exc.code

    with ThreadPoolExecutor(max_workers=4) as workers:
        outcomes = list(workers.map(attempt, range(4)))

    db.expire_all()
    assert outcomes.count(f"ok:{user.id}") == 1
    assert outcomes.count("TICKET_CONSUMED") == 3
    validated = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "TICKET_VALIDATED")
    ).all()
    rejected = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "TICKET_REJECTED")
    ).all()
    assert len(validated) == 1 and len(rejected) == 3
    assert db.scalars(select(ServiceTicket)).one().consumed_ip == IP
