"""GET /serviceValidate 的 HTTP 契约（§3.4，CAS 风格：失败也返回 HTTP 200）。"""
from __future__ import annotations

import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from idp.protocol import service as protocol
from sso_common import config
from sso_common.models import AppSession, ServiceTicket, TgcSession, User, utcnow

A, B = config.APP_A_BASE, config.APP_B_BASE
SID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _issue(db: Session, tgc: TgcSession, user: User, service: str = A) -> str:
    return protocol.issue_service_ticket(
        db, tgc_session_id=tgc.id, user_id=user.id, service=service
    )


def _validate(client: TestClient, service: str | None, ticket: str | None):
    params: dict[str, str] = {}
    if service is not None:
        params["service"] = service
    if ticket is not None:
        params["ticket"] = ticket
    return client.get("/serviceValidate", params=params)


def test_success_returns_user_and_sid(
    client: TestClient, db: Session, user: User, tgc: TgcSession
) -> None:
    """成功返回五个公开用户字段与新登记的 sid，并落库 app_sessions。"""
    raw = _issue(db, tgc, user)
    res = _validate(client, A, raw)

    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True
    assert body["user"] == {
        "id": user.id,
        "username": "tester",
        "email": "tester@example.org",
        "display_name": "tester",
        "role": "user",
    }
    assert SID_PATTERN.fullmatch(body["sid"])
    assert "password_hash" not in res.text and "not-used-by-protocol-tests" not in res.text
    assert raw not in res.text

    db.expire_all()
    session = db.scalars(select(AppSession)).one()
    assert (session.sid, session.service, session.user_id, session.tgc_session_id) == (
        body["sid"],
        A,
        user.id,
        tgc.id,
    )
    assert session.revoked is False


def test_service_trailing_slash(
    client: TestClient, db: Session, user: User, tgc: TgcSession
) -> None:
    """带尾斜杠的 service 先规范化再校验并落库。"""
    raw = _issue(db, tgc, user)
    res = _validate(client, A + "/", raw)
    assert res.json()["ok"] is True
    db.expire_all()
    assert db.scalars(select(AppSession)).one().service == A


def test_replay_returns_ticket_consumed(
    client: TestClient, db: Session, user: User, tgc: TgcSession
) -> None:
    """同一 ST 第二次校验返回 TICKET_CONSUMED，且不重复登记局部会话。"""
    raw = _issue(db, tgc, user)
    assert _validate(client, A, raw).json()["ok"] is True

    res = _validate(client, A, raw)
    assert res.status_code == 200
    assert res.json() == {"ok": False, "error": "TICKET_CONSUMED"}
    db.expire_all()
    assert len(db.scalars(select(AppSession)).all()) == 1


def test_expired_returns_ticket_expired(
    client: TestClient, db: Session, user: User, tgc: TgcSession
) -> None:
    """超过 60 秒的 ST 返回 TICKET_EXPIRED，不建立局部会话。"""
    raw = _issue(db, tgc, user)
    db.execute(update(ServiceTicket).values(expires_at=utcnow() - timedelta(seconds=1)))
    db.commit()

    res = _validate(client, A, raw)
    assert res.status_code == 200
    assert res.json() == {"ok": False, "error": "TICKET_EXPIRED"}
    db.expire_all()
    assert db.scalars(select(AppSession)).all() == []


def test_service_mismatch(client: TestClient, db: Session, user: User, tgc: TgcSession) -> None:
    """应用 A 的 ST 到应用 B 校验返回 SERVICE_MISMATCH，且票据被作废。"""
    raw = _issue(db, tgc, user, service=A)

    res = _validate(client, B, raw)
    assert res.status_code == 200
    assert res.json() == {"ok": False, "error": "SERVICE_MISMATCH"}
    db.expire_all()
    assert db.scalars(select(AppSession)).all() == []
    assert _validate(client, A, raw).json() == {"ok": False, "error": "TICKET_CONSUMED"}


@pytest.mark.parametrize("bad", ["http://evil.test", "//evil.test", A + "/../x", "", None])
def test_invalid_service(
    client: TestClient, db: Session, user: User, tgc: TgcSession, bad: str | None
) -> None:
    """非白名单 service 返回 INVALID_SERVICE，且不会消耗合法票据。"""
    raw = _issue(db, tgc, user)

    res = _validate(client, bad, raw)
    assert res.status_code == 200
    assert res.json() == {"ok": False, "error": "INVALID_SERVICE"}
    db.expire_all()
    assert db.scalars(select(AppSession)).all() == []
    assert _validate(client, A, raw).json()["ok"] is True


@pytest.mark.parametrize("ticket", ["", "ST-forged", "ST-" + "A" * 43, None])
def test_invalid_ticket(client: TestClient, ticket: str | None) -> None:
    """缺失、伪造或不存在的票据返回 INVALID_TICKET。"""
    res = _validate(client, A, ticket)
    assert res.status_code == 200
    assert res.json() == {"ok": False, "error": "INVALID_TICKET"}
