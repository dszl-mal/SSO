"""服务票据（ST）的签发与一次性校验（M3，§3.6 冻结契约）。

- 原始票据形如 ``ST-<token>``，数据库只保存其 SHA-256（``ticket_hash``）；
- 票据绑定具体 service、60 秒过期、一次性；
- 校验时先用一条带条件的 UPDATE 原子地“取出并作废”，再依次判定
  service 合法性 → 票据存在 → 未过期 → service 一致。
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import NoReturn
from urllib.parse import urlparse

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from sso_common import config
from sso_common.audit import write_audit
from sso_common.errors import TicketError
from sso_common.models import ServiceTicket, User, utcnow
from sso_common.security import gen_token, sha256_hex

logger = logging.getLogger("idp.protocol")


@dataclass
class ValidatedTicket:
    """校验通过的票据内容：只含身份指针与绑定信息，不含原始票据。"""

    user_id: int
    username: str
    tgc_session_id: int
    service: str


def normalize_service(service: str | None) -> str:
    """去除首尾空白与末尾斜杠后对白名单做精确匹配，返回规范化的 service。

    非 http(s) 地址、无法解析的地址或不在 ``SERVICE_WHITELIST`` 中时抛
    ``TicketError("INVALID_SERVICE")``。
    """
    if not isinstance(service, str):
        raise TicketError("INVALID_SERVICE")
    candidate = service.strip().rstrip("/")
    if not candidate:
        raise TicketError("INVALID_SERVICE")
    try:
        parsed = urlparse(candidate)
    except ValueError:
        # 如 "http://[invalid"：畸形地址一律视为非法 service。
        raise TicketError("INVALID_SERVICE") from None
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise TicketError("INVALID_SERVICE")
    if candidate not in config.SERVICE_WHITELIST:
        raise TicketError("INVALID_SERVICE")
    return candidate


def is_service_allowed(service: str | None) -> bool:
    """service 是否通过规范化与白名单校验。"""
    try:
        normalize_service(service)
    except TicketError:
        return False
    return True


def issue_service_ticket(
    db: Session, *, tgc_session_id: int, user_id: int, service: str
) -> str:
    """为指定全局会话签发绑定 service 的一次性 ST，返回原始票据。

    - 返回 ``ST-<token>``，数据库只存 ``sha256_hex(原始票据)``；
    - ``expires_at = issued_at + ST_TTL``（60 秒）；
    - service 先规范化，非法抛 ``TicketError("INVALID_SERVICE")``；
    - 不写审计：``TICKET_ISSUED`` 由调用方（/login 编排层）按 §3.4 记录。
    """
    normalized = normalize_service(service)
    raw_ticket = f"ST-{gen_token()}"
    ticket_hash = sha256_hex(raw_ticket)
    now = utcnow()
    db.add(
        ServiceTicket(
            ticket_hash=ticket_hash,
            tgc_session_id=tgc_session_id,
            user_id=user_id,
            service=normalized,
            issued_at=now,
            expires_at=now + timedelta(seconds=config.ST_TTL),
            consumed_at=None,
            consumed_ip=None,
        )
    )
    db.commit()
    logger.info(
        "签发 ST（hash=%s…, tgc_session_id=%s, service=%s）",
        ticket_hash[:8],
        tgc_session_id,
        normalized,
    )
    return raw_ticket


def _reject(
    db: Session,
    code: str,
    ip: str,
    *,
    service: str | None = None,
    user_id: int | None = None,
    username: str | None = None,
    detail: str | None = None,
) -> NoReturn:
    """写 ``TICKET_REJECTED`` 审计（一并提交已执行的作废更新）后抛 TicketError。"""
    write_audit(
        db,
        "TICKET_REJECTED",
        result="failure",
        user_id=user_id,
        username=username,
        service=service,
        ip=ip,
        detail=detail or code,
    )
    logger.warning("票据校验失败 code=%s service=%s user_id=%s", code, service, user_id)
    raise TicketError(code)


def validate_service_ticket(
    db: Session, *, ticket: str, service: str, ip: str
) -> ValidatedTicket:
    """原子地取出并作废票据，校验通过返回 ``ValidatedTicket``。

    判定顺序：service 合法性 → 票据存在 → 未过期 → service 绑定一致。
    任何一步失败都写 ``TICKET_REJECTED`` 审计并抛对应 ``TicketError``
    （INVALID_SERVICE / INVALID_TICKET / TICKET_EXPIRED / TICKET_CONSUMED /
    SERVICE_MISMATCH）；成功写 ``TICKET_VALIDATED`` 审计。
    """
    # 1. service 合法性（先于任何票据操作；非法 service 不消耗票据）。
    try:
        normalized = normalize_service(service)
    except TicketError:
        # 非法地址可能夹带查询串、凭据等敏感信息，审计中不保留原文。
        _reject(db, "INVALID_SERVICE", ip, detail="INVALID_SERVICE")

    def reject(
        code: str,
        *,
        detail: str | None = None,
        record: ServiceTicket | None = None,
        username: str | None = None,
    ) -> NoReturn:
        _reject(
            db,
            code,
            ip,
            service=normalized,
            user_id=record.user_id if record is not None else None,
            username=username,
            detail=detail or code,
        )

    if not isinstance(ticket, str) or not ticket:
        reject("INVALID_TICKET")

    ticket_hash = sha256_hex(ticket)
    now = utcnow()

    # 2. 先“取出并作废”：只有 consumed_at 仍为空的票据能被抢占，
    #    并发兑换同一票据时只有一个请求的 rowcount 为 1。
    claimed = (
        db.execute(
            update(ServiceTicket)
            .where(
                ServiceTicket.ticket_hash == ticket_hash,
                ServiceTicket.consumed_at.is_(None),
            )
            .values(consumed_at=now, consumed_ip=(ip or "")[:64] or None)
            .execution_options(synchronize_session=False)
        ).rowcount
        == 1
    )

    row = db.execute(
        select(ServiceTicket, User.username)
        .join(User, User.id == ServiceTicket.user_id)
        .where(ServiceTicket.ticket_hash == ticket_hash)
    ).first()

    # 3. 票据存在。
    if row is None:
        reject("INVALID_TICKET")
    record, username = row

    # 4. 未被其他请求抢先兑换 / 此前已兑换。
    if not claimed:
        reject("TICKET_CONSUMED", record=record, username=username)

    # 5. 未过期（过期票据同样已被作废，无法再次使用）。
    if record.expires_at <= now:
        reject("TICKET_EXPIRED", record=record, username=username)

    # 6. 绑定的 service 与本次校验的 service 一致。
    if record.service != normalized:
        reject(
            "SERVICE_MISMATCH",
            detail=f"SERVICE_MISMATCH bound_service={record.service}",
            record=record,
            username=username,
        )

    write_audit(
        db,
        "TICKET_VALIDATED",
        result="success",
        user_id=record.user_id,
        username=username,
        service=normalized,
        ip=ip,
        detail=f"tgc_session_id={record.tgc_session_id}",
    )
    return ValidatedTicket(
        user_id=record.user_id,
        username=username,
        tgc_session_id=record.tgc_session_id,
        service=normalized,
    )
