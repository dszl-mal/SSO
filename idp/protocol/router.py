"""IdP 协议路由：``GET /serviceValidate``（应用服务器 → IdP 的 back-channel）。

按 §3.4：所有失败都以 HTTP 200 + ``{"ok": false, "error": "<CODE>"}`` 返回
（CAS 风格）；成功后调用 M4 的 ``register_app_session`` 登记局部会话并返回 sid。
"""
from __future__ import annotations

import logging
from importlib import import_module
from types import ModuleType

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from idp.protocol.service import validate_service_ticket
from sso_common.db import get_db
from sso_common.errors import TicketError
from sso_common.stubs import auth_stub, session_stub

logger = logging.getLogger("idp.protocol")

router = APIRouter()


def _load(name: str, stub: ModuleType) -> ModuleType:
    """优先加载真实模块；仅当目标模块本身尚未交付时回退到桩。"""
    try:
        return import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name not in (name, name.rpartition(".")[0]):
            raise
        logger.info("%s 未就绪，使用 %s", name, stub.__name__)
        return stub


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.get("/serviceValidate")
def service_validate(
    request: Request,
    service: str | None = None,
    ticket: str | None = None,
    db: Session = Depends(get_db),
) -> JSONResponse:
    """back-channel 票据校验：先作废票据，再返回用户信息与新登记的 sid。

    成功：``200 {"ok": true, "user": {...5 个公开字段...}, "sid": "<原始 sid>"}``；
    失败：``200 {"ok": false, "error": INVALID_SERVICE | INVALID_TICKET |
    TICKET_EXPIRED | TICKET_CONSUMED | SERVICE_MISMATCH}``。
    """
    ip = _client_ip(request)
    try:
        validated = validate_service_ticket(
            db,
            ticket=ticket or "",
            service=service or "",
            ip=ip,
        )
    except TicketError as exc:
        return JSONResponse({"ok": False, "error": exc.code}, status_code=200)

    sessions = _load("idp.session.service", session_stub)
    auth = _load("idp.auth.service", auth_stub)
    try:
        sid = sessions.register_app_session(
            db,
            tgc_session_id=validated.tgc_session_id,
            user_id=validated.user_id,
            service=validated.service,
            ip=ip,
        )
    except Exception:
        logger.exception("登记应用局部会话失败 user_id=%s", validated.user_id)
        raise
    # 真实 M4 仅 flush 不提交，须由本入口提交局部会话。
    db.commit()

    user = auth.get_user(db, validated.user_id)
    if user is None:
        # 票据外键保证用户存在；仅作防御性处理，按票据无效返回。
        logger.error("票据对应的用户不存在 user_id=%s", validated.user_id)
        return JSONResponse({"ok": False, "error": "INVALID_TICKET"}, status_code=200)

    return JSONResponse(
        {"ok": True, "user": auth.to_public_dict(user), "sid": sid},
        status_code=200,
    )
