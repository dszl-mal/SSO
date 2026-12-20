"""IdP 会话路由。"""
from types import ModuleType
from typing import Annotated, NamedTuple
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from sso_common import config
from sso_common.audit import write_audit
from sso_common.db import get_db
from sso_common.devkit import render
from sso_common.errors import AuthError, CSRFError, SessionError, TicketError
from sso_common.models import AppSession, TgcSession
from sso_common.security import sha256_hex
from . import notify, service as sessions

router = APIRouter()
DB = Annotated[Session, Depends(get_db)]


class _Modules(NamedTuple):
    auth: ModuleType
    protocol: ModuleType
    csrf: ModuleType


def _modules() -> _Modules:
    from idp.auth import service
    from idp.protocol import csrf, service as protocol
    return _Modules(service, protocol, csrf)


Modules = Annotated[_Modules, Depends(_modules)]


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _current(request: Request, db: Session) -> TgcSession | None:
    return sessions.resolve_tgc(db, request.cookies.get(config.TGC_COOKIE))


def _page(request: Request, mods: _Modules, template: str, context: dict,
          status: int = 200) -> Response:
    cookies = Response()
    context["csrf_token"] = mods.csrf.issue_csrf(request, cookies)
    response = render(request, template, context, status_code=status)
    for value in cookies.headers.getlist("set-cookie"):
        response.headers.append("set-cookie", value)
    return response


def _login_page(request: Request, mods: _Modules, service: str, status: int = 200,
                error: str | None = None, username: str = "") -> Response:
    link = "/register" + ("?" + urlencode({"service": service}) if service else "")
    return _page(request, mods, "login.html", dict(service=service, error=error,
                 username=username, register_url=link), status)


def _invalid(request: Request, db: Session, exc: TicketError) -> Response:
    write_audit(db, "SERVICE_REJECTED", result="failure", ip=_ip(request))
    db.commit()
    return render(request, "error.html", dict(code=exc.code, message=exc.message,
                  back_url="/login"), status_code=400)


def _redirect(db: Session, mods: _Modules, row: TgcSession, service: str) -> Response:
    target = "/portal"
    if service:
        ticket = mods.protocol.issue_service_ticket(
            db, tgc_session_id=row.id, user_id=row.user_id, service=service)
        target = sessions.build_callback_url(service, ticket)
        write_audit(db, "TICKET_ISSUED", user_id=row.user_id, service=service, result="success")
    db.commit()
    return RedirectResponse(target, 302)


@router.get("/login")
def login(request: Request, db: DB, mods: Modules, service: str | None = None,
          renew: str = "") -> Response:
    """校验服务，返回登录页或免登跳转，非法服务返回 INVALID_SERVICE。"""
    try:
        target = mods.protocol.normalize_service(service) if service is not None else ""
    except TicketError as exc:
        return _invalid(request, db, exc)
    if renew != "true" and (row := _current(request, db)):
        return _redirect(db, mods, row, target)
    return _login_page(request, mods, target)


@router.post("/login")
def submit_login(request: Request, db: DB, mods: Modules, username: str = Form(""),
                 password: str = Form(""), service: str = Form(""),
                 csrf_token: str | None = Form(None)) -> Response:
    """校验表单并建立会话，返回跳转或 CSRF、服务、认证错误页面。"""
    try:
        mods.csrf.enforce_csrf(request, csrf_token)
    except CSRFError:
        return _login_page(request, mods, "", 403, "CSRF 校验失败，请刷新页面重试", username)
    try:
        target = mods.protocol.normalize_service(service) if service else ""
    except TicketError as exc:
        return _invalid(request, db, exc)
    if not username or not password:
        return _login_page(request, mods, target, 401, "请输入用户名和密码", username)
    try:
        user = mods.auth.authenticate(db, username=username, password=password, ip=_ip(request))
    except AuthError as exc:
        db.commit()  # 保留 M2 的失败次数与审计。
        return _login_page(request, mods, target, 401, exc.message, username)
    raw, row = sessions.create_tgc_session(db, user_id=user.id, ip=_ip(request),
                                          user_agent=request.headers.get("user-agent", ""))
    response = _redirect(db, mods, row, target)
    response.set_cookie(config.TGC_COOKIE, raw, max_age=config.TGC_TTL,
                        path="/", httponly=True, samesite="lax")
    return response


def _broadcast(db: Session, sids: list[str], user_id: int, ip: str) -> None:
    pending = db.execute(select(AppSession.service, AppSession.sid)
                         .where(AppSession.sid.in_(sids))).all() if sids else []
    db.commit()
    for service, sid in pending:
        ok = notify.send_logout_notify(service, sid)
        write_audit(db, "LOGOUT_NOTIFY_SENT" if ok else "LOGOUT_NOTIFY_FAILED",
                    result="success" if ok else "failure", user_id=user_id,
                    ip=ip, service=service, detail=sha256_hex(sid)[:8])
        db.commit()


@router.get("/logout")
def logout(request: Request, db: DB, mods: Modules, service: str | None = None) -> Response:
    """按 Cookie 登出并广播，非法或缺省目标回到完成页，无业务错误码。"""
    target = "/logout/done"
    if service and mods.protocol.is_service_allowed(service):
        target = mods.protocol.normalize_service(service)
    # 已空闲过期的 Cookie 也可以用于清理关联局部会话，不据此授权。
    raw = request.cookies.get(config.TGC_COOKIE)
    if raw:
        row = db.scalar(select(TgcSession).where(TgcSession.tgc_hash == sha256_hex(raw)))
        if row:
            sids = sessions.logout(db, tgc_session_id=row.id, ip=_ip(request))
            _broadcast(db, sids, row.user_id, _ip(request))
    response = RedirectResponse(target, 302)
    response.delete_cookie(config.TGC_COOKIE, path="/", httponly=True, samesite="lax")
    return response


@router.get("/logout/done")
def logout_done(request: Request) -> Response:
    """向请求方返回登出完成页，无业务错误码。"""
    return render(request, "logout_done.html", dict(apps=config.APPS, login_url="/login"))


def _identity(request: Request, db: Session, mods: _Modules) -> tuple[dict, int] | None:
    row = _current(request, db)
    if row and (user := mods.auth.get_user(db, row.user_id)):
        result = mods.auth.to_public_dict(user), row.id
        db.commit()
        return result
    return None


@router.get("/portal")
def portal(request: Request, db: DB, mods: Modules, msg: str | None = None) -> Response:
    """按 Cookie 返回本人门户和改密提示，未登录跳转登录页。"""
    identity = _identity(request, db, mods)
    if not identity:
        return RedirectResponse("/login", 302)
    user, _ = identity
    items = sessions.list_user_sessions(db, user_id=user["id"])
    return _page(request, mods, "portal.html", dict(user=user, tgc_sessions=items["tgc"],
                 app_sessions=items["apps"], apps=config.APPS, error=None, msg=msg,
                 password_changed=msg == "password_changed"))


@router.get("/api/me")
def me(request: Request, db: DB, mods: Modules) -> dict:
    """按 Cookie 返回登录标志和公开身份，未登录也返回 200。"""
    identity = _identity(request, db, mods)
    if not identity:
        return {"authenticated": False}
    return dict(authenticated=True, user=identity[0], tgc_session_id=identity[1])


@router.get("/api/sessions", response_model=None)
def user_sessions(request: Request, db: DB) -> dict | Response:
    """按 Cookie 返回本人会话，未登录返回 UNAUTHENTICATED。"""
    row = _current(request, db)
    if not row:
        return JSONResponse({"error": "UNAUTHENTICATED"}, 401)
    items = sessions.list_user_sessions(db, user_id=row.user_id)
    db.commit()
    return items


@router.post("/api/sessions/{kind}/{session_id}/revoke")
def revoke(request: Request, kind: str, session_id: int, db: DB, mods: Modules,
           csrf_token: str | None = Form(None)) -> Response:
    """按类型与编号吊销并跳转门户，失败返回 CSRF_INVALID、UNAUTHENTICATED、FORBIDDEN 或 SESSION_NOT_FOUND。"""
    try:
        mods.csrf.enforce_csrf(request, csrf_token)
    except CSRFError:
        return JSONResponse({"error": "CSRF_INVALID"}, 403)
    row = _current(request, db)
    if not row:
        return JSONResponse({"error": "UNAUTHENTICATED"}, 401)
    current_id, user_id = row.id, row.user_id
    try:
        sids = sessions.revoke_session(db, kind=kind, session_id=session_id,
                                       user_id=user_id, ip=_ip(request))
    except SessionError as exc:
        return JSONResponse({"error": exc.code}, 403 if exc.code == "FORBIDDEN" else 404)
    _broadcast(db, sids, user_id, _ip(request))
    response = RedirectResponse("/portal", 302)
    if kind == "tgc" and session_id == current_id:
        response.delete_cookie(config.TGC_COOKIE, path="/", httponly=True, samesite="lax")
    return response
