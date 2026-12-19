"""注册与改密表单。票据、CSRF 和会话均通过 M3、M4 的公共接口处理。"""

from __future__ import annotations

import logging
import re
from importlib import import_module
from types import ModuleType
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from idp.auth import service as auth
from sso_common import config
from sso_common.audit import write_audit
from sso_common.db import get_db
from sso_common.devkit import render
from sso_common.errors import AuthError, CSRFError, SessionError, TicketError
from sso_common.models import utcnow
from sso_common.stubs import protocol_stub, session_stub

logger = logging.getLogger("idp.auth")


def _load(name: str, stub: ModuleType) -> ModuleType:
    try:
        return import_module(name)
    except ModuleNotFoundError as exc:
        # 只在目标模块尚未交付时用桩，不能掩盖模块内部的导入错误。
        if exc.name not in (name, name.rpartition(".")[0]):
            raise
        logger.info("%s 未就绪，使用 %s", name, stub.__name__)
        return stub


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_router(*, use_stubs: bool = False) -> APIRouter:
    """返回 M2 路由。独立开发可指定 use_stubs，集成时优先使用真实模块。"""
    csrf = protocol_stub if use_stubs else _load("idp.protocol.csrf", protocol_stub)
    protocol = protocol_stub if use_stubs else _load("idp.protocol.service", protocol_stub)
    sessions = session_stub if use_stubs else _load("idp.session.service", session_stub)
    routes = APIRouter()

    def enforce(request: Request, db: Session, token: str) -> None:
        try:
            csrf.enforce_csrf(request, token if token.isascii() else None)
        except CSRFError:
            # 正式 M3 自行审计。桩仅校验，开发时由此补记。
            if csrf is protocol_stub:
                write_audit(db, "CSRF_REJECTED", result="failure", ip=_client_ip(request))
            raise

    def form_page(request: Request, template: str, context: dict, status: int) -> HTMLResponse:
        # issue_csrf 在渲染前生成模板变量，同时可能在响应上设置 Cookie。
        cookies = Response()
        context["csrf_token"] = csrf.issue_csrf(request, cookies)
        response = render(request, template, context, status_code=status)
        for cookie in cookies.headers.getlist("set-cookie"):
            response.headers.append("set-cookie", cookie)
        return response

    def allowed_service(db: Session, service: str, ip: str) -> str:
        if not service:
            return ""
        try:
            return protocol.normalize_service(service)
        except (TicketError, ValueError):
            # 非法 URL 可能带有查询串、凭据等敏感信息，不回显、不入库。
            write_audit(db, "SERVICE_REJECTED", result="failure", ip=ip, detail="INVALID_SERVICE")
            return ""

    def registration_form(
        request: Request,
        service: str,
        values: dict,
        error: str | None = None,
    ) -> HTMLResponse:
        login_url = "/login"
        if service:
            login_url += "?" + urlencode({"service": service})
        return form_page(
            request,
            "register.html",
            {
                "service": service,
                "values": values,
                "error": error,
                "login_url": login_url,
            },
            400 if error else 200,
        )

    @routes.get("/register")
    def register_page(
        request: Request,
        service: str = "",
        db: Session = Depends(get_db),
    ) -> HTMLResponse:
        """校验可选的 service，返回带 CSRF 令牌的注册表单。"""
        return registration_form(request, allowed_service(db, service, _client_ip(request)), {})

    @routes.post("/register")
    def register_submit(
        request: Request,
        username: str = Form(""),
        email: str = Form(""),
        password: str = Form(""),
        confirm_password: str = Form(""),
        csrf_token: str = Form(""),
        service: str = Form(""),
        db: Session = Depends(get_db),
    ) -> Response:
        """注册并自动登录，成功跳转。表单错误返回 400，CSRF_INVALID 返回 403。"""
        enforce(request, db, csrf_token)
        ip = _client_ip(request)
        service = allowed_service(db, service, ip)
        username, email = username.strip(), email.strip()
        values = {"username": username, "email": email}
        error = None
        if not username or len(username) > 64:
            error = "用户名长度应为 1 至 64 个字符"
        elif len(email) > 255 or not re.fullmatch(r"[^\s@]+@[^\s@]+", email):
            error = "请填写有效的邮箱地址"
        elif password != confirm_password:
            error = "两次输入的密码不一致"
        if error:
            write_audit(
                db, "REGISTER", result="failure", username=username[:64], ip=ip, detail=error
            )
            return registration_form(request, service, values, error)
        try:
            user = auth.register_user(db, username=username, email=email, password=password, ip=ip)
        except AuthError as exc:
            return registration_form(request, service, values, exc.message)

        raw_tgc, tgc = sessions.create_tgc_session(
            db,
            user_id=user.id,
            ip=ip,
            user_agent=request.headers.get("user-agent", "")[:255],
        )
        user.last_login_at = utcnow()
        write_audit(
            db, "LOGIN_SUCCESS", result="success", user_id=user.id, username=username, ip=ip
        )
        location = "/portal"
        if service:
            ticket = protocol.issue_service_ticket(
                db,
                tgc_session_id=tgc.id,
                user_id=user.id,
                service=service,
            )
            location = sessions.build_callback_url(service, ticket)
        response = RedirectResponse(location, status_code=302)
        response.set_cookie(
            config.TGC_COOKIE,
            raw_tgc,
            max_age=config.TGC_TTL,
            httponly=True,
            samesite="lax",
            path="/",
        )
        return response

    @routes.post("/api/password")
    def change_password_submit(
        request: Request,
        old_password: str = Form(""),
        new_password: str = Form(""),
        confirm_password: str = Form(""),
        csrf_token: str = Form(""),
        db: Session = Depends(get_db),
    ) -> Response:
        """按当前会话改密，成功跳转，失败回显门户或抛 CSRF_INVALID、UNAUTHENTICATED。"""
        enforce(request, db, csrf_token)
        ip = _client_ip(request)
        tgc = sessions.resolve_tgc(db, request.cookies.get(config.TGC_COOKIE))
        user = auth.get_user(db, tgc.user_id) if tgc is not None else None
        if user is None or not user.is_active:
            write_audit(db, "PASSWORD_CHANGED", result="failure", ip=ip, detail="UNAUTHENTICATED")
            raise SessionError("UNAUTHENTICATED")

        if new_password != confirm_password:
            error = "两次输入的密码不一致"
            write_audit(
                db,
                "PASSWORD_CHANGED",
                result="failure",
                user_id=user.id,
                username=user.username,
                ip=ip,
                detail=error,
            )
        else:
            try:
                auth.change_password(
                    db, user_id=user.id, old_password=old_password, new_password=new_password, ip=ip
                )
            except AuthError as exc:
                error = exc.message
            else:
                return RedirectResponse("/portal?msg=password_changed", status_code=302)

        records = sessions.list_user_sessions(db, user_id=user.id)
        return form_page(
            request,
            "portal.html",
            {
                "user": auth.to_public_dict(user),
                "tgc_sessions": records["tgc"],
                "app_sessions": records["apps"],
                "apps": config.APPS,
                "msg": None,
                "error": error,
                "password_changed": False,
            },
            400,
        )

    return routes


router = create_router()
