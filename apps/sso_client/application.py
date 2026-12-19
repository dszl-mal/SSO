"""两个应用共享的接入流程。"""

import json
from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from .client import SSOClient
from .guard import require_login, require_role
from sso_common import config
from sso_common.errors import SSOError
from sso_common.devkit import create_app, render
from sso_common.security import verify_notify_body
from .store import SessionStore


async def _raw_body(request: Request) -> bytes:
    return await request.body()


def build_app(service: str, admin_note: str) -> FastAPI:
    """传入本应用 BASE 和管理页文案，返回 FastAPI；非法地址抛 INVALID_SERVICE。"""
    client = SSOClient(service)
    name = next(item["name"] for item in config.APPS if item["url"] == client.service)
    router = APIRouter()

    def _page(request: Request, template: str, user: dict | None,
              status: int = 200, **extra: object) -> Response:
        context = {"app_name": name, "user": user, "logout_url": "/logout", **extra}
        response = render(request, template, context, status_code=status)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @router.get("/")
    def home(request: Request) -> Response:
        """已登录显示首页，否则跳登录页。"""
        session = require_login(request)
        if isinstance(session, RedirectResponse):
            return session
        return _page(request, "app_home.html", session["user"],
                     sid_tail=request.cookies[config.APP_SID_COOKIE][-6:],
                     login_time=datetime.fromtimestamp(session["created_at"]).strftime("%Y-%m-%d %H:%M:%S"))

    @router.get("/profile")
    def profile(request: Request) -> Response:
        """显示当前用户资料，未登录跳转。"""
        session = require_login(request)
        if isinstance(session, RedirectResponse):
            return session
        return _page(request, "app_profile.html", session["user"])

    @router.get("/admin")
    def admin(request: Request) -> Response:
        """管理员进入管理页，已登录的非管理员收到 403。"""
        session = require_login(request)
        if isinstance(session, RedirectResponse):
            return session
        if not require_role(session, "admin"):
            return _page(request, "app_forbidden.html", session["user"], 403,
                         error="FORBIDDEN", required_role="admin")
        return _page(request, "app_admin.html", session["user"], admin_note=admin_note)

    @router.get(config.CALLBACK_PATH)
    def callback(request: Request) -> Response:
        """只接受一个 ticket，成功写 Cookie，失败返回 401 和票据错误码。"""
        params = request.query_params
        if set(params) != {"ticket"} or len(params.getlist("ticket")) != 1:
            return _page(request, "app_forbidden.html", None, 401,
                         error="INVALID_TICKET", required_role=None)
        try:
            result = client.validate_ticket(params["ticket"])
        except SSOError as exc:
            return _page(request, "app_forbidden.html", None, 401,
                         error=exc.code, required_role=None)

        sid = result["sid"]
        response = RedirectResponse("/", status_code=302, headers={
            "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
        })
        response.set_cookie(config.APP_SID_COOKIE, sid, max_age=config.APP_SESSION_TTL,
                            path="/", httponly=True, samesite="lax")
        store = request.app.state.store
        store.remove(request.cookies.get(config.APP_SID_COOKIE, ""))
        store.save(sid, result["user"], request.client.host if request.client else "")
        return response

    @router.post(config.LOGOUT_NOTIFY_PATH)
    def notify(request: Request, body: Annotated[bytes, Depends(_raw_body)]) -> Response:
        """对原始字节验签后按 sid 注销，错误签名返回 401 BAD_SIGNATURE。"""
        signature = request.headers.get("X-SSO-Signature", "")
        if not signature.isascii() or not verify_notify_body(client.service, body, signature):
            return JSONResponse({"ok": False, "error": "BAD_SIGNATURE"}, status_code=401)
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            data = None
        if (not isinstance(data, dict) or data.get("reason") != "slo"
                or not isinstance(data.get("sid"), str) or not data["sid"]):
            return JSONResponse({"ok": False}, status_code=400)
        request.app.state.store.remove(data["sid"])
        return JSONResponse({"ok": True})

    @router.get("/logout")
    def logout(request: Request) -> Response:
        """清除当前本地会话并跳转 IdP 全局登出。"""
        request.app.state.store.remove(request.cookies.get(config.APP_SID_COOKIE, ""))
        response = RedirectResponse(client.logout_url, status_code=302)
        response.delete_cookie(config.APP_SID_COOKIE, path="/", httponly=True, samesite="lax")
        return response

    root = Path(__file__).resolve().parents[1]
    app = create_app(title=name, routers=[router], templates_dir=str(root / "templates"),
                     static_dir=str(root / "static"))
    app.state.sso = client
    app.state.store = SessionStore(config.APP_SESSION_TTL)
    return app
