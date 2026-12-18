"""应用登录与角色检查。"""

from fastapi import Request
from fastapi.responses import RedirectResponse

from sso_common import config


def get_local_session(request: Request) -> dict | None:
    """从请求 Cookie 查本应用会话，无有效会话返回 None。"""
    sid = request.cookies.get(config.APP_SID_COOKIE)
    return request.app.state.store.get(sid) if sid else None


def require_login(request: Request) -> dict | RedirectResponse:
    """返回本地会话，未登录时返回指向认证中心的 302。"""
    session = get_local_session(request)
    if session is None:
        return RedirectResponse(request.app.state.sso.login_url, status_code=302)
    return session


def require_role(session: dict, role: str) -> bool:
    """检查已登录用户是否具有指定角色，返回布尔值。"""
    return session["user"].get("role") == role
