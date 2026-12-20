"""CSRF 防护：双提交 Cookie + HMAC 签名（M3，§3.6 冻结契约）。

Token 由 ``sso_common.security.make_csrf_token()`` 生成，形如 ``<rand>.<hmac>``：
- ``issue_csrf``：复用有效的 ``SSO_CSRF`` Cookie，否则生成并下发新值（HttpOnly、
  SameSite=Lax、Path=/）；
- ``enforce_csrf``：要求 Cookie 值、表单提交值非空且完全一致，并通过 HMAC 签名
  校验（防止客户端自行拼出两个相同的随机值）；失败写 ``CSRF_REJECTED`` 审计并抛
  ``CSRFError("CSRF_INVALID")``。
"""
from __future__ import annotations

import hmac
import logging

from fastapi import Request, Response

from sso_common import config
from sso_common import db as database
from sso_common.audit import write_audit
from sso_common.errors import CSRFError
from sso_common.security import make_csrf_token, verify_csrf_token

logger = logging.getLogger("idp.protocol")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def issue_csrf(request: Request, response: Response) -> str:
    """确保 SSO_CSRF Cookie 存在（HttpOnly），返回可注入模板的 token。

    请求已携带签名有效的 ``SSO_CSRF`` 时直接复用、不重复下发；否则生成新 token
    并通过 ``response.set_cookie`` 写入（HttpOnly、SameSite=Lax、Path=/）。
    """
    existing = request.cookies.get(config.CSRF_COOKIE)
    if existing and existing.isascii() and verify_csrf_token(existing):
        return existing
    token = make_csrf_token()
    response.set_cookie(
        config.CSRF_COOKIE,
        token,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return token


def _audit_reject(request: Request, detail: str) -> None:
    """在独立 Session 中记录 CSRF_REJECTED；审计失败不改变“拒绝请求”的结果。"""
    try:
        with database.SessionLocal() as db:
            write_audit(
                db,
                "CSRF_REJECTED",
                result="failure",
                ip=_client_ip(request),
                detail=detail,
            )
    except Exception:  # pragma: no cover - 仅数据库异常时发生
        logger.exception("写入 CSRF_REJECTED 审计失败")


def enforce_csrf(request: Request, submitted_token: str | None) -> None:
    """校验双提交 Cookie 与 HMAC 签名，失败写审计并抛 ``CSRFError``。

    校验项：提交值与 Cookie 都存在、均为 ASCII 字符串、两者完全一致（常量时间
    比较）、且通过 ``verify_csrf_token`` 的签名校验。``CSRFError`` 的错误码为
    ``CSRF_INVALID``（HTTP 403），文案为“CSRF 校验失败，请刷新页面重试”。
    """
    cookie_token = request.cookies.get(config.CSRF_COOKIE)
    if not isinstance(submitted_token, str) or not submitted_token:
        reason = "missing_token"
    elif not isinstance(cookie_token, str) or not cookie_token:
        reason = "missing_cookie"
    elif not submitted_token.isascii() or not cookie_token.isascii():
        # 非 ASCII 输入直接拒绝，避免常量时间比较与签名解析抛出类型错误。
        reason = "malformed_token"
    elif not hmac.compare_digest(cookie_token.encode("utf-8"), submitted_token.encode("utf-8")):
        reason = "cookie_mismatch"
    elif not verify_csrf_token(submitted_token):
        reason = "invalid_signature"
    else:
        return

    _audit_reject(request, reason)
    logger.warning("CSRF 校验失败 reason=%s ip=%s", reason, _client_ip(request))
    raise CSRFError("CSRF_INVALID")
