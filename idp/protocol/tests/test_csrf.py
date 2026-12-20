"""M3 CSRF：双提交 Cookie、HMAC 签名与 CSRF_REJECTED 审计。"""
from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import Response

from idp.protocol import csrf as protocol_csrf
from sso_common import config
from sso_common.errors import CSRFError
from sso_common.models import AuditLog
from sso_common.security import gen_token, hmac_sign, make_csrf_token, verify_csrf_token

IP = "192.0.2.9"
TOKEN = make_csrf_token()
_RAND = gen_token(16)
# 格式正确但用错误密钥签名的伪造 token。
FORGED = f"{_RAND}.{hmac_sign('wrong-secret', _RAND)}"


def _request(cookie_token: str | None = None, ip: str = IP) -> Request:
    headers: list[tuple[bytes, bytes]] = []
    if cookie_token is not None:
        headers.append(
            (b"cookie", f"{config.CSRF_COOKIE}={cookie_token}".encode("latin-1"))
        )
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/register",
        "headers": headers,
        "client": (ip, 50000),
    }
    return Request(scope)


def test_issue_sets_httponly_cookie() -> None:
    """无 Cookie 时生成签名 token 并以 HttpOnly + SameSite=Lax + Path=/ 下发。"""
    response = Response()
    token = protocol_csrf.issue_csrf(_request(), response)

    assert verify_csrf_token(token)
    set_cookie = response.headers["set-cookie"]
    assert set_cookie.startswith(f"{config.CSRF_COOKIE}={token};")
    lowered = set_cookie.lower()
    for attr in ("httponly", "samesite=lax", "path=/"):
        assert attr in lowered


def test_issue_reuses_valid_cookie() -> None:
    """已有签名有效的 Cookie 时复用同一 token，不重复下发。"""
    response = Response()
    assert protocol_csrf.issue_csrf(_request(TOKEN), response) == TOKEN
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("bad", ["unsigned.token", "abc", "a.b", "x" * 40])
def test_issue_replaces_invalid_cookie(bad: str) -> None:
    """Cookie 签名无效时生成并下发新 token。"""
    response = Response()
    token = protocol_csrf.issue_csrf(_request(bad), response)
    assert token != bad and verify_csrf_token(token)
    assert f"{config.CSRF_COOKIE}={token}" in response.headers["set-cookie"]


def test_enforce_accepts_matching_signed_token(db: Session) -> None:
    """Cookie 与提交值一致且签名有效时通过，不写任何审计。"""
    protocol_csrf.enforce_csrf(_request(TOKEN), TOKEN)
    assert db.scalars(select(AuditLog)).all() == []


@pytest.mark.parametrize(
    ("cookie", "submitted", "reason"),
    [
        (None, TOKEN, "missing_cookie"),
        (TOKEN, None, "missing_token"),
        (TOKEN, "", "missing_token"),
        (TOKEN, TOKEN + "x", "cookie_mismatch"),
        (TOKEN, make_csrf_token(), "cookie_mismatch"),
        (TOKEN, "错误", "malformed_token"),
        (None, "unsigned.token", "missing_cookie"),
        (TOKEN, "unsigned.token", "cookie_mismatch"),
        ("unsigned.token", "unsigned.token", "invalid_signature"),
        (FORGED, FORGED, "invalid_signature"),
    ],
)
def test_enforce_rejects(
    db: Session, cookie: str | None, submitted: str | None, reason: str
) -> None:
    """缺失、错配、非 ASCII、无签名、错签名全部拒绝（403 CSRF_INVALID）并审计。"""
    with pytest.raises(CSRFError) as err:
        protocol_csrf.enforce_csrf(_request(cookie), submitted)
    assert err.value.code == "CSRF_INVALID" and err.value.http_status == 403
    assert "CSRF 校验失败" in err.value.message
    log = db.scalars(select(AuditLog)).one()
    assert (log.event_type, log.result, log.ip, log.detail) == (
        "CSRF_REJECTED",
        "failure",
        IP,
        reason,
    )
    assert TOKEN not in (log.detail or "")
