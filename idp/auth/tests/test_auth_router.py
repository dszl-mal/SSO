"""使用 M6 模板与 M1 提供的 M3、M4 桩验证 M2 HTTP 契约。"""

from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from sso_common import config
from sso_common.models import AuditLog, TgcSession, User
from sso_common.security import sha256_hex, verify_password
from sso_common.stubs import session_stub

SECRET = "Register@45678"
FORM = dict(username="member", email="member@example.org", password=SECRET, confirm_password=SECRET)


def _csrf(client: TestClient, service: str = "") -> str:
    res = client.get("/register", params={"service": service})
    assert res.status_code == 200
    token = client.cookies[config.CSRF_COOKIE]
    assert f'name="csrf_token" value="{token}"' in res.text
    return token


def test_registration_page(client: TestClient) -> None:
    """只在登录链接和隐藏字段中保留白名单内的规范地址。"""
    service = config.APP_A_BASE
    res = client.get("/register", params={"service": service + "/"})
    query = urlencode({"service": service})
    assert f'href="/login?{query}"' in res.text and f'value="{service}"' in res.text
    assert "httponly" in res.headers["set-cookie"].lower()
    res = client.get("/register", params={"service": "https://outside.example"})
    assert "outside.example" not in res.text and 'href="/login"' in res.text
    assert client.cookies[config.CSRF_COOKIE] in res.text


@pytest.mark.parametrize("path", ["/register", "/api/password"])
def test_csrf(client: TestClient, db: Session, path: str) -> None:
    """缺失、错配和无效签名均须在处理表单之前拒绝。"""
    token = _csrf(client)
    for submitted in (None, token + "x", "错误"):
        data = FORM if submitted is None else dict(FORM, csrf_token=submitted)
        assert client.post(path, data=data).status_code == 403
    client.cookies.clear()
    client.cookies.set(config.CSRF_COOKIE, "unsigned.token")
    assert client.post(path, data=dict(FORM, csrf_token="unsigned.token")).status_code == 403
    assert db.scalar(select(User.id).where(User.username == FORM["username"])) is None
    assert db.scalars(select(AuditLog.event_type)).all() == ["CSRF_REJECTED"] * 4


def test_registration_form(client: TestClient, db: Session) -> None:
    """回填仅含用户名和邮箱，失败后仍能用同一 CSRF 令牌重试。"""
    token = _csrf(client)
    res = client.post("/register", data=dict(FORM, csrf_token=token, confirm_password="unmatched"))
    assert res.status_code == 400 and "两次输入的密码不一致" in res.text
    assert FORM["username"] in res.text and FORM["email"] in res.text
    assert SECRET not in res.text and "unmatched" not in res.text
    for weak, met in (("123456", 3), ("password", 2)):
        res = client.post(
            "/register", data=dict(FORM, csrf_token=token, password=weak, confirm_password=weak)
        )
        assert res.status_code == 400
        error = res.text.split('role="alert">')[1].split("</p>")[0]
        for i, rule in enumerate(config.PASSWORD_RULES):
            assert (rule in error) == (i != met)
    for field, value in [("username", "   "), ("email", "invalid")]:
        data = {**FORM, field: value, "csrf_token": token}
        assert client.post("/register", data=data).status_code == 400
    assert config.TGC_COOKIE not in client.cookies
    assert db.scalar(select(TgcSession.id)) is None


@pytest.mark.parametrize(
    "service",
    [
        "",
        "https://outside.example/?secret=hidden",
        "//outside.example",
        config.APP_A_BASE + "/../x",
        "http://[invalid",
    ],
)
def test_only_local_redirect(client: TestClient, db: Session, service: str) -> None:
    """缺少或未获准的 service 均不签发 ST，注册后进入本地门户。"""
    token = _csrf(client)
    res = client.post("/register", data=dict(FORM, csrf_token=token, service=service))
    assert res.status_code == 302 and res.headers["location"] == "/portal"
    assert config.TGC_COOKIE in res.cookies
    rejected = db.scalar(select(AuditLog).where(AuditLog.event_type == "SERVICE_REJECTED"))
    if service:
        assert rejected is not None and rejected.result == "failure" and rejected.service is None
    else:
        assert rejected is None


@pytest.mark.parametrize("service", [config.APP_A_BASE, config.APP_B_BASE])
def test_callback_and_cookie(client: TestClient, db: Session, service: str) -> None:
    """注册自动登录，回调仅含 ticket，Cookie 属性和会话归属符合约定。"""
    token = _csrf(client, service + "/")
    res = client.post("/register", data=dict(FORM, csrf_token=token, service=service + "/"))
    assert res.status_code == 302
    url = urlsplit(res.headers["location"])
    assert url._replace(query="").geturl() == service + config.CALLBACK_PATH
    query = parse_qs(url.query)
    assert set(query) == {"ticket"} and query["ticket"][0].startswith("ST-")
    cookie = res.headers["set-cookie"].lower()
    for field in ("httponly", "samesite=lax", "path=/", f"max-age={config.TGC_TTL}"):
        assert field in cookie
    tgc = res.cookies[config.TGC_COOKIE]
    user = db.scalars(select(User).where(User.username == FORM["username"])).one()
    row = db.scalars(select(TgcSession)).one()
    assert row.user_id == user.id and row.tgc_hash == sha256_hex(tgc)
    assert user.last_login_at is not None
    assert db.scalars(
        select(AuditLog.event_type).where(AuditLog.user_id == user.id).order_by(AuditLog.id)
    ).all() == ["REGISTER", "LOGIN_SUCCESS"]
    assert client.post("/register", data=dict(FORM, csrf_token=token)).status_code == 400
    assert db.scalars(select(TgcSession)).all() == [row]


def test_password_endpoint(client: TestClient, db: Session) -> None:
    """改密必须有会话，错误回显门户，成功仅修改当前用户的密码。"""
    token = _csrf(client)
    demo = config.DEMO_USERS[0]
    user = db.scalars(select(User).where(User.username == demo["username"])).one()
    data = dict(
        old_password=demo["password"],
        new_password=SECRET,
        confirm_password=SECRET,
        csrf_token=token,
        user_id="2",
    )
    res = client.post("/api/password", data=data)
    assert res.status_code == 401 and res.json() == {"error": "UNAUTHENTICATED"}
    raw, _ = session_stub.create_tgc_session(db, user_id=user.id, ip="192.0.2.1", user_agent="test")
    client.cookies.set(config.TGC_COOKIE, raw)
    for changes, error in [
        ({"old_password": "incorrect"}, "原密码不正确"),
        ({"confirm_password": "different"}, "两次输入的密码不一致"),
        ({"new_password": "short", "confirm_password": "short"}, config.PASSWORD_RULES[0]),
    ]:
        res = client.post("/api/password", data={**data, **changes})
        assert res.status_code == 400 and "用户中心" in res.text and error in res.text
        assert demo["password"] not in res.text and SECRET not in res.text
    res = client.post("/api/password", data=data)
    assert res.status_code == 302 and res.headers["location"] == "/portal?msg=password_changed"
    db.refresh(user)
    assert verify_password(SECRET, user.password_hash)
    assert not verify_password(demo["password"], user.password_hash)
