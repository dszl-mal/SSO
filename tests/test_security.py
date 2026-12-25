"""通过集成入口验证 §4 M7 要求的安全拒绝与数据边界。"""

from collections.abc import Iterator
from datetime import timedelta
from hashlib import sha256

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from idp.auth.service import authenticate
from sso_common import config
from sso_common.errors import AuthError
from sso_common.models import AuditLog, ServiceTicket, User, utcnow
from tests.helpers import DEMO_USER, IP, callback_url, login_form


@pytest.fixture
def app_a_client(idp_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """将 SDK 后端调用交给真实 IdP TestClient，仅替换 HTTP 传输边界。"""
    monkeypatch.setenv("SSO_IDP_STUB", "0")
    from apps.app_a import main
    from apps.sso_client import client as sdk

    def request_json(method: str, url: str, *, params: dict | None = None,
                     json: dict | None = None, headers: dict | None = None,
                     timeout: float = 5.0) -> tuple[int, dict | str]:
        assert method == "GET" and url == f"{config.IDP_BASE}/serviceValidate"
        assert params is not None and set(params) == {"service", "ticket"}
        assert params["service"] == config.APP_A_BASE
        response = idp_client.request(method, url, params=params, json=json,
                                      headers=headers, timeout=timeout)
        return response.status_code, response.json()

    monkeypatch.setattr(sdk, "request_json", request_json)
    app = main.build_app(config.APP_A_BASE, "应用 A · 工作台管理")
    with TestClient(app, base_url=config.APP_A_BASE, follow_redirects=False) as client:
        yield client


def _login(client: TestClient, service: str = "") -> httpx.Response:
    return client.post("/login", data=login_form(client, service))


def _issue_ticket(client: TestClient) -> str:
    return callback_url(_login(client, config.APP_A_BASE), config.APP_A_BASE).params["ticket"]


def _validate(client: TestClient, ticket: str, service: str = config.APP_A_BASE) -> httpx.Response:
    return client.get("/serviceValidate", params={"ticket": ticket, "service": service})


def _assert_validation_error(response: httpx.Response, code: str) -> None:
    assert response.status_code == 200
    assert response.json() == {"ok": False, "error": code}


def test_ticket_replay(idp_client: TestClient) -> None:
    """首次兑换返回身份和 sid，第二次返回 TICKET_CONSUMED。"""
    ticket = _issue_ticket(idp_client)
    accepted = _validate(idp_client, ticket)
    assert accepted.status_code == 200
    data = accepted.json()
    assert data["ok"] is True and data["sid"]
    assert data["user"]["username"] == DEMO_USER["username"]
    _assert_validation_error(_validate(idp_client, ticket), "TICKET_CONSUMED")


def test_expired_ticket(idp_client: TestClient, db: Session) -> None:
    """将真实签发的记录置于有效期之外，HTTP 校验返回 TICKET_EXPIRED。"""
    ticket = _issue_ticket(idp_client)
    row = db.scalars(select(ServiceTicket).where(
        ServiceTicket.ticket_hash == sha256(ticket.encode()).hexdigest()
    )).one()
    row.issued_at = utcnow() - timedelta(seconds=config.ST_TTL + 1)
    row.expires_at = row.issued_at + timedelta(seconds=config.ST_TTL)
    db.commit()
    _assert_validation_error(_validate(idp_client, ticket), "TICKET_EXPIRED")


def test_service_mismatch_consumes_ticket(idp_client: TestClient) -> None:
    """A 的 ST 在 B 兑换返回 SERVICE_MISMATCH，随后 A 也不能再兑换。"""
    ticket = _issue_ticket(idp_client)
    _assert_validation_error(_validate(idp_client, ticket, config.APP_B_BASE), "SERVICE_MISMATCH")
    _assert_validation_error(_validate(idp_client, ticket), "TICKET_CONSUMED")


def test_non_allowlisted_service(idp_client: TestClient) -> None:
    """GET 和 POST 登录都拒绝白名单外目标，票据校验返回 INVALID_SERVICE。"""
    service = "http://unlisted.test"
    ticket = _issue_ticket(idp_client)
    rejected_get = idp_client.get("/login", params={"service": service})
    # 先取合法登录表单，然后只改变 service，保证走到白名单校验。
    form = login_form(idp_client, renew=True)
    rejected_post = idp_client.post("/login", data={**form, "service": service})
    for response in (rejected_get, rejected_post):
        assert response.status_code == 400 and "location" not in response.headers
        assert response.context["code"] == "INVALID_SERVICE"
    _assert_validation_error(_validate(idp_client, ticket, service), "INVALID_SERVICE")


@pytest.mark.parametrize("csrf", [None, "incorrect"], ids=["missing", "incorrect"])
@pytest.mark.parametrize("path", ["/login", "/register", "/api/password", "/api/sessions/tgc/1/revoke"])
def test_browser_post_rejects_invalid_csrf(idp_client: TestClient, path: str, csrf: str | None) -> None:
    """四个 POST 表单分别拒绝缺失或错误的 CSRF 字段。"""
    if path.startswith("/api/"):
        assert _login(idp_client).status_code == 302
    else:
        login_form(idp_client)
    fields = {
        **DEMO_USER, "username": "qa-csrf" if path == "/register" else DEMO_USER["username"],
        "email": "qa-csrf@example.test", "confirm_password": DEMO_USER["password"],
        "old_password": DEMO_USER["password"], "new_password": "QA!Changed2026",
    }
    if csrf is not None:
        fields["csrf_token"] = csrf
    response = idp_client.post(path, data=fields)
    assert response.status_code == 403
    if path.startswith("/api/"):
        assert idp_client.get("/api/me").json()["authenticated"] is True


def test_logout_invalidates_tgc(idp_client: TestClient) -> None:
    """IdP 删除浏览器 Cookie，原有 Cookie 在服务端也失效。"""
    ticket = _issue_ticket(idp_client)
    old_tgc = idp_client.cookies[config.TGC_COOKIE]
    assert idp_client.get("/api/me").json()["authenticated"] is True
    logout = idp_client.get("/logout")
    assert logout.status_code == 302 and logout.headers["location"] == "/logout/done"
    assert config.TGC_COOKIE not in idp_client.cookies
    idp_client.cookies.set(config.TGC_COOKIE, old_tgc, domain="sso.test", path="/")
    assert idp_client.get("/api/me").json() == {"authenticated": False}
    assert idp_client.get("/login", params={"service": config.APP_A_BASE}).status_code == 200
    _assert_validation_error(_validate(idp_client, ticket), "TICKET_EXPIRED")


def test_bad_logout_signature_keeps_local_session(idp_client: TestClient, app_a_client: TestClient) -> None:
    """真实回调建立局部会话，验签失败时拒绝通知且保留会话。"""
    location = callback_url(_login(idp_client, config.APP_A_BASE), config.APP_A_BASE)
    assert app_a_client.get(location).status_code == 302
    assert app_a_client.get("/").status_code == 200
    response = app_a_client.post(config.LOGOUT_NOTIFY_PATH,
                                 json={"sid": app_a_client.cookies[config.APP_SID_COOKIE], "reason": "slo"},
                                 headers={"X-SSO-Signature": "invalid"})
    assert response.status_code == 401
    assert response.json() == {"ok": False, "error": "BAD_SIGNATURE"}
    assert app_a_client.get("/").status_code == 200


def test_weak_password_is_rejected(idp_client: TestClient, db: Session) -> None:
    """弱口令注册返回 400、显示缺失规则且不创建账号。"""
    form = login_form(idp_client)
    rejected = idp_client.post("/register", data={
        "username": "qa-weak", "email": "qa-weak@example.test", "password": "123456",
        "confirm_password": "123456", "csrf_token": form["csrf_token"], "service": "",
    })
    assert rejected.status_code == 400
    assert config.PASSWORD_RULES[0] in rejected.text
    assert db.scalar(select(User.id).where(User.username == "qa-weak")) is None


def test_account_lockout(db: Session, user: User) -> None:
    """五次错密触发锁定，正确口令在锁定期间也被拒，过期后恢复。"""
    started_at = utcnow()
    for code in ["INVALID_CREDENTIALS"] * 4 + ["ACCOUNT_LOCKED"]:
        with pytest.raises(AuthError) as caught:
            authenticate(db, username=user.username, password="incorrect input", ip=IP)
        assert caught.value.code == code
    with pytest.raises(AuthError) as locked:
        authenticate(db, username=user.username, password="QA!Password2026", ip=IP)
    assert locked.value.code == "ACCOUNT_LOCKED"
    db.refresh(user)
    lock_time = timedelta(seconds=900)
    assert started_at + lock_time <= user.locked_until <= utcnow() + lock_time
    assert db.scalar(select(AuditLog.id).where(
        AuditLog.event_type == "ACCOUNT_LOCKED", AuditLog.user_id == user.id
    ).limit(1)) is not None
    user.locked_until = utcnow() - timedelta(seconds=1)
    db.commit()
    assert authenticate(db, username=user.username, password="QA!Password2026", ip=IP).failed_attempts == 0


def test_callback_contains_only_ticket(idp_client: TestClient) -> None:
    """首次登录与第二应用免登的回调地址只包含 ticket 查询字段。"""
    callback_url(_login(idp_client, config.APP_A_BASE), config.APP_A_BASE)
    callback_url(idp_client.get("/login", params={"service": config.APP_B_BASE}), config.APP_B_BASE)


def test_password_has_no_plaintext_in_database(db: Session, user: User) -> None:
    """校验数据库保留 Argon2 哈希且全库没有测试口令明文。"""
    assert user.password_hash.startswith("$argon2")
    conn = db.connection().connection.driver_connection
    found_plaintext = any("QA!Password2026" in statement for statement in conn.iterdump())
    assert not found_plaintext, "数据库出现测试口令明文"


def test_idp_security_headers(idp_client: TestClient) -> None:
    """IdP 的 HTML、JSON、重定向和错误响应均发送约定的四个安全头。"""
    redirects = _login(idp_client, config.APP_A_BASE)
    responses = [idp_client.get("/login?renew=true"), idp_client.get("/healthz"), redirects,
                 idp_client.get("/login", params={"service": "http://unlisted.test"}),
                 idp_client.post("/login", data={"username": "qa-headers", "password": "invalid"})]
    assert [response.status_code for response in responses] == [200, 200, 302, 400, 403]
    expected = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
    for response in responses:
        assert {header: response.headers.get(header) for header in expected} == expected
