"""独立验证 M5；模拟 IdP 边界，不依赖真实账号或网络。"""

from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from apps.app_a.main import app as app_a
from apps.app_b.main import app as app_b
from apps.sso_client import client, store
from sso_common import config
from sso_common.errors import SSOError
from sso_common.security import sign_notify_body as _sign

A, B = config.APP_A_BASE, config.APP_B_BASE


@pytest.fixture(autouse=True)
def mock_idp(monkeypatch: pytest.MonkeyPatch) -> None:
    """替换公共 HTTP 边界，按预设响应验证两种身份与票据错误。"""
    monkeypatch.delenv("SSO_IDP_STUB", raising=False)
    for app in (app_a, app_b):
        monkeypatch.setattr(app.state, "store", store.SessionStore(config.APP_SESSION_TTL))
    used = set()

    def _respond(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert str(request.url).split("?")[0] == config.IDP_BASE + "/serviceValidate"
        service, ticket = request.url.params["service"], request.url.params["ticket"]
        assert service in (A, B)
        if ticket in used:
            return httpx.Response(200, json={"ok": False, "error": "TICKET_CONSUMED"})
        used.add(ticket)
        if ticket == "timeout":
            raise httpx.ReadTimeout("timeout")
        if ticket == "broken":
            return httpx.Response(200, json={"ok": True, "user": {}})
        if ticket == "expired":
            return httpx.Response(200, json={"ok": False, "error": "TICKET_EXPIRED"})
        assert ticket in ("ST-a", "ST-b", "ST-c")
        assert service == (A if ticket == "ST-a" else B)
        username = "admin" if ticket == "ST-c" else "alice"
        user = {"id": 2 if username == "admin" else 1, "username": username,
                "display_name": username, "email": username + "@example.com",
                "role": "admin" if username == "admin" else "user"}
        return httpx.Response(200, json={"ok": True, "user": user, "sid": "local-sid-" + ticket[-1]})

    def _request(method: str, url: str, **kwargs: object) -> httpx.Response:
        with httpx.Client(transport=httpx.MockTransport(_respond)) as http:
            return http.request(method, url, **kwargs)

    monkeypatch.setattr(httpx, "request", _request)


def _browser(base: str) -> TestClient:
    return TestClient(app_a if base == A else app_b, base_url=base, follow_redirects=False)


def _check_redirect(response: httpx.Response, base: str, path: str = "/login") -> None:
    assert response.status_code == 302
    location = urlsplit(response.headers["location"])
    assert location._replace(query="").geturl() == config.IDP_BASE + path
    assert parse_qs(location.query) == {"service": [base]}


@pytest.mark.parametrize("base", [A, B])
def test_protected(base: str) -> None:
    """检查健康端点和三个受保护页面的跳转。"""
    with _browser(base) as web:
        assert web.get("/healthz").json() == {"ok": True}
        for path in ("/", "/profile", "/admin"):
            _check_redirect(web.get(path), base)


def test_login_replay_logout() -> None:
    """检查回调、Cookie、重放拒绝和本地注销。"""
    with _browser(A) as web, _browser(A) as other:
        response = web.get("/sso/callback?ticket=ST-a")
        assert response.status_code == 302 and response.headers["location"] == "/"
        cookie = response.headers["set-cookie"].lower()
        assert all(attr in cookie for attr in ("httponly", "samesite=lax", "path=/", "max-age=28800"))
        assert "domain=" not in cookie
        assert web.cookies["APP_SID"] == "local-sid-a"
        for path in ("/", "/profile"):
            page = web.get(path)
            assert page.status_code == 200 and "alice" in page.text
            assert "local-sid-a" not in page.text
        replay = other.get("/sso/callback?ticket=ST-a")
        assert replay.status_code == 401 and "TICKET_CONSUMED" in replay.text
        assert "APP_SID" not in other.cookies
        _check_redirect(web.get("/logout"), A, "/logout")
        assert "APP_SID" not in web.cookies
        assert app_a.state.store.get("local-sid-a") is None


@pytest.mark.parametrize("query", ["", "ticket=", "ticket=ST-a&role=admin",
                                   "ticket=ST-a&ticket=ST-b", "ticket=timeout",
                                   "ticket=broken", "ticket=expired"])
def test_rejected(query: str) -> None:
    """拒绝污染参数、失效票据及 IdP 故障，无 Cookie。"""
    with _browser(A) as web:
        response = web.get("/sso/callback?" + query)
        assert response.status_code == 401 and "set-cookie" not in response.headers
        _check_redirect(web.get("/"), A)


def test_role() -> None:
    """验证 B 的权限只取决于兑换响应。"""
    with _browser(B) as web:
        assert web.get("/sso/callback?ticket=ST-b").status_code == 302
        assert web.get("/admin?role=admin").status_code == 403
        assert web.get("/sso/callback?ticket=ST-c").status_code == 302
        assert web.get("/admin").status_code == 200


def test_two_apps_and_notify() -> None:
    """独立会话、错签保留、按原文验签、双应用幂等注销。"""
    with _browser(A) as a, _browser(B) as b:
        assert a.get("/sso/callback?ticket=ST-a").status_code == 302
        _check_redirect(b.get("/"), B)
        assert b.get("/sso/callback?ticket=ST-b").status_code == 302
        assert b.get("/").status_code == 200
        for web, base in ((a, A), (b, B)):
            path = "/sso/logout-notify"
            body = ('{ "reason":"slo", "sid":"' + web.cookies["APP_SID"] + '" }').encode()
            for sig in ("", _sign(base, body + b" "), _sign(B if base == A else A, body)):
                bad = web.post(path, content=body, headers={"X-SSO-Signature": sig})
                assert bad.status_code == 401 and bad.json() == {"ok": False, "error": "BAD_SIGNATURE"}
                assert web.get("/").status_code == 200
            for _ in range(2):
                ok = web.post(path, content=body, headers={"X-SSO-Signature": _sign(base, body)})
                assert ok.status_code == 200 and ok.json() == {"ok": True}
            _check_redirect(web.get("/"), base)


def test_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    """即使客户端保留 Cookie，服务端仍执行过期检查。"""
    with _browser(A) as web:
        web.get("/sso/callback?ticket=ST-a")
        future = store.time() + config.APP_SESSION_TTL
        monkeypatch.setattr(store, "time", lambda: future)
        _check_redirect(web.get("/"), A)


def test_service_and_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    """开发桩也严格检查白名单，用户固定且会话随机。"""
    monkeypatch.setenv("SSO_IDP_STUB", "1")
    with pytest.raises(SSOError) as err:
        client.SSOClient(A + "/other")
    assert err.value.code == "INVALID_SERVICE"
    sdk = client.SSOClient(A + "/")
    first, second = sdk.validate_ticket("one"), sdk.validate_ticket("two")
    assert first["sid"] != second["sid"] and first["user"]["role"] == "user"


@pytest.mark.parametrize("code", ["INVALID_SERVICE", "INVALID_TICKET", "TICKET_EXPIRED",
                                  "TICKET_CONSUMED", "SERVICE_MISMATCH"])
def test_ticket_errors(code: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """认证中心的五种拒绝原因都要原样交给调用方。"""
    def _reject(*args: object, **kwargs: object) -> httpx.Response:
        return httpx.Response(200, json={"ok": False, "error": code})

    monkeypatch.setattr(httpx, "request", _reject)
    with pytest.raises(SSOError) as err:
        client.SSOClient(A).validate_ticket("test")
    assert err.value.code == code
