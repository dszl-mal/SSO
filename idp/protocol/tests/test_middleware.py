"""安全响应头与限流中间件的 HTTP 行为。"""
from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from sso_common import config

A = config.APP_A_BASE
EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def _assert_security_headers(response: httpx.Response) -> None:
    for name, value in EXPECTED_HEADERS.items():
        assert response.headers.get(name) == value, name


@pytest.mark.parametrize(
    ("method", "path", "kwargs", "status"),
    [
        ("GET", "/healthz", {}, 200),
        ("GET", "/login", {}, 200),
        ("GET", "/login?service=http://evil.test", {}, 400),
        ("POST", "/login", {"data": {"username": "alice"}}, 403),
        ("GET", "/serviceValidate", {}, 200),
        ("GET", "/no-such-page", {}, 404),
    ],
)
def test_security_headers_on_every_response(
    client: TestClient, method: str, path: str, kwargs: dict, status: int
) -> None:
    """正常页、错误页、CSRF 拒绝、JSON、404 等各类响应都带齐四个安全头。"""
    res = client.request(method, path, **kwargs)
    assert res.status_code == status
    _assert_security_headers(res)


def test_security_headers_override_existing(client: TestClient) -> None:
    """原有 Cache-Control 等头被统一为契约值，不出现重复冲突值。"""
    res = client.get("/healthz")
    assert res.headers.get_list("cache-control") == ["no-store"]
    assert res.headers.get_list("x-frame-options") == ["DENY"]


def test_login_post_eleventh_is_rate_limited(client: TestClient) -> None:
    """同一 IP 1 分钟内第 11 次 POST /login 返回 429 HTML 错误页。"""
    limit, window = config.RATE_LIMIT_LOGIN
    for _ in range(limit):
        res = client.post("/login", data={"username": "alice"})
        assert res.status_code != 429
    res = client.post("/login", data={"username": "alice"})
    assert res.status_code == 429
    assert "RATE_LIMITED" in res.text and "请求过于频繁" in res.text
    assert res.headers.get("retry-after") == str(window)
    _assert_security_headers(res)
    # POST /login 的计数不影响其他请求（默认桶）。
    assert client.get("/healthz").status_code == 200


def test_default_limit_covers_other_requests(client: TestClient) -> None:
    """非 POST /login 请求共用默认桶：第 121 个请求返回 429。"""
    limit, _window = config.RATE_LIMIT_DEFAULT
    for _ in range(limit):
        assert client.get("/healthz").status_code == 200
    res = client.get("/healthz")
    assert res.status_code == 429
    assert "RATE_LIMITED" in res.text
    _assert_security_headers(res)


def test_api_rate_limit_returns_json(client: TestClient) -> None:
    """/api/* 路径超限时返回 JSON 错误体而不是 HTML。"""
    limit, _window = config.RATE_LIMIT_DEFAULT
    for _ in range(limit):
        assert client.get("/api/me").status_code == 200
    res = client.get("/api/me")
    assert res.status_code == 429
    assert res.json() == {"error": "RATE_LIMITED"}
    _assert_security_headers(res)


def test_rate_limit_is_counted_per_ip() -> None:
    """限流按客户端 IP 分桶：一个 IP 被限流不影响另一个 IP（直接调用中间件 ASGI 接口）。"""
    import asyncio

    from idp.protocol.middleware import RateLimitMiddleware

    class _OkApp:
        async def __call__(self, scope, receive, send) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    middleware = RateLimitMiddleware(_OkApp())

    async def call(ip: str, path: str = "/api/ping") -> int:
        messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message) -> None:
            messages.append(message)

        scope = {
            "type": "http",
            "method": "GET",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "scheme": "http",
            "http_version": "1.1",
            "server": ("sso.test", 8000),
            "client": (ip, 50000),
            "headers": [(b"accept", b"application/json")],
        }
        await middleware(scope, receive, send)
        return next(m["status"] for m in messages if m["type"] == "http.response.start")

    async def scenario() -> None:
        limit, _window = config.RATE_LIMIT_DEFAULT
        for _ in range(limit):
            assert await call("203.0.113.1") == 200
        assert await call("203.0.113.1") == 429
        assert await call("203.0.113.2") == 200

    asyncio.run(scenario())


def test_rate_limit_window_expires(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """窗口滑动：旧请求滑出窗口后，计数从零重新累计。"""
    from idp.protocol import middleware as protocol_middleware

    class _FakeClock:
        now = 1000.0

        def monotonic(self) -> float:
            return self.now

    clock = _FakeClock()
    monkeypatch.setattr(protocol_middleware, "time", clock)

    limit, window = config.RATE_LIMIT_LOGIN
    for _ in range(limit):
        assert client.post("/login", data={}).status_code != 429
    assert client.post("/login", data={}).status_code == 429

    clock.now += window + 1
    for _ in range(limit):
        assert client.post("/login", data={}).status_code != 429
    assert client.post("/login", data={}).status_code == 429


@pytest.mark.parametrize("bad", ["http://evil.test", "//evil.test", A + "/../x"])
def test_login_never_redirects_outside_whitelist(client: TestClient, bad: str) -> None:
    """/login 对非法 service 直接 400 错误页，不产生指向白名单外的 302。

    当前仓库尚未交付 M4，/login 由 M1 的会话桩承载；它与本模块共用同一套
    service 白名单判定。M4 交付后以其真实编排为准。
    """
    res = client.get("/login", params={"service": bad})
    assert res.status_code == 400
    assert "location" not in res.headers
    assert "INVALID_SERVICE" in res.text
