"""请求层安全中间件（M3）：安全响应头与按 IP 限流。

两个中间件都是纯 ASGI 中间件，构造时只需要被包装的 ``app``，因此可直接
``app.add_middleware(SecurityHeadersMiddleware)`` / ``RateLimitMiddleware``
挂载（``idp/main.py`` 与 ``idp/protocol/dev.py`` 均按此方式使用）。
"""
from __future__ import annotations

import logging
import threading
import time
from collections import deque

from fastapi import Request
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sso_common import config
from sso_common.devkit import render
from sso_common.errors import SSOError

logger = logging.getLogger("idp.protocol")

#: 所有响应都必须带齐的四个安全响应头（Cache-Control 与 devkit 保持一致）。
SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class SecurityHeadersMiddleware:
    """给所有 HTTP 响应补齐四个安全响应头（覆盖同名已有值）。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RateLimitMiddleware:
    """按客户端 IP 的内存滑动窗口限流。

    - ``POST /login`` 使用 ``config.RATE_LIMIT_LOGIN``（10 次 / 60 秒）；
    - 其余请求使用 ``config.RATE_LIMIT_DEFAULT``（120 次 / 60 秒）；
    - 超限返回 429：JSON 路径（``/api/*``、``/serviceValidate`` 或 Accept 为
      JSON）返回 ``{"error": "RATE_LIMITED"}``，其余渲染 ``error.html``
      （code=RATE_LIMITED）；
    - 只认 TCP 对端 IP，不信任可被伪造的 ``X-Forwarded-For``；
    - 计数保存在进程内存、按中间件实例隔离；多 worker 部署需改用共享存储。
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._count = 0

    @staticmethod
    def _client_ip(scope: Scope) -> str:
        client = scope.get("client")
        return client[0] if client else "unknown"

    @staticmethod
    def _wants_json(scope: Scope) -> bool:
        """与 devkit 的异常响应保持一致：这些路径返回 JSON 而不是 HTML。"""
        path = scope.get("path", "")
        if path.startswith("/api/") or path == "/serviceValidate":
            return True
        accept = ""
        for name, value in scope.get("headers", ()):
            if name == b"accept":
                accept = value.decode("latin-1")
                break
        return "application/json" in accept and "text/html" not in accept

    def _allow(self, ip: str, bucket: str, limit: int, window: int) -> bool:
        """滑动窗口计数：放行返回 True，超限返回 False（超限请求不占名额）。"""
        now = time.monotonic()
        key = (ip, bucket)
        with self._lock:
            stamps = self._buckets.get(key)
            if stamps is None:
                stamps = deque()
                self._buckets[key] = stamps
            cutoff = now - window
            while stamps and stamps[0] <= cutoff:
                stamps.popleft()
            if len(stamps) >= limit:
                return False
            stamps.append(now)
            self._count += 1
            if self._count % 2048 == 0:
                self._sweep(now)
            return True

    def _sweep(self, now: float) -> None:
        """清理所有过期桶，防止大量一次性 IP 使内存无限增长（调用方持锁）。"""
        horizon = now - max(config.RATE_LIMIT_LOGIN[1], config.RATE_LIMIT_DEFAULT[1])
        for key in list(self._buckets):
            stamps = self._buckets[key]
            while stamps and stamps[0] <= horizon:
                stamps.popleft()
            if not stamps:
                del self._buckets[key]

    def _too_many(self, scope: Scope, window: int) -> Response:
        """构造 429 响应：JSON 路径返回 JSON，HTML 路径渲染 error.html。"""
        headers = {"Retry-After": str(window)}
        if self._wants_json(scope):
            headers["Cache-Control"] = "no-store"
            return JSONResponse({"error": "RATE_LIMITED"}, status_code=429, headers=headers)
        request = Request(scope)
        message = SSOError("RATE_LIMITED").message
        response = render(
            request,
            "error.html",
            {"code": "RATE_LIMITED", "message": message, "back_url": None},
            status_code=429,
        )
        response.headers.update(headers)
        return response

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        if method == "POST" and path == "/login":
            limit, window = config.RATE_LIMIT_LOGIN
            bucket = "login"
        else:
            limit, window = config.RATE_LIMIT_DEFAULT
            bucket = "default"

        ip = self._client_ip(scope)
        if self._allow(ip, bucket, limit, window):
            await self.app(scope, receive, send)
            return

        logger.warning(
            "触发限流 ip=%s bucket=%s method=%s path=%s", ip, bucket, method, path
        )
        response = self._too_many(scope, window)
        await response(scope, receive, send)
