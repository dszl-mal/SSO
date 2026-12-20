"""运行 python -m idp.protocol.dev，使用 M3 实现和 M1 提供的 M2、M4 桩路由。"""
from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI

from idp.protocol.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from idp.protocol.router import router as protocol_router
from sso_common import config
from sso_common import db as database
from sso_common.devkit import create_app
from sso_common.stubs import auth_stub, session_stub


def build_app() -> FastAPI:
    """组装独立开发应用：M3 路由 + 安全中间件 + M2/M4 桩路由，返回 FastAPI 实例。"""
    base = Path(__file__).resolve().parents[1]
    app = create_app(
        title="SSO 协议与安全（独立开发）",
        routers=[protocol_router, auth_stub.router, session_stub.router],
        templates_dir=str(base / "templates"),
        static_dir=str(base / "static"),
    )
    # add_middleware 后添加的位于更外层：先加限流，再加安全响应头（与 idp/main.py 一致）。
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    with database.SessionLocal() as db:
        auth_stub.seed_demo_users(db)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    port = urlsplit(config.IDP_BASE).port
    assert port is not None
    uvicorn.run(build_app(), host="127.0.0.1", port=port, access_log=False)
