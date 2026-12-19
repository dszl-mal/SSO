"""运行 python -m idp.auth.dev，使用 M2 实现和 M3、M4 开发桩。"""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI

from idp.auth.router import create_router
from idp.auth.service import seed_demo_users
from sso_common import config, db as database
from sso_common.devkit import create_app
from sso_common.stubs import protocol_stub, session_stub


def build_app() -> FastAPI:
    """组装独立开发应用，初始化演示账号，返回 FastAPI 实例。"""
    base = Path(__file__).resolve().parents[1]
    app = create_app(
        title="SSO 用户与认证（独立开发）",
        routers=[create_router(use_stubs=True), protocol_stub.router, session_stub.router],
        templates_dir=str(base / "templates"),
        static_dir=str(base / "static"),
    )
    with database.SessionLocal() as db:
        seed_demo_users(db)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    port = urlsplit(config.IDP_BASE).port
    assert port is not None
    uvicorn.run(build_app(), host="127.0.0.1", port=port, access_log=False)
