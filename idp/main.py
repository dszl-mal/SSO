"""IdP 认证中心入口（M1 组装）。

职责：
- 挂载 M2/M3/M4 的 router 与 M3 的中间件；
- 任一模块尚未交付时通过 try/except ImportError 回退到 ``sso_common.stubs``，
  保证桩模式下也能跑通 /login → /serviceValidate → /logout 完整链路；
- 启动时初始化数据库并幂等创建演示账号。

环境变量 ``SSO_USE_STUBS=1`` 可强制使用桩实现（默认 auto：优先真实模块）。
``SSO_USE_STUBS=0`` 与默认行为一致（仍保留 ImportError 回退）。
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

import uvicorn
from sqlalchemy.orm import Session

from sso_common.db import SessionLocal, init_db
from sso_common.devkit import create_app

logger = logging.getLogger("idp")

BASE_DIR = Path(__file__).resolve().parent
_USE_STUBS = os.getenv("SSO_USE_STUBS", "0").strip().lower() in ("1", "true", "yes")


def _load_auth():
    if not _USE_STUBS:
        try:
            from idp.auth import router as auth_router_module
            from idp.auth import service as auth_service

            return auth_router_module.router, auth_service
        except ImportError as exc:  # M2 尚未交付
            logger.info("idp.auth 未就绪，回退 auth_stub：%s", exc)
    from sso_common.stubs import auth_stub

    return auth_stub.router, auth_stub


def _load_protocol():
    if not _USE_STUBS:
        try:
            from idp.protocol import router as protocol_router_module
            from idp.protocol import service as protocol_service

            return protocol_router_module.router, protocol_service
        except ImportError as exc:  # M3 尚未交付
            logger.info("idp.protocol 未就绪，回退 protocol_stub：%s", exc)
    from sso_common.stubs import protocol_stub

    return protocol_stub.router, protocol_stub


def _load_session():
    if not _USE_STUBS:
        try:
            from idp.session import router as session_router_module
            from idp.session import service as session_service

            return session_router_module.router, session_service
        except ImportError as exc:  # M4 尚未交付
            logger.info("idp.session 未就绪，回退 session_stub：%s", exc)
    from sso_common.stubs import session_stub

    return session_stub.router, session_stub


def _load_middlewares() -> list[tuple[type, bool]]:
    """返回 [(中间件类, 是否最外层)]；M3 未交付时返回空列表。"""
    if _USE_STUBS:
        return []
    try:
        from idp.protocol.middleware import (  # type: ignore[attr-defined]
            RateLimitMiddleware,
            SecurityHeadersMiddleware,
        )
    except (ImportError, AttributeError) as exc:
        logger.info("idp.protocol.middleware 未就绪，跳过安全中间件：%s", exc)
        return []
    return [(RateLimitMiddleware, False), (SecurityHeadersMiddleware, True)]


def _seed_demo_users(auth_service) -> None:
    db: Session = SessionLocal()
    try:
        auth_service.seed_demo_users(db)
    finally:
        db.close()


def build_app():
    """组装 FastAPI 应用（供模块导入与测试复用）。"""
    auth_router, auth_service = _load_auth()
    protocol_router, _protocol_service = _load_protocol()
    session_router, _session_service = _load_session()

    app = create_app(
        title="SSO Identity Provider",
        routers=[auth_router, protocol_router, session_router],
        templates_dir=str(BASE_DIR / "templates"),
        static_dir=str(BASE_DIR / "static"),
    )

    # add_middleware 后添加的位于更外层；先加限流，再加安全响应头
    for middleware_cls, _outer in _load_middlewares():
        app.add_middleware(middleware_cls)

    init_db()
    _seed_demo_users(auth_service)
    return app


app = build_app()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info", access_log=False)


if __name__ == "__main__":
    main()
