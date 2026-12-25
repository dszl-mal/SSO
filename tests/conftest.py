"""M7 测试使用临时数据库并默认跳过真实网络用例。"""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from sso_common import config, db as database
from sso_common.models import User
from tests.helpers import IP


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """只有显式使用 -m e2e 才运行真实网络用例。"""
    if config.getoption("markexpr").strip() == "e2e":
        return
    for item in items:
        if item.get_closest_marker("e2e"):
            item.add_marker(pytest.mark.skip(reason="真实三服务验收需显式使用 -m e2e"))


@pytest.fixture
def sqlite_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """将公共初始化和请求会话都绑定到按用例隔离的 SQLite。"""
    engine = create_engine(f"sqlite:///{(tmp_path / 'sso.db').as_posix()}")
    event.listen(engine, "connect", lambda conn, _: conn.execute("PRAGMA foreign_keys=ON"))
    monkeypatch.setattr(database, "engine", engine)
    # 保留已在集成入口导入的同一个 sessionmaker。
    monkeypatch.setitem(database.SessionLocal.kw, "bind", engine)
    try:
        database.init_db()
        yield
    finally:
        engine.dispose()


@pytest.fixture
def db(sqlite_db: None) -> Iterator[Session]:
    """提供一个访问该用例临时库的数据库会话。"""
    with database.SessionLocal() as session:
        yield session


@pytest.fixture
def idp_client(sqlite_db: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """通过正式组装入口启动真实 IdP 路由，保留 302 供断言。"""
    monkeypatch.setenv("SSO_USE_STUBS", "0")
    from idp import main

    monkeypatch.setattr(main, "_USE_STUBS", False)
    app = main.build_app()
    assert {"idp.auth.router", "idp.protocol.router", "idp.session.router"} <= {
        getattr(getattr(route, "endpoint", None), "__module__", "") for route in app.routes
    }, "IdP 集成测试要求真实路由全部就绪"
    with TestClient(app, base_url=config.IDP_BASE, follow_redirects=False) as client:
        yield client


@pytest.fixture
def user(db: Session) -> User:
    """通过公共注册服务创建普通用户。"""
    from idp.auth.service import register_user

    return register_user(db, username="qa-user", email="qa-user@example.test",
                         password="QA!Password2026", ip=IP)
