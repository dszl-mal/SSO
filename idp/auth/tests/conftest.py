"""M2 自测仅使用临时 SQLite 文件，服务与 HTTP 请求使用独立 Session。"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

# idp 是命名空间包，直接执行 pytest 时仓库根目录未必在搜索路径中。
ROOT = str(Path(__file__).resolve().parents[3])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture
def sessions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[sessionmaker[Session]]:
    """将公共库的初始化和请求依赖指向同一临时库，结束时释放连接。"""
    from sso_common import db as database

    engine = create_engine(f"sqlite:///{(tmp_path / 'auth.db').as_posix()}")
    event.listen(engine, "connect", lambda conn, _: conn.execute("PRAGMA foreign_keys=ON"))
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    database.init_db()
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture
def db(sessions: sessionmaker[Session]) -> Iterator[Session]:
    """为一个用例提供数据库会话。"""
    with sessions() as session:
        yield session


@pytest.fixture
def client(sessions: sessionmaker[Session]) -> Iterator[TestClient]:
    """在配置的 IdP 域名下测试独立应用，保留 302 供断言。"""
    from idp.auth.dev import build_app
    from sso_common import config

    with TestClient(build_app(), base_url=config.IDP_BASE, follow_redirects=False) as browser:
        yield browser
