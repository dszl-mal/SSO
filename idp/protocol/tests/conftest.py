"""M3 自测仅使用临时 SQLite 文件，服务与 HTTP 请求使用独立 Session。"""
from __future__ import annotations

import sys
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

# idp 是命名空间包，直接执行 pytest 时仓库根目录未必在搜索路径中。
ROOT = str(Path(__file__).resolve().parents[3])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from sso_common import config  # noqa: E402
from sso_common.models import TgcSession, User, utcnow  # noqa: E402
from sso_common.security import gen_token, sha256_hex  # noqa: E402

IP = "192.0.2.7"


@pytest.fixture
def sessions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[sessionmaker[Session]]:
    """将公共库的初始化和请求依赖指向同一临时库，结束时释放连接。"""
    from sso_common import db as database

    engine = create_engine(f"sqlite:///{(tmp_path / 'protocol.db').as_posix()}")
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
def user(db: Session) -> User:
    """创建供票据挂靠的普通用户（口令哈希不属于 M3 的测试范围）。"""
    row = User(
        username="tester",
        email="tester@example.org",
        password_hash="not-used-by-protocol-tests",
        display_name="tester",
        role="user",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@pytest.fixture
def tgc(db: Session, user: User) -> TgcSession:
    """创建一张供 ServiceTicket 外键引用及 M4 桩登记局部会话的全局会话行。"""
    now = utcnow()
    row = TgcSession(
        tgc_hash=sha256_hex(gen_token()),
        user_id=user.id,
        created_at=now,
        last_active_at=now,
        expires_at=now + timedelta(seconds=config.TGC_TTL),
        ip=IP,
        user_agent="pytest",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@pytest.fixture
def client(sessions: sessionmaker[Session]) -> Iterator[TestClient]:
    """在配置的 IdP 域名下测试 M3 独立开发应用，保留 302 供断言。"""
    from idp.protocol.dev import build_app

    with TestClient(build_app(), base_url=config.IDP_BASE, follow_redirects=False) as browser:
        yield browser
