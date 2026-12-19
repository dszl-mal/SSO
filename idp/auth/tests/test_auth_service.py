"""认证契约、持久化和审计测试。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from idp.auth import service as auth
from sso_common import config
from sso_common.errors import AuthError
from sso_common.models import AuditLog, User, utcnow
from sso_common.security import verify_password

IP = "192.0.2.1"
PASSWORD = "Strong@12345"
NEW_PASSWORD = "Changed!654321"


@pytest.fixture
def user(db: Session) -> User:
    """注册供本用例使用的普通用户。"""
    return auth.register_user(
        db, username="tester", email="tester@example.org", password=PASSWORD, ip=IP
    )


def _login_error(db: Session, name: str, password: str) -> AuthError:
    with pytest.raises(AuthError) as error:
        auth.authenticate(db, username=name, password=password, ip=IP)
    return error.value


@pytest.mark.parametrize(
    ("password", "missing"),
    [
        ("", [0, 1, 2, 3, 4]),
        ("123456", [0, 1, 2, 4]),
        ("password", [0, 1, 3, 4]),
        ("Abcdefg1!", [0]),
        ("abcdefghi1!", [1]),
        ("ABCDEFGHI1!", [2]),
        ("Abcdefghi!", [3]),
        ("Abcdefghi1", [4]),
        ("Abcdefgh1 ", [4]),
        ("Abcdefgh1!", []),
    ],
)
def test_strength(password: str, missing: list[int]) -> None:
    """单项、组合及长度边界按配置顺序列出缺失规则。"""
    assert auth.validate_password_strength(password) == [config.PASSWORD_RULES[i] for i in missing]


def test_registration(db: Session, user: User) -> None:
    """注册后只公开五个字段，口令以带盐 Argon2 哈希持久化。"""
    db.expire_all()
    assert auth.get_user(db, user.id) is user
    assert auth.to_public_dict(user) == {
        "id": user.id,
        "username": "tester",
        "email": "tester@example.org",
        "role": "user",
        "display_name": "tester",
    }
    assert user.password_hash.startswith("$argon2") and verify_password(
        PASSWORD, user.password_hash
    )
    other = auth.register_user(
        db, username="other", email="other@example.org", password=PASSWORD, ip=IP
    )
    assert user.password_hash != other.password_hash
    assert PASSWORD not in "\n".join(db.connection().connection.driver_connection.iterdump())
    assert db.scalar(select(AuditLog).where(AuditLog.user_id == user.id)).event_type == "REGISTER"


@pytest.mark.parametrize(
    ("name", "email", "password", "code"),
    [
        ("tester", "other@example.org", PASSWORD, "USER_EXISTS"),
        ("other", "tester@example.org", PASSWORD, "EMAIL_EXISTS"),
        ("other", "other@example.org", "123456", "WEAK_PASSWORD"),
    ],
)
def test_rejected_registration(
    db: Session,
    user: User,
    name: str,
    email: str,
    password: str,
    code: str,
) -> None:
    """重复或弱口令注册不增加账号，回滚后仍能记录失败。"""
    with pytest.raises(AuthError) as err:
        auth.register_user(db, username=name, email=email, password=password, ip=IP)
    assert err.value.code == code
    assert db.scalars(select(User)).all() == [user]
    log = db.scalars(select(AuditLog).where(AuditLog.result == "failure")).one()
    assert (log.event_type, log.detail, log.ip) == ("REGISTER", code, IP)


def test_login_and_enumeration(db: Session, user: User) -> None:
    """未知账号与错密对外一致，正确登录重置计数并更新时间。"""
    unknown = _login_error(db, "unknown", "incorrect")
    wrong = _login_error(db, user.username, "incorrect")
    assert unknown.code == wrong.code == "INVALID_CREDENTIALS"
    assert unknown.message == wrong.message and unknown.http_status == wrong.http_status == 401
    assert user.failed_attempts == 1 and user.last_login_at is None
    before = utcnow()
    assert auth.authenticate(db, username=user.username, password=PASSWORD, ip=IP) is user
    assert user.failed_attempts == 0 and before <= user.last_login_at <= utcnow()
    logs = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    assert [entry.event_type for entry in logs] == [
        "REGISTER",
        "LOGIN_FAIL",
        "LOGIN_FAIL",
        "LOGIN_SUCCESS",
    ]
    assert all(entry.ip == IP for entry in logs)
    assert logs[1].user_id is None and logs[2].user_id == user.id


def test_lock_and_expiry(db: Session, user: User, monkeypatch: pytest.MonkeyPatch) -> None:
    """第五次锁定，第六次正确也拒绝，到期后重新计数。"""
    start = utcnow()
    monkeypatch.setattr(auth, "utcnow", lambda: start)
    for n in range(1, config.LOGIN_MAX_FAILS + 1):
        code = "ACCOUNT_LOCKED" if n == config.LOGIN_MAX_FAILS else "INVALID_CREDENTIALS"
        assert _login_error(db, user.username, "wrong").code == code
        assert user.failed_attempts == n
    deadline = start + timedelta(seconds=config.LOGIN_LOCK_SECONDS)
    assert user.locked_until == deadline
    monkeypatch.setattr(auth, "utcnow", lambda: deadline - timedelta(seconds=1))
    assert _login_error(db, user.username, PASSWORD).code == "ACCOUNT_LOCKED"
    assert user.locked_until == deadline and user.last_login_at is None
    assert (
        db.scalars(select(AuditLog).where(AuditLog.event_type == "ACCOUNT_LOCKED")).one().result
        == "failure"
    )
    monkeypatch.setattr(auth, "utcnow", lambda: deadline)
    assert _login_error(db, user.username, "wrong").code == "INVALID_CREDENTIALS"
    assert user.failed_attempts == 1 and user.locked_until is None
    auth.authenticate(db, username=user.username, password=PASSWORD, ip=IP)
    assert user.failed_attempts == 0 and user.last_login_at == deadline


def test_concurrent_failures(sessions: sessionmaker[Session], db: Session, user: User) -> None:
    """多个独立请求同时失败时，数据库计数不能丢失。"""
    name = user.username

    def attempt(_: int) -> str:
        with sessions() as session:
            return _login_error(session, name, "wrong").code

    with ThreadPoolExecutor(max_workers=3) as workers:
        codes = list(workers.map(attempt, range(config.LOGIN_MAX_FAILS)))
    db.refresh(user)
    assert codes.count("ACCOUNT_LOCKED") == 1
    assert user.failed_attempts == config.LOGIN_MAX_FAILS and user.locked_until is not None


def test_disabled_user(db: Session, user: User) -> None:
    """停用账号使用正确密码也不可登录。"""
    user.is_active = False
    db.commit()
    assert _login_error(db, user.username, PASSWORD).code == "ACCOUNT_DISABLED"
    assert user.last_login_at is None and user.failed_attempts == 0


def test_password_change(db: Session, user: User) -> None:
    """失败保留原哈希，成功后只有新密码可用，所有分支均审计。"""
    original = user.password_hash
    for uid, old, new, code in [
        (user.id + 1, PASSWORD, NEW_PASSWORD, "USER_NOT_FOUND"),
        (user.id, "incorrect", NEW_PASSWORD, "WRONG_OLD_PASSWORD"),
        (user.id, PASSWORD, "password", "WEAK_PASSWORD"),
    ]:
        with pytest.raises(AuthError) as err:
            auth.change_password(db, user_id=uid, old_password=old, new_password=new, ip=IP)
        assert err.value.code == code and user.password_hash == original
    auth.change_password(
        db, user_id=user.id, old_password=PASSWORD, new_password=NEW_PASSWORD, ip=IP
    )
    assert _login_error(db, user.username, PASSWORD).code == "INVALID_CREDENTIALS"
    assert auth.authenticate(db, username=user.username, password=NEW_PASSWORD, ip=IP) is user
    events = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "PASSWORD_CHANGED").order_by(AuditLog.id)
    ).all()
    assert [row.result for row in events] == ["failure"] * 3 + ["success"]
    dump = "\n".join(db.connection().connection.driver_connection.iterdump())
    assert all(secret not in dump for secret in [PASSWORD, NEW_PASSWORD, "incorrect"])


def test_stale_password_change(sessions: sessionmaker[Session], db: Session, user: User) -> None:
    """另一个会话先改密后，仍持有旧用户对象的请求不能覆盖新密码。"""
    with sessions() as other:
        auth.change_password(
            other, user_id=user.id, old_password=PASSWORD, new_password=NEW_PASSWORD, ip=IP
        )
    with pytest.raises(AuthError) as err:
        auth.change_password(
            db, user_id=user.id, old_password=PASSWORD, new_password="Other@98765", ip=IP
        )
    assert err.value.code == "WRONG_OLD_PASSWORD"
    db.refresh(user)
    assert verify_password(NEW_PASSWORD, user.password_hash)


def test_seed_is_idempotent(db: Session) -> None:
    """重复启动不会新增演示账号或重置改过的密码。"""
    auth.seed_demo_users(db)
    users = db.scalars(select(User).order_by(User.id)).all()
    assert [(u.username, u.role) for u in users] == [
        (d["username"], d["role"]) for d in config.DEMO_USERS
    ]
    first = users[0]
    auth.change_password(
        db,
        user_id=first.id,
        old_password=config.DEMO_USERS[0]["password"],
        new_password=NEW_PASSWORD,
        ip=IP,
    )
    auth.seed_demo_users(db)
    db.expire_all()
    assert db.scalars(select(User).order_by(User.id)).all() == users
    assert verify_password(NEW_PASSWORD, first.password_hash)
