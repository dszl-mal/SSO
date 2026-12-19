"""用户与认证服务。公共库的 write_audit 会一并提交本次用户变更。"""

from __future__ import annotations

from datetime import timedelta
from typing import NoReturn

from sqlalchemy import case, or_, select, update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from sso_common import config
from sso_common.audit import write_audit
from sso_common.errors import AuthError
from sso_common.models import User, utcnow
from sso_common.security import gen_token, hash_password, verify_password

# 未知用户也执行一次同规格的 Argon2 校验，避免查询未命中时立即返回。
_DUMMY_HASH = hash_password(gen_token())


def validate_password_strength(password: str) -> list[str]:
    """按配置顺序返回口令未满足的规则文案，空列表表示合规。"""
    checks = (
        len(password) >= config.PASSWORD_MIN_LEN,
        any(c.isupper() for c in password),
        any(c.islower() for c in password),
        any(c.isdigit() for c in password),
        any(c.isprintable() and not c.isalnum() and not c.isspace() for c in password),
    )
    return [rule for rule, met in zip(config.PASSWORD_RULES, checks, strict=True) if not met]


def _reject(
    db: Session,
    event: str,
    code: str,
    ip: str,
    *,
    username: str | None = None,
    user_id: int | None = None,
    message: str | None = None,
) -> NoReturn:
    write_audit(db, event, result="failure", user_id=user_id, username=username, ip=ip, detail=code)
    raise AuthError(code, message)


def _check_strength(
    db: Session,
    event: str,
    password: str,
    ip: str,
    username: str,
    user_id: int | None = None,
) -> None:
    missing = validate_password_strength(password)
    if missing:
        _reject(
            db,
            event,
            "WEAK_PASSWORD",
            ip,
            username=username,
            user_id=user_id,
            message="密码不符合口令策略，请满足以下规则：" + "、".join(missing),
        )


def register_user(db: Session, *, username: str, email: str, password: str, ip: str) -> User:
    """用用户名、邮箱、口令注册普通用户，记录来源 IP 并返回用户。

    重名、邮箱冲突或弱口令分别抛 USER_EXISTS、EMAIL_EXISTS、WEAK_PASSWORD。
    """
    _check_strength(db, "REGISTER", password, ip, username)
    user = User(
        username=username,
        email=email,
        display_name=username,
        password_hash=hash_password(password),
        role="user",
    )
    db.add(user)
    try:
        # 由数据库唯一约束仲裁并发注册。出错后先回滚，才能查询冲突并记审计。
        db.flush()
    except IntegrityError:
        db.rollback()
        if db.scalar(select(User.id).where(User.username == username)) is not None:
            _reject(db, "REGISTER", "USER_EXISTS", ip, username=username)
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            _reject(db, "REGISTER", "EMAIL_EXISTS", ip, username=username)
        raise
    write_audit(db, "REGISTER", result="success", user_id=user.id, username=username, ip=ip)
    return user


def authenticate(db: Session, *, username: str, password: str, ip: str) -> User:
    """校验用户名和口令，记录来源 IP，成功返回用户并重置失败计数。

    失败抛 INVALID_CREDENTIALS、ACCOUNT_LOCKED 或 ACCOUNT_DISABLED。
    """
    user = db.scalar(
        select(User).where(User.username == username).execution_options(populate_existing=True)
    )
    if user is None:
        verify_password(password, _DUMMY_HASH)
        _reject(db, "LOGIN_FAIL", "INVALID_CREDENTIALS", ip, username=username[:64])

    def fail(code: str, event: str = "LOGIN_FAIL") -> NoReturn:
        _reject(db, event, code, ip, username=username, user_id=user.id)

    if not user.is_active:
        fail("ACCOUNT_DISABLED")
    if user.locked_until and user.locked_until > utcnow():
        fail("ACCOUNT_LOCKED")

    valid = verify_password(password, user.password_hash)
    now = utcnow()
    # 校验期间可能有其他请求改密、停用或锁定此账号。条件更新避免覆盖新状态。
    stmt = update(User).where(
        User.id == user.id,
        User.is_active.is_(True),
        User.password_hash == user.password_hash,
        or_(User.locked_until.is_(None), User.locked_until <= now),
    )
    if valid:
        stmt = stmt.values(failed_attempts=0, locked_until=None, last_login_at=now)
    else:
        # SQL 内递增，避免并发错密丢计数。通过上面的条件后，非空锁定时间必已过期。
        attempts = case((User.locked_until.is_not(None), 1), else_=User.failed_attempts + 1)
        deadline = now + timedelta(seconds=config.LOGIN_LOCK_SECONDS)
        stmt = stmt.values(
            failed_attempts=attempts,
            locked_until=case((attempts >= config.LOGIN_MAX_FAILS, deadline)),
        )
    result = db.execute(stmt.execution_options(synchronize_session=False))
    db.refresh(user)
    if not user.is_active:
        fail("ACCOUNT_DISABLED")
    if user.locked_until and user.locked_until > now:
        fail("ACCOUNT_LOCKED", "ACCOUNT_LOCKED" if result.rowcount else "LOGIN_FAIL")
    if not valid or not result.rowcount:
        fail("INVALID_CREDENTIALS")
    write_audit(db, "LOGIN_SUCCESS", result="success", user_id=user.id, username=username, ip=ip)
    return user


def change_password(
    db: Session,
    *,
    user_id: int,
    old_password: str,
    new_password: str,
    ip: str,
) -> None:
    """核对指定用户的原密码后更新口令，按 IP 审计，无返回值。

    失败抛 USER_NOT_FOUND、WRONG_OLD_PASSWORD 或 WEAK_PASSWORD。
    """
    user = get_user(db, user_id)
    if user is None:
        _reject(db, "PASSWORD_CHANGED", "USER_NOT_FOUND", ip, user_id=user_id)

    def wrong_password() -> NoReturn:
        _reject(
            db,
            "PASSWORD_CHANGED",
            "WRONG_OLD_PASSWORD",
            ip,
            user_id=user_id,
            username=user.username,
        )

    if not verify_password(old_password, user.password_hash):
        wrong_password()
    _check_strength(db, "PASSWORD_CHANGED", new_password, ip, user.username, user_id)
    # 两个请求可能同时通过旧密码校验，只有原哈希仍然有效时才能覆盖。
    result = db.execute(
        update(User)
        .where(User.id == user_id, User.password_hash == user.password_hash)
        .values(password_hash=hash_password(new_password))
    )
    if not result.rowcount:
        db.refresh(user)
        wrong_password()
    write_audit(
        db, "PASSWORD_CHANGED", result="success", user_id=user_id, username=user.username, ip=ip
    )


def get_user(db: Session, user_id: int) -> User | None:
    """按主键查询用户，不存在时返回 None。"""
    return db.get(User, user_id)


def to_public_dict(user: User) -> dict:
    """将用户转换为契约规定的五个公开字段，排除凭据与账号状态。"""
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "display_name": user.display_name or user.username,
        "role": user.role,
    }


def seed_demo_users(db: Session) -> None:
    """幂等补齐配置中的演示用户，保留已有账号的密码和角色，无返回值。"""
    for item in config.DEMO_USERS:
        name = item["username"]
        if db.scalar(select(User.id).where(User.username == name)) is None:
            db.execute(
                insert(User)
                .values(
                    username=name,
                    email=item["email"],
                    display_name=name,
                    role=item["role"],
                    password_hash=hash_password(item["password"]),
                )
                .on_conflict_do_nothing()
            )
    db.commit()
