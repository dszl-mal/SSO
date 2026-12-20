"""认证模块公共函数的错误码和状态边界。"""

import pytest
from sqlalchemy.orm import Session

from idp.auth import service
from sso_common.errors import AuthError
from sso_common.models import User
from tests.helpers import IP

CURRENT_PASSWORD = "QA!Password2026"
NEXT_PASSWORD = "QA!Changed2026"


@pytest.mark.parametrize(
    ("username", "email", "code"),
    [("qa-user", "other@example.test", "USER_EXISTS"),
     ("other", "qa-user@example.test", "EMAIL_EXISTS")],
)
def test_registration_uniqueness(db: Session, user: User, username: str, email: str, code: str) -> None:
    """用户名与邮箱冲突分别返回约定错误码。"""
    with pytest.raises(AuthError) as caught:
        service.register_user(db, username=username, email=email, password=NEXT_PASSWORD, ip=IP)
    assert caught.value.code == code


@pytest.mark.parametrize("known_user", [True, False], ids=["known-user", "unknown-user"])
def test_bad_credentials_share_error(db: Session, user: User, known_user: bool) -> None:
    """已注册和未注册账号的错误口令使用同一错误码。"""
    username = user.username if known_user else "unknown-qa-user"
    with pytest.raises(AuthError) as caught:
        service.authenticate(db, username=username, password="incorrect input", ip=IP)
    assert caught.value.code == "INVALID_CREDENTIALS"


def test_password_change_and_public_profile(db: Session, user: User) -> None:
    """改密先校验原口令，改密后认证新口令并收敛公开字段。"""
    with pytest.raises(AuthError) as wrong:
        service.change_password(db, user_id=user.id, old_password="incorrect input",
                                new_password=NEXT_PASSWORD, ip=IP)
    assert wrong.value.code == "WRONG_OLD_PASSWORD"
    service.change_password(db, user_id=user.id, old_password=CURRENT_PASSWORD,
                            new_password=NEXT_PASSWORD, ip=IP)
    with pytest.raises(AuthError) as old:
        service.authenticate(db, username=user.username, password=CURRENT_PASSWORD, ip=IP)
    assert old.value.code == "INVALID_CREDENTIALS"
    signed_in = service.authenticate(db, username=user.username, password=NEXT_PASSWORD, ip=IP)
    assert signed_in.failed_attempts == 0
    assert signed_in.last_login_at is not None
    assert service.to_public_dict(signed_in) == {
        "id": user.id, "username": user.username, "email": user.email,
        "display_name": user.display_name, "role": "user",
    }
