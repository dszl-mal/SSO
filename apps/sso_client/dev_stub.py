"""联调前显式启用的 SDK 开发桩。"""

from sso_common.security import gen_token


def fake_identity() -> dict:
    """返回固定普通用户和独立随机 sid，不从票据推断身份。"""
    return {
        "user": {"id": 1, "username": "alice", "display_name": "alice",
                 "email": "alice@example.com", "role": "user"},
        "sid": gen_token(),
    }
