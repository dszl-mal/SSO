"""一个客户端实例绑定一个白名单 service。"""

import os
import re
from urllib.parse import urlencode

import httpx

from sso_common import config
from sso_common.errors import TicketError
from sso_common.http_client import request_json

_ERRORS = {"INVALID_SERVICE", "INVALID_TICKET", "TICKET_EXPIRED",
           "TICKET_CONSUMED", "SERVICE_MISMATCH"}


class SSOClient:
    """通过认证中心兑换票据，不从浏览器读取用户资料。"""

    def __init__(self, service: str) -> None:
        self.service = service.rstrip("/")
        if self.service not in config.SERVICE_WHITELIST:
            raise TicketError("INVALID_SERVICE")
        query = urlencode({"service": self.service})
        self.login_url = f"{config.IDP_BASE}/login?{query}"
        self.logout_url = f"{config.IDP_BASE}/logout?{query}"

    def validate_ticket(self, ticket: str) -> dict:
        """用票据换取 user 和 sid，失败抛 TicketError（§3.4 错误码）。"""
        if not ticket.strip():
            raise TicketError("INVALID_TICKET")
        if os.getenv("SSO_IDP_STUB") == "1":
            from .dev_stub import fake_identity
            return fake_identity()

        try:
            status, data = request_json(
                "GET", f"{config.IDP_BASE}/serviceValidate",
                params={"service": self.service, "ticket": ticket},
            )
        except (httpx.HTTPError, ValueError, OSError):
            raise TicketError("INVALID_TICKET") from None
        if status != 200 or not isinstance(data, dict):
            raise TicketError("INVALID_TICKET")
        if data.get("ok") is not True:
            code = data.get("error")
            raise TicketError(code if isinstance(code, str) and code in _ERRORS else "INVALID_TICKET")

        user, sid = data.get("user"), data.get("sid")
        fields = ("username", "email", "role")
        if (not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", sid)
                or not isinstance(user, dict) or type(user.get("id")) is not int
                or not all(isinstance(user.get(k), str) for k in fields)
                or not user["username"] or not user["role"]
                or not isinstance(user.get("display_name"), (str, type(None)))):
            raise TicketError("INVALID_TICKET")
        public = {k: user[k] for k in ("id", *fields)}
        public["display_name"] = user.get("display_name") or user["username"]
        return {"user": public, "sid": sid}
