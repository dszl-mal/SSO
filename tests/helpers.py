"""从实际登录表单取出 CSRF 并检查回调契约。"""

from html.parser import HTMLParser
from urllib.parse import urlsplit

import httpx

from sso_common import config

DEMO_USER = config.DEMO_USERS[0]
IP = "192.0.2.7"


class _LoginForm(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tokens: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        token = fields.get("value")
        if tag == "input" and fields.get("name") == "csrf_token" and token:
            self.tokens.append(token)


def login_form(client: httpx.Client, service: str = "", *, renew: bool = False) -> dict[str, str]:
    """访问 IdP 登录页并返回可提交的表单字段。"""
    params = {"service": service} if service else {}
    if renew:
        params["renew"] = "true"
    page = client.get(f"{config.IDP_BASE}/login", params=params)
    assert page.status_code == 200
    form = _LoginForm()
    form.feed(page.text)
    assert len(form.tokens) == 1, "登录页应提供一个 csrf_token"
    assert config.CSRF_COOKIE in client.cookies
    return {"username": DEMO_USER["username"], "password": DEMO_USER["password"],
            "service": service, "csrf_token": form.tokens[0]}


def callback_url(response: httpx.Response, service: str) -> httpx.URL:
    """验证 302 指向约定应用的回调地址，查询串只有一个 ST。"""
    assert response.status_code == 302
    location = httpx.URL(response.headers["location"])
    assert (location.scheme, location.netloc, location.path) == (
        "http", urlsplit(service).netloc.encode(), config.CALLBACK_PATH
    )
    assert not location.userinfo and not location.fragment
    assert set(location.params) == {"ticket"}
    tickets = location.params.get_list("ticket")
    assert len(tickets) == 1
    assert tickets[0].startswith("ST-") and len(tickets[0]) > 3, "回调须携带 ST"
    return location
