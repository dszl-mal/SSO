"""M2 真实路由 + M3 真实 csrf/service 的集成自测（M4 尚未交付，仍用桩）。"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from idp.auth.router import create_router as create_auth_router
from idp.protocol.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from idp.protocol.router import router as protocol_router
from sso_common import config
from sso_common.devkit import create_app
from sso_common.models import AuditLog, ServiceTicket
from sso_common.security import sha256_hex
from sso_common.stubs import session_stub

IDP_DIR = Path(__file__).resolve().parents[2]
A = config.APP_A_BASE
PASSWORD = "Strong@12345"
FORM = dict(
    username="newbie",
    email="newbie@example.org",
    password=PASSWORD,
    confirm_password=PASSWORD,
)


@pytest.fixture
def real_client(sessions: sessionmaker[Session]) -> Iterator[TestClient]:
    """idp.main 的等价组装：M2 真实路由（内部加载真实 M3 csrf/service）+ M3 路由 + M4 桩。"""
    app = create_app(
        title="M2 + M3 集成自测",
        routers=[protocol_router, create_auth_router(), session_stub.router],
        templates_dir=str(IDP_DIR / "templates"),
        static_dir=None,
    )
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    with TestClient(app, base_url=config.IDP_BASE, follow_redirects=False) as browser:
        yield browser


def test_register_form_csrf_flow(real_client: TestClient, db: Session) -> None:
    """缺 token / 错配 / 非 ASCII 的 POST /register 一律 403 并记 CSRF_REJECTED。"""
    page = real_client.get("/register")
    assert page.status_code == 200
    token = real_client.cookies[config.CSRF_COOKIE]
    assert f'name="csrf_token" value="{token}"' in page.text

    for submitted in (None, token + "x", "错误"):
        data = FORM if submitted is None else dict(FORM, csrf_token=submitted)
        res = real_client.post("/register", data=data)
        assert res.status_code == 403

    db.expire_all()
    logs = db.scalars(
        select(AuditLog).where(AuditLog.event_type == "CSRF_REJECTED").order_by(AuditLog.id)
    ).all()
    assert [(log.result, log.detail) for log in logs] == [
        ("failure", "missing_token"),
        ("failure", "cookie_mismatch"),
        ("failure", "missing_token"),
    ]
    assert all(log.ip == "testclient" for log in logs)

    # 同一 token 在失败后仍可用于重试（Cookie 未被破坏）。
    res = real_client.post("/register", data=dict(FORM, csrf_token=token))
    assert res.status_code == 302 and res.headers["location"] == "/portal"
    assert config.TGC_COOKIE in real_client.cookies


def test_register_to_service_validate_flow(
    real_client: TestClient, db: Session
) -> None:
    """注册 → 真实 ST → /serviceValidate 兑换 → 重放拒绝（M2+M3 全链路）。"""
    real_client.get("/register", params={"service": A})
    token = real_client.cookies[config.CSRF_COOKIE]
    res = real_client.post(
        "/register", data=dict(FORM, service=A, csrf_token=token)
    )
    assert res.status_code == 302
    url = urlsplit(res.headers["location"])
    assert url._replace(query="").geturl() == A + config.CALLBACK_PATH
    query = parse_qs(url.query)
    assert set(query) == {"ticket"}
    ticket = query["ticket"][0]
    assert ticket.startswith("ST-")

    # 数据库只保存哈希，不存在票据原文。
    db.expire_all()
    record = db.scalars(select(ServiceTicket)).one()
    assert record.ticket_hash == sha256_hex(ticket) and record.service == A
    assert ticket not in "\n".join(
        db.connection().connection.driver_connection.iterdump()
    )

    ok = real_client.get("/serviceValidate", params={"service": A, "ticket": ticket})
    body = ok.json()
    assert ok.status_code == 200 and body["ok"] is True
    assert body["user"]["username"] == "newbie" and body["user"]["role"] == "user"
    assert "password_hash" not in ok.text and PASSWORD not in ok.text

    again = real_client.get("/serviceValidate", params={"service": A, "ticket": ticket})
    assert again.json() == {"ok": False, "error": "TICKET_CONSUMED"}
