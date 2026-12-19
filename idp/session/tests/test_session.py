"""仅在测试期间注入契约替身，不写入共享包、模板或项目数据库。"""
import hashlib
import json
import secrets
import sys
from datetime import datetime, timedelta
from importlib import import_module
from types import ModuleType, SimpleNamespace
from typing import Iterator
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from sqlalchemy import Boolean, Column, DateTime, Integer, String, create_engine, select
from sqlalchemy.orm import Session, declarative_base
from sqlalchemy.pool import StaticPool

A, B = "http://app1.test:8001", "http://app2.test:8002"
IP = "192.0.2.1"
FORM = {"username": "alice", "password": "test-input", "csrf_token": "fixture"}
Base = declarative_base()


class _Tgc(Base):
    __tablename__ = "tgc_sessions"
    id = Column(Integer, primary_key=True)
    tgc_hash = Column(String, unique=True)
    user_id = Column(Integer)
    ip = Column(String)
    user_agent = Column(String)
    created_at = Column(DateTime)
    last_active_at = Column(DateTime)
    expires_at = Column(DateTime)
    revoked = Column(Boolean)
    revoked_at = Column(DateTime)


class _App(Base):
    __tablename__ = "app_sessions"
    id = Column(Integer, primary_key=True)
    sid = Column(String, unique=True)
    service = Column(String)
    user_id = Column(Integer)
    tgc_session_id = Column(Integer)
    created_at = Column(DateTime)
    expires_at = Column(DateTime)
    ip = Column(String)
    revoked = Column(Boolean)
    revoked_at = Column(DateTime)


class _ST(Base):
    __tablename__ = "service_tickets"
    id = Column(Integer, primary_key=True)
    tgc_session_id = Column(Integer)
    consumed_at = Column(DateTime)
    expires_at = Column(DateTime)


class _Error(Exception):
    def __init__(self, code: str) -> None:
        self.code = self.message = code


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    """返回独立数据库、HTTP 客户端与可检查调用参数的契约替身。"""
    engine = create_engine("sqlite://", poolclass=StaticPool,
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    db = Session(engine)
    audit, sign = Mock(), Mock(return_value="sha256=fixture")
    common = ModuleType("sso_common")
    monkeypatch.setitem(sys.modules, "sso_common", common)

    def module(name: str, **attrs: object) -> ModuleType:
        obj = ModuleType("sso_common." + name)
        vars(obj).update(attrs)
        monkeypatch.setitem(sys.modules, obj.__name__, obj)
        setattr(common, name, obj)
        return obj

    module("config", TGC_COOKIE="SSO_TGC", TGC_TTL=28800, TGC_IDLE_TTL=7200,
           APP_SESSION_TTL=28800, CALLBACK_PATH="/sso/callback", APPS=[],
           LOGOUT_NOTIFY_PATH="/sso/logout-notify", SERVICE_WHITELIST={A, B})
    module("models", TgcSession=_Tgc, AppSession=_App, ServiceTicket=_ST)
    module("security", gen_token=secrets.token_urlsafe, sign_notify_body=sign,
           sha256_hex=lambda raw: hashlib.sha256(raw.encode()).hexdigest())
    module("audit", write_audit=audit)
    module("db", get_db=lambda: db)
    module("errors", AuthError=_Error, SessionError=_Error, TicketError=_Error, CSRFError=_Error)

    def render(request: object, template: str, context: dict, status_code: int = 200) -> Response:
        return Response(json.dumps([template, context], default=str), status_code)

    module("devkit", render=render)
    # 单独加载被测包，避免给同一次 pytest 中的其他模块留下替身。
    from importlib.util import module_from_spec, spec_from_file_location
    from pathlib import Path
    spec = spec_from_file_location("_m4_test", Path(__file__).parents[1] / "__init__.py")
    package = module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "_m4_test", package)
    for name in ("router", "service", "notify"):
        monkeypatch.setitem(sys.modules, "_m4_test." + name, None)
        del sys.modules["_m4_test." + name]
    r = import_module("_m4_test.router")
    app = FastAPI()
    app.include_router(r.router)
    user = SimpleNamespace(id=1)
    auth, protocol, csrf = Mock(), Mock(), Mock()
    auth.authenticate.return_value = auth.get_user.return_value = user
    auth.to_public_dict.return_value = {"id": 1, "username": "alice"}
    protocol.normalize_service.side_effect = lambda url: url.rstrip("/")
    protocol.issue_service_ticket.side_effect = ["ST-test-A", "ST-test-B"]
    protocol.is_service_allowed.side_effect = lambda url: url in {A, B}

    def issue(request: object, response: Response) -> str:
        response.set_cookie("SSO_CSRF", "fixture", httponly=True)
        return "fixture"

    csrf.issue_csrf.side_effect = issue
    app.dependency_overrides[r._modules] = lambda: r._Modules(auth, protocol, csrf)
    post = Mock(return_value=httpx.Response(200, json={"ok": True}))
    monkeypatch.setattr(r.notify.httpx, "post", post)
    with TestClient(app, base_url="http://sso.test:8000", follow_redirects=False) as client:
        yield SimpleNamespace(c=client, db=db, s=r.sessions, post=post, audit=audit,
                              sign=sign, auth=auth, protocol=protocol, csrf=csrf)
    db.close()
    engine.dispose()


def _login(e: SimpleNamespace) -> Response:
    return e.c.post("/login", data={**FORM, "service": A})


def _register(e: SimpleNamespace, service: str, parent: int = 1, uid: int = 1) -> str:
    return e.s.register_app_session(e.db, tgc_session_id=parent, user_id=uid,
                                    service=service, ip=IP)


def test_login_sso_renew(env: SimpleNamespace) -> None:
    """首次登录、跨应用免登、强制重认证与门户。"""
    e = env
    page = e.c.get("/login", params={"service": A})
    assert page.status_code == 200 and page.json()[0] == "login.html"
    assert page.cookies["SSO_CSRF"] == page.json()[1]["csrf_token"]
    res = _login(e)
    assert res.status_code == 302 and res.headers["location"] == A + "/sso/callback?ticket=ST-test-A"
    for part in ("HttpOnly", "Max-Age=28800", "Path=/", "SameSite=lax"):
        assert part in res.headers["set-cookie"]
    raw = res.cookies["SSO_TGC"]
    assert e.db.get(_Tgc, 1).tgc_hash == hashlib.sha256(raw.encode()).hexdigest()
    res = e.c.get("/login", params={"service": B})
    assert res.status_code == 302 and res.headers["location"] == B + "/sso/callback?ticket=ST-test-B"
    assert e.c.get("/login", params={"service": B, "renew": "true"}).json()[0] == "login.html"
    assert e.protocol.issue_service_ticket.call_count == 2
    assert e.auth.authenticate.call_count == 1
    assert e.c.get("/api/me").json()["tgc_session_id"] == 1
    assert e.c.get("/portal?msg=password_changed").json()[1]["password_changed"]


@pytest.mark.parametrize("fail", [False, True])
def test_logout(env: SimpleNamespace, fail: bool) -> None:
    """检查作废范围、双应用通知、签名输入、超时和重放登出。"""
    e = env
    raw = _login(e).cookies["SSO_TGC"]
    pairs = {(service, _register(e, service)) for service in (A, B)}
    now = e.s._now()
    later = now + timedelta(seconds=60)
    for parent, used in [(1, None), (1, None), (1, now), (2, None)]:
        e.db.add(_ST(tgc_session_id=parent, consumed_at=used, expires_at=later))
    e.db.commit()
    if fail:
        e.post.side_effect = [httpx.TimeoutException("timeout"), e.post.return_value]
    res = e.c.get("/logout?service=https://invalid.test")
    assert res.status_code == 302 and res.headers["location"] == "/logout/done"
    assert "Max-Age=0" in res.headers["set-cookie"]
    assert e.c.get("/logout/done").json()[0] == "logout_done.html"
    assert e.db.get(_Tgc, 1).revoked and all(a.revoked for a in e.db.scalars(select(_App)))
    times = [e.db.get(_ST, i).expires_at for i in range(1, 5)]
    assert all(now <= t <= e.s._now() for t in times[:2]) and times[2:] == [later, later]
    assert e.post.call_count == e.sign.call_count == 2
    for call, signed in zip(e.post.call_args_list, e.sign.call_args_list):
        service, body = signed.args
        assert call.args == (service + "/sso/logout-notify",)
        assert call.kwargs["content"] == body and call.kwargs["timeout"] == 5
        assert call.kwargs["headers"]["X-SSO-Signature"] == "sha256=fixture"
        data = json.loads(body)
        assert data["reason"] == "slo"
        pairs.remove((service, data["sid"]))
    assert not pairs
    events = [c.args[1] for c in e.audit.call_args_list]
    assert events.count("LOGOUT_NOTIFY_FAILED") == int(fail)
    assert events.count("LOGOUT_NOTIFY_SENT") == 2 - int(fail)
    assert "LOGOUT" in events
    e.c.cookies.set("SSO_TGC", raw)
    assert e.c.get("/login").json()[0] == "login.html"
    assert e.c.get("/logout", params={"service": A}).headers["location"] == A
    assert e.post.call_count == 2


def test_expiry(env: SimpleNamespace) -> None:
    """空闲、绝对过期和活动刷新。"""
    e = env
    raw = _login(e).cookies["SSO_TGC"]
    row = e.db.get(_Tgc, 1)
    assert row.expires_at - row.created_at == timedelta(hours=8)
    now = e.s._now()
    row.last_active_at = now - timedelta(hours=1)
    assert e.s.resolve_tgc(e.db, raw).last_active_at >= now
    row.last_active_at = now - timedelta(seconds=7201)
    assert e.s.resolve_tgc(e.db, raw) is None
    row.last_active_at, row.expires_at = now, now
    assert e.s.resolve_tgc(e.db, raw) is None


def test_owner(env: SimpleNamespace) -> None:
    """本人列表、跨用户禁止、局部吊销与全局吊销。"""
    e = env
    assert e.c.get("/api/sessions").status_code == 401
    assert e.c.get("/api/me").json() == {"authenticated": False}
    assert e.c.get("/portal").headers["location"] == "/login"
    assert e.c.post("/login", data=FORM).headers["location"] == "/portal"
    _register(e, A)
    e.s.create_tgc_session(e.db, user_id=2, ip=IP, user_agent="")
    _register(e, B, 2, 2)
    e.db.commit()
    data = e.c.get("/api/sessions").json()
    for rows in data.values():
        assert len(rows) == 1 and rows[0]["id"] == 1 and rows[0]["current"]
        assert set(rows[0]) == {"id","service","created_at","last_active_at","expires_at","ip","current"}
    for kind in ("app", "tgc"):
        url = f"/api/sessions/{kind}/"
        res = e.c.post(url + "2/revoke", data=FORM)
        assert res.status_code == 403 and res.json() == {"error": "FORBIDDEN"}
        assert e.c.post(url + "99/revoke", data=FORM).json()["error"] == "SESSION_NOT_FOUND"
        if kind == "tgc":
            _register(e, B)
        assert e.c.post(url + "1/revoke", data=FORM).headers["location"] == "/portal"
    assert e.post.call_count == 2 and not e.db.get(_Tgc, 2).revoked
    assert e.c.get("/api/sessions").status_code == 401


def test_rejections(env: SimpleNamespace) -> None:
    """拒绝流程必须在认证和签票之前执行。"""
    e = env
    e.csrf.enforce_csrf.side_effect = _Error("CSRF_INVALID")
    res = _login(e)
    assert res.status_code == 403 and res.json()[1]["error"] == "CSRF 校验失败，请刷新页面重试"
    assert e.c.post("/api/sessions/tgc/1/revoke").status_code == 403
    e.protocol.normalize_service.assert_not_called()
    e.csrf.enforce_csrf.side_effect = None
    e.protocol.normalize_service.side_effect = _Error("INVALID_SERVICE")
    assert e.c.get("/login?service=bad").status_code == 400
    assert _login(e).status_code == 400
    e.auth.authenticate.assert_not_called()
    e.auth.authenticate.side_effect = _Error("INVALID_CREDENTIALS")
    res = e.c.post("/login", data=FORM)
    assert res.status_code == 401 and res.json()[1]["username"] == "alice"
    e.protocol.issue_service_ticket.assert_not_called()

@pytest.mark.parametrize("status,body", [(401, '{"ok":false,"error":"BAD_SIGNATURE"}'),
                                         (200, '{"ok":false}'), (200, 'invalid')])
def test_negative_ack(env: SimpleNamespace, status: int, body: str) -> None:
    """拒绝、否定确认和损坏响应都要审计失败且不回滚。"""
    e = env
    _login(e)
    _register(e, A)
    e.db.commit()
    e.post.return_value = httpx.Response(status, text=body)
    assert e.c.get("/logout").status_code == 302
    assert e.db.get(_App, 1).revoked
    assert e.audit.call_args.args[1] == "LOGOUT_NOTIFY_FAILED"


def test_other_device(env: SimpleNamespace) -> None:
    """吊销本人另一台设备，当前设备仍在线且被吊销设备不能再登记。"""
    e = env
    _login(e)
    e.s.create_tgc_session(e.db, user_id=1, ip=IP, user_agent="second")
    _register(e, B, 2)
    e.db.commit()
    items = e.c.get("/api/sessions").json()
    assert {r["id"]: r["current"] for r in items["tgc"]} == {1: True, 2: False}
    assert not items["apps"][0]["current"]
    res = e.c.post("/api/sessions/tgc/2/revoke", data=FORM)
    assert res.status_code == 302 and "set-cookie" not in res.headers
    assert e.c.get("/api/me").json()["authenticated"]
    assert e.post.call_count == 1
    with pytest.raises(_Error, match="UNAUTHENTICATED"):
        _register(e, A, 2)
