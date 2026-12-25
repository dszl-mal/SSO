"""使用实际公共模型验证全局会话的时效、归属和级联吊销。"""

from datetime import timedelta
from hashlib import sha256

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from idp.auth.service import register_user
from idp.protocol.service import issue_service_ticket, validate_service_ticket
from idp.session import service
from sso_common import config
from sso_common.errors import SessionError, TicketError
from sso_common.models import AppSession, User, utcnow
from tests.helpers import IP


@pytest.mark.parametrize("expiry", ["idle", "absolute"])
def test_tgc_age(db: Session, user: User, expiry: str) -> None:
    """有效 TGC 刷新活动时间，空闲或绝对到期后拒绝。"""
    tgc, row = service.create_tgc_session(db, user_id=user.id, ip=IP, user_agent="pytest")
    assert row.tgc_hash == sha256(tgc.encode()).hexdigest()
    assert row.expires_at - row.created_at == timedelta(hours=8)
    row.last_active_at = utcnow() - timedelta(minutes=1)
    previous = row.last_active_at
    db.flush()
    active = service.resolve_tgc(db, tgc)
    assert active is not None and active.last_active_at > previous
    if expiry == "idle":
        row.last_active_at = utcnow() - timedelta(seconds=config.TGC_IDLE_TTL + 1)
    else:
        row.expires_at = utcnow() - timedelta(seconds=1)
    db.flush()
    assert service.resolve_tgc(db, tgc) is None


def test_revoke_only_own_sessions(db: Session, user: User) -> None:
    """会话列表按用户隔离，越权与缺失使用冻结错误码。"""
    peer = register_user(db, username="qa-peer", email="qa-peer@example.test",
                         password="QA!PeerPassword2026", ip=IP)
    _, own = service.create_tgc_session(db, user_id=user.id, ip=IP, user_agent="pytest")
    other_raw, other = service.create_tgc_session(db, user_id=peer.id, ip=IP, user_agent="pytest")
    assert [item["id"] for item in service.list_user_sessions(db, user_id=user.id)["tgc"]] == [own.id]
    with pytest.raises(SessionError) as forbidden:
        service.revoke_session(db, user_id=user.id, kind="tgc", session_id=other.id, ip=IP)
    assert forbidden.value.code == "FORBIDDEN"
    assert service.resolve_tgc(db, other_raw) is not None
    with pytest.raises(SessionError) as missing:
        service.revoke_session(db, user_id=user.id, kind="tgc", session_id=other.id + 1, ip=IP)
    assert missing.value.code == "SESSION_NOT_FOUND"


def test_logout_revokes_apps_and_pending_ticket(db: Session, user: User) -> None:
    """登出吊销两个应用、作废未消费 ST、重复登出不产生待通知项。"""
    raw, tgc = service.create_tgc_session(db, user_id=user.id, ip=IP, user_agent="pytest")
    sids = {service.register_app_session(db, tgc_session_id=tgc.id, user_id=user.id,
                                         service=app, ip=IP)
            for app in (config.APP_A_BASE, config.APP_B_BASE)}
    pending = issue_service_ticket(db, tgc_session_id=tgc.id, user_id=user.id, service=config.APP_A_BASE)
    assert set(service.logout(db, tgc_session_id=tgc.id, ip=IP)) == sids
    assert service.logout(db, tgc_session_id=tgc.id, ip=IP) == []
    assert service.resolve_tgc(db, raw) is None
    rows = db.scalars(select(AppSession)).all()
    assert len(rows) == 2 and all(row.revoked for row in rows)
    with pytest.raises(TicketError) as caught:
        validate_service_ticket(db, ticket=pending, service=config.APP_A_BASE, ip=IP)
    assert caught.value.code == "TICKET_EXPIRED"
