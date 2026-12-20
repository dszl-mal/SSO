"""票据模块公共函数的存储和拒绝边界。"""

from datetime import timedelta
from hashlib import sha256

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from idp.protocol import service
from idp.session.service import create_tgc_session
from sso_common import config
from sso_common.errors import TicketError
from sso_common.models import ServiceTicket, User
from tests.helpers import IP


def test_issue_and_validate_normalized_ticket(db: Session, user: User) -> None:
    """白名单地址规范化后绑定票据，仅入库摘要，60 秒内返回正确身份指针。"""
    _, tgc = create_tgc_session(db, user_id=user.id, ip=IP, user_agent="pytest")
    ticket = service.issue_service_ticket(db, tgc_session_id=tgc.id,
                                          user_id=user.id, service=f"{config.APP_A_BASE}/")
    fingerprint = sha256(ticket.encode()).hexdigest()
    row = db.scalars(select(ServiceTicket)).one()
    assert row.ticket_hash == fingerprint
    assert row.service == config.APP_A_BASE
    assert row.expires_at - row.issued_at == timedelta(seconds=60)
    result = service.validate_service_ticket(db, ticket=ticket, service=config.APP_A_BASE, ip=IP)
    assert (result.user_id, result.username, result.tgc_session_id, result.service) == (
        user.id, user.username, tgc.id, config.APP_A_BASE
    )
    db.refresh(row)
    assert row.consumed_at is not None


def test_unknown_ticket(db: Session) -> None:
    """格式正确但未签发的票据返回 INVALID_TICKET。"""
    with pytest.raises(TicketError) as caught:
        service.validate_service_ticket(db, ticket="ST-never-issued", service=config.APP_A_BASE, ip=IP)
    assert caught.value.code == "INVALID_TICKET"
