"""会话操作共享调用方的事务，提交由请求入口负责。"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from sso_common import config
from sso_common.audit import write_audit
from sso_common.errors import SessionError
from sso_common.models import AppSession, ServiceTicket, TgcSession
from sso_common.security import gen_token, sha256_hex


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _live(now: datetime) -> tuple:
    return (TgcSession.revoked.is_(False), TgcSession.expires_at > now,
            TgcSession.last_active_at > now - timedelta(seconds=config.TGC_IDLE_TTL))


def create_tgc_session(db: Session, *, user_id: int, ip: str, user_agent: str) -> tuple[str, "TgcSession"]:
    """按用户和客户端信息建会话，返回原始 TGC 与记录，无业务错误码。"""
    raw, now = gen_token(32), _now()
    row = TgcSession(tgc_hash=sha256_hex(raw), user_id=user_id, ip=ip[:64],
                     user_agent=user_agent[:255], created_at=now, last_active_at=now,
                     expires_at=now + timedelta(seconds=config.TGC_TTL), revoked=False)
    db.add(row)
    db.flush()
    return raw, row


def resolve_tgc(db: Session, raw_tgc: str | None) -> "TgcSession | None":
    """按原始 TGC 原子校验并刷新活动时间，缺失或失效返回 None，无业务错误码。"""
    if not raw_tgc:
        return None
    now = _now()
    stmt = (update(TgcSession)
            .where(TgcSession.tgc_hash == sha256_hex(raw_tgc), *_live(now))
            .values(last_active_at=now).returning(TgcSession))
    row = db.scalars(stmt, execution_options={"populate_existing": True}).one_or_none()
    db.info["m4_current"] = row.id if row else None
    return row


def register_app_session(db: Session, *, tgc_session_id: int, user_id: int, service: str, ip: str) -> str:
    """按 M3 已校验的服务登记 sid，父会话无效或不匹配抛 UNAUTHENTICATED。"""
    now = _now()
    # 先在 SQLite 取得写锁并检查归属，避免登出之后仍登记新 sid。
    guard = (update(TgcSession).where(TgcSession.id == tgc_session_id,
             TgcSession.user_id == user_id, *_live(now)).values(revoked=False))
    if not db.execute(guard).rowcount:
        raise SessionError("UNAUTHENTICATED")
    sid = gen_token(32)
    db.add(AppSession(sid=sid, service=service, user_id=user_id, ip=ip[:64],
                      tgc_session_id=tgc_session_id, created_at=now, revoked=False,
                      expires_at=now + timedelta(seconds=config.APP_SESSION_TTL)))
    db.flush()
    return sid


def _revoke_apps(db: Session, condition: object, now: datetime) -> list[str]:
    stmt = (update(AppSession).where(condition, AppSession.revoked.is_(False))
            .values(revoked=True, revoked_at=now).returning(AppSession.sid))
    return list(db.scalars(stmt))


def logout(db: Session, *, tgc_session_id: int, ip: str) -> list[str]:
    """按全局会话编号登出并记录 IP，返回新吊销的 sid，不存在或重复登出返回空列表。"""
    now = _now()
    user_id = db.scalar(update(TgcSession).where(
        TgcSession.id == tgc_session_id, TgcSession.revoked.is_(False)
    ).values(revoked=True, revoked_at=now).returning(TgcSession.user_id))
    if user_id is None:
        return []
    db.execute(update(ServiceTicket).where(
        ServiceTicket.tgc_session_id == tgc_session_id, ServiceTicket.consumed_at.is_(None)
    ).values(expires_at=now))
    sids = _revoke_apps(db, AppSession.tgc_session_id == tgc_session_id, now)
    write_audit(db, "LOGOUT", result="success", user_id=user_id, ip=ip)
    return sids


def list_user_sessions(db: Session, *, user_id: int) -> dict:
    """按用户编号返回有效全局与应用会话，字段见 §3.4，无业务错误码。"""
    now = _now()
    current = db.info.get("m4_current")
    tgcs = db.scalars(select(TgcSession).where(
        TgcSession.user_id == user_id, *_live(now)).order_by(TgcSession.id.desc())).all()
    apps = db.scalars(select(AppSession).where(
        AppSession.user_id == user_id, AppSession.revoked.is_(False),
        AppSession.expires_at > now, AppSession.tgc_session_id.in_([t.id for t in tgcs])
    ).order_by(AppSession.id.desc()))

    def item(row: TgcSession | AppSession) -> dict:
        global_session = isinstance(row, TgcSession)
        return dict(id=row.id, service=None if global_session else row.service,
                    created_at=row.created_at, expires_at=row.expires_at, ip=row.ip,
                    last_active_at=row.last_active_at if global_session else None,
                    current=(row.id if global_session else row.tgc_session_id) == current)

    return {"tgc": [item(row) for row in tgcs], "apps": [item(row) for row in apps]}


def revoke_session(db: Session, *, user_id: int, kind: str, session_id: int, ip: str) -> list[str]:
    """按类型和编号吊销本人会话并返回待通知 sid，越权抛 FORBIDDEN，缺失抛 SESSION_NOT_FOUND。"""
    model = {"app": AppSession, "tgc": TgcSession}.get(kind)
    row = db.get(model, session_id) if model else None
    if row is None:
        raise SessionError("SESSION_NOT_FOUND")
    if row.user_id != user_id:
        raise SessionError("FORBIDDEN")
    if kind == "tgc":
        sids = logout(db, tgc_session_id=session_id, ip=ip)
    else:
        sids = _revoke_apps(db, AppSession.id == session_id, _now())
    write_audit(db, "SESSION_REVOKED", result="success", user_id=user_id, ip=ip,
                detail=f"{kind}#{session_id}")
    return sids


def build_callback_url(service: str, ticket: str) -> str:
    """由已规范化的服务和 M3 票据拼接回调地址，无业务错误码。"""
    return f"{service}{config.CALLBACK_PATH}?ticket={ticket}"
