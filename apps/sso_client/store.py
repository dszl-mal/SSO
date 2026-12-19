"""单进程本地会话。"""

from threading import Lock
from time import time


class SessionStore:
    """每个应用独享一个按创建时间过期的会话表。"""

    def __init__(self, ttl: int) -> None:
        self._ttl = ttl
        self._sessions: dict[str, dict] = {}
        self._lock = Lock()

    def save(self, sid: str, user: dict, ip: str) -> None:
        """登记已验证的身份和创建信息，无返回值。"""
        with self._lock:
            now = time()
            # 固定 TTL 下，字典的插入顺序就是过期顺序。
            while self._sessions:
                first = next(iter(self._sessions))
                if self._sessions[first]["created_at"] + self._ttl > now:
                    break
                del self._sessions[first]
            self._sessions.pop(sid, None)
            self._sessions[sid] = {"user": user.copy(), "created_at": now, "ip": ip}

    def get(self, sid: str) -> dict | None:
        """按 sid 查询，过期或不存在返回 None。"""
        with self._lock:
            entry = self._sessions.get(sid)
            if entry and entry["created_at"] + self._ttl <= time():
                del self._sessions[sid]
                return None
            return entry

    def remove(self, sid: str) -> None:
        """按 sid 幂等注销，无返回值。"""
        with self._lock:
            self._sessions.pop(sid, None)
