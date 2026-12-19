"""单点登出后端通知。"""
import json

import httpx
from sso_common import config
from sso_common.security import sign_notify_body


def send_logout_notify(service: str, sid: str) -> bool:
    """向白名单服务发送指定 sid，成功返回 True，失败返回 False，由持有 db 的调用方审计。"""
    if service not in config.SERVICE_WHITELIST:
        return False
    try:
        body = json.dumps({"sid": sid, "reason": "slo"}, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json",
                   "X-SSO-Signature": sign_notify_body(service, body)}
        res = httpx.post(service + config.LOGOUT_NOTIFY_PATH, content=body,
                         headers=headers, timeout=5.0, trust_env=False)
        return res.status_code == 200 and res.json().get("ok") is True
    except Exception:
        # 单个应用的签名配置、网络或响应异常不得中断后续通知。
        return False
