"""应用 A 的独立启动入口。"""

import uvicorn

from apps.sso_client.application import build_app
from sso_common import config

app = build_app(config.APP_A_BASE, "应用 A · 工作台管理")

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001, access_log=False)
