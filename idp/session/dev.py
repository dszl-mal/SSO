"""独立模式仅使用 M1 提供的开发桩。"""
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from sso_common import config
from sso_common import db as database
from sso_common.devkit import create_app
from sso_common.stubs import auth_stub, protocol_stub
from .router import _Modules, _modules, router


def _dev_modules() -> _Modules:
    return _Modules(auth_stub, protocol_stub, protocol_stub)


root = Path(__file__).resolve().parents[1]
app = create_app(title="M4 会话与单点登出", routers=[router],
                 templates_dir=str(root / "templates"), static_dir=str(root / "static"))
app.dependency_overrides[_modules] = _dev_modules
with database.SessionLocal() as _db:
    auth_stub.seed_demo_users(_db)

if __name__ == "__main__":
    _port = urlsplit(config.IDP_BASE).port
    assert _port is not None
    uvicorn.run(app, host="127.0.0.1", port=_port, access_log=False)
