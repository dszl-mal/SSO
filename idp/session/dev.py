"""独立模式仅使用 M1 提供的开发桩。"""
from pathlib import Path

import uvicorn
from sso_common.devkit import create_app
from sso_common.stubs import auth_stub, protocol_stub
from .router import _Modules, _modules, router


def _dev_modules() -> _Modules:
    return _Modules(auth_stub, protocol_stub, protocol_stub)


root = Path(__file__).resolve().parents[1]
app = create_app(title="M4 会话与单点登出", routers=[router],
                 templates_dir=str(root / "templates"), static_dir=str(root / "static"))
app.dependency_overrides[_modules] = _dev_modules

if __name__ == "__main__":
    uvicorn.run(app, host="sso.test", port=8000, access_log=False)
