# 单点登录（SSO）系统

> 1 个认证中心（IdP）+ 2 个业务应用（SP），自研票据式单点登录，含单点登出。  
> 技术栈：Python 3.11+ · FastAPI · Uvicorn · Jinja2 · SQLite + SQLAlchemy 2.x · Argon2 · httpx。

## 验收目标

1. **一次登录**：在应用 A 登录一次；
2. **多系统免登**：再访问应用 B 无需再输密码；
3. **单点登出**：在任一处登出，所有应用的局部会话同时失效。

## 快速开始

### 1. 配置 hosts（必须）

三个域名是必要条件（Cookie 不区分端口，不能改用 `127.0.0.1:端口`）。将 `hosts.sample` 内容追加到系统 hosts：

```
127.0.0.1 sso.test
127.0.0.1 app1.test
127.0.0.1 app2.test
```

- Windows：`C:\Windows\System32\drivers\etc\hosts`
- macOS / Linux：`/etc/hosts`

### 2. 安装依赖

推荐使用 [uv](https://docs.astral.sh/uv/)（已在 `pyproject.toml` 中配置阿里云镜像源）：

```bash
uv sync
```

或使用 pip（依赖版本与 `requirements.txt` 完全一致）：

```bash
pip install -r requirements.txt -i https://mirrors.aliyun.com/pypi/simple/
```

### 3. 启动

全量启动三个服务（IdP + 应用 A + 应用 B）：

```bash
python run_all.py
```

或使用 uv：

```bash
uv run python run_all.py
```

服务就绪后访问：

| 服务 | 地址 |
| --- | --- |
| 认证中心 IdP | http://sso.test:8000 |
| 应用 A | http://app1.test:8001 |
| 应用 B | http://app2.test:8002 |

### 演示账号

| 用户名 | 密码 | 角色 |
| --- | --- | --- |
| `alice` | `Alice@123456` | `user` |
| `admin` | `Admin@123456` | `admin` |

### 独立开发模式

```bash
python -m idp.main            # 认证中心（未交付模块自动回退到桩）
python -m idp.auth.dev        # M2 独立开发（M2 交付后可用）
python -m idp.protocol.dev    # M3 独立开发（M3 交付后可用）
python -m idp.session.dev     # M4 独立开发（M4 交付后可用）
python -m apps.app_a.main     # 应用 A（M5 交付后可用）
python -m apps.app_b.main     # 应用 B（M5 交付后可用）
```

环境变量：

- `SSO_USE_STUBS=1`：强制 IdP 使用 `sso_common/stubs/` 桩实现；
- `SSO_IDP_STUB=1`：供 M5 应用在 IdP 未就绪时返回假用户；
- `SSO_DB_URL`：覆盖数据库地址（默认 `sqlite:///./data/sso.db`）；
- `SSO_HMAC_SECRET` / `SSO_SECRET_APP_A` / `SSO_SECRET_APP_B`：覆盖签名密钥。

## 目录结构

```
sso-project/
├─ sso_common/          # 公共库（M1 独占，契约实现）
│   ├─ config.py        # 全局常量
│   ├─ errors.py        # 统一异常与错误码
│   ├─ models.py        # 五张 SQLAlchemy 表模型
│   ├─ db.py            # engine / SessionLocal / init_db / get_db
│   ├─ security.py      # token / SHA-256 / HMAC / CSRF / Argon2
│   ├─ audit.py         # write_audit()
│   ├─ http_client.py   # request_json()
│   ├─ devkit.py        # create_app() / render() / 统一异常处理
│   └─ stubs/           # M2/M3/M4 桩实现
├─ idp/
│   ├─ main.py          # M1 组装入口
│   ├─ auth/            # M2 用户与认证
│   ├─ protocol/        # M3 协议与安全
│   ├─ session/         # M4 会话与单点登出
│   ├─ templates/       # M6 前端模板
│   └─ static/          # M6 静态资源
├─ apps/
│   ├─ sso_client/      # M5 SSO 客户端 SDK
│   ├─ app_a/           # M5 应用 A
│   ├─ app_b/           # M5 应用 B
│   ├─ templates/       # M6 应用模板
│   └─ static/          # M6 应用静态资源
├─ tests/               # M7 自动化测试
├─ docs/                # M7 汇总文档 + 各模块文档
├─ run_all.py           # M1 一键启动
├─ hosts.sample         # M1 hosts 样例
├─ requirements.txt     # M1 依赖清单
├─ pyproject.toml       # uv 项目配置
└─ AGENTS.md            # AI 协作规范
```

## 模块分工

| 成员 | 模块 | 所有权路径 |
| --- | --- | --- |
| M1 | 平台与契约 | `sso_common/**`、`idp/main.py`、`run_all.py`、`requirements.txt`、`hosts.sample`、README 骨架、占位模板 |
| M2 | 用户与认证 | `idp/auth/**` |
| M3 | 协议与安全 | `idp/protocol/**` |
| M4 | 会话与单点登出 | `idp/session/**` |
| M5 | 业务应用接入 | `apps/sso_client/**`、`apps/app_a/**`、`apps/app_b/**` |
| M6 | 前端门户 | `idp/templates/**`、`idp/static/**`、`apps/templates/**`、`apps/static/**` |
| M7 田伊梦 | 测试与文档 | `tests/**`、`docs/**`、README 终稿 |

## 测试

```bash
pytest -q
pytest -m e2e -q
```

常规测试默认跳过 E2E。E2E 需要 hosts 映射及空闲的 8000–8002 端口，自行启动并回收三个服务，使用临时数据库。若演示服务已运行，先按 `Ctrl+C` 停止。使用 uv 时，在命令前加 `uv run`。

## 文档索引

- [结课报告](docs/结课报告.md) 包含架构、时序、协议选型与安全清单。
- [部署与使用手册](docs/部署与使用手册.md) 包含环境、运行入口与故障排查。
- [测试报告](docs/测试报告.md) 包含用例矩阵、执行证据与缺陷记录。
- [演示脚本](docs/演示脚本.md) 包含录屏步骤和预期现象。
- 模块文档依次为 [M1 平台与契约](docs/modules/M1-平台与契约.md)、[M2 用户与认证](docs/modules/M2-用户与认证.md)、[M3 协议与安全](docs/modules/M3-协议与安全.md)、[M4 会话与单点登出](docs/modules/M4-会话与单点登出.md)、[M5 业务应用接入](docs/modules/M5-业务应用接入.md)、[M6 前端门户](docs/modules/M6-前端门户.md)。

## 开发约定摘要

- 严格遵循任务书 §2 全局约定与 §3 冻结契约，不修改路径、字段、错误码、函数签名、模板变量；
- 分支：`feat/m1-platform`、`feat/m2-auth`、`feat/m3-protocol`、`feat/m4-session`、`feat/m5-apps`、`feat/m6-frontend`、`feat/m7-qa-docs`；
- 日志禁止出现密码、票据原文、TGC 原文；数据库不存密码明文与票据/TGC 原文；
- 所有 POST 表单校验 CSRF；`service` 必须白名单校验；
- 不引入契约之外的第三方依赖、前端框架、构建工具或 CDN。
