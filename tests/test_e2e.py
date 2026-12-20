"""使用约定域名启动三个真实进程并验证完整 SSO 链路。"""

import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path

import httpx
import pytest

from sso_common import config
from tests.helpers import DEMO_USER, callback_url, login_form

ROOT = Path(__file__).resolve().parents[1]
SERVICES = {
    config.IDP_BASE: "idp.main",
    config.APP_A_BASE: "apps.app_a.main",
    config.APP_B_BASE: "apps.app_b.main",
}
pytestmark = pytest.mark.e2e


def _check_hosts_and_ports() -> None:
    unavailable = []
    for base in SERVICES:
        url = httpx.URL(base)
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(url.host, url.port, type=socket.SOCK_STREAM)}
        except socket.gaierror:
            addresses = set()
        if addresses != {"127.0.0.1"}:
            unavailable.append(url.host)
    if unavailable:
        pytest.fail(f"请按 hosts.sample 将下列域名映射到 127.0.0.1：{', '.join(unavailable)}")
    for base in SERVICES:
        url = httpx.URL(base)
        try:
            # Windows 可能需要约 2 秒才会对空闲的回环端口返回连接拒绝。
            connection = socket.create_connection((url.host, url.port), timeout=3.0)
        except ConnectionRefusedError:
            continue
        except OSError as exc:
            pytest.fail(f"无法验证 E2E 端口 {url.port}：{exc}")
        else:
            connection.close()
            pytest.fail(f"E2E 需要自行启动隔离进程，请先释放端口 {url.port}")


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _wait_until_ready(processes: dict[str, subprocess.Popen]) -> None:
    pending = set(processes)
    deadline = time.monotonic() + 30
    with httpx.Client(trust_env=False, timeout=0.5) as probe:
        while pending and time.monotonic() < deadline:
            for base, proc in processes.items():
                if proc.poll() is not None:
                    pytest.fail(f"{SERVICES[base]} 启动退出，退出码 {proc.returncode}")
                if base in pending:
                    try:
                        response = probe.get(f"{base}/healthz")
                        if response.status_code == 200 and response.json() == {"ok": True}:
                            pending.remove(base)
                    except (httpx.HTTPError, ValueError):
                        continue
            if pending:
                time.sleep(0.1)
    assert not pending, f"健康检查超时：{', '.join(sorted(pending))}"


@pytest.fixture(scope="session")
def live_services(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """使用临时库启动真实服务并探活，测试结束或启动失败时回收进程。"""
    _check_hosts_and_ports()
    db_path = tmp_path_factory.mktemp("sso-e2e") / "sso.db"
    hosts = ",".join(httpx.URL(base).host for base in SERVICES)
    env = {**os.environ, "SSO_DB_URL": f"sqlite:///{db_path.as_posix()}",
           "SSO_USE_STUBS": "0", "SSO_IDP_STUB": "0", "NO_PROXY": hosts, "no_proxy": hosts}
    with ExitStack() as cleanup:
        processes = {}
        for base, module in SERVICES.items():
            # 顺序探活以便先由 IdP 初始化共享 SQLite，再启动应用。
            proc = subprocess.Popen([sys.executable, "-m", module], cwd=ROOT, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cleanup.callback(_stop, proc)
            processes[base] = proc
            _wait_until_ready(processes)
        yield


@pytest.fixture
def browser(live_services: None) -> Iterator[httpx.Client]:
    """每条业务流程使用独立 Cookie jar，逐跳观察重定向。"""
    with httpx.Client(trust_env=False, timeout=10, follow_redirects=False) as client:
        yield client


def _idp_login_redirect(response: httpx.Response, service: str) -> None:
    assert response.status_code == 302
    url = httpx.URL(response.headers["location"])
    assert url.copy_with(query=None) == httpx.URL(f"{config.IDP_BASE}/login")
    assert list(url.params.multi_items()) == [("service", service)]


def _complete_callback(browser: httpx.Client, response: httpx.Response, service: str) -> None:
    callback = browser.get(callback_url(response, service))
    assert callback.status_code == 302 and callback.headers["location"] == "/"
    assert config.APP_SID_COOKIE in callback.cookies
    attributes = callback.headers["set-cookie"].lower()
    assert all(item in attributes for item in ("httponly", "samesite=lax", "path=/", "max-age=28800"))
    assert "domain=" not in attributes
    home = browser.get(service)
    assert home.status_code == 200 and DEMO_USER["username"] in home.text


def _login_a(browser: httpx.Client) -> None:
    _idp_login_redirect(browser.get(config.APP_A_BASE), config.APP_A_BASE)
    form = login_form(browser, config.APP_A_BASE)
    login = browser.post(f"{config.IDP_BASE}/login", data=form)
    assert config.TGC_COOKIE in login.cookies
    _complete_callback(browser, login, config.APP_A_BASE)


def _enter_b(browser: httpx.Client) -> None:
    entry = browser.get(config.APP_B_BASE)
    _idp_login_redirect(entry, config.APP_B_BASE)
    assert config.APP_SID_COOKIE not in entry.request.headers.get("cookie", "")
    _complete_callback(browser, browser.get(entry.headers["location"]), config.APP_B_BASE)


def test_sign_in_to_app_a(browser: httpx.Client) -> None:
    """目标一：A 通过一次真实登录和后台校验建立局部会话。"""
    _login_a(browser)


def test_app_b_reuses_idp_login(browser: httpx.Client) -> None:
    """目标二：A 登录后，B 只经 GET 重定向就能进入。"""
    _login_a(browser)
    _enter_b(browser)


@pytest.mark.parametrize("origin", tuple(SERVICES), ids=["idp", "app-a", "app-b"])
def test_single_logout_invalidates_both_apps(browser: httpx.Client, origin: str) -> None:
    """目标三：从任一入口登出后，两个应用均回到 IdP 登录流程。"""
    _login_a(browser)
    _enter_b(browser)
    result = browser.get(f"{origin}/logout")
    assert result.status_code == 302
    if origin != config.IDP_BASE:
        location = httpx.URL(result.headers["location"])
        assert location.copy_with(query=None) == httpx.URL(f"{config.IDP_BASE}/logout")
        assert list(location.params.multi_items()) == [("service", origin)]
        result = browser.get(location)
        assert result.status_code == 302 and result.headers["location"].rstrip("/") == origin
    else:
        assert result.headers["location"] == "/logout/done"
        assert browser.get(f"{config.IDP_BASE}/logout/done").status_code == 200
    assert config.TGC_COOKIE not in browser.cookies
    for service in (config.APP_A_BASE, config.APP_B_BASE):
        entry = browser.get(service)
        _idp_login_redirect(entry, service)
        assert browser.get(entry.headers["location"]).status_code == 200
