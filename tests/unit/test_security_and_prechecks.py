"""Unit tests for Commit 08: FastAPI host/token/CSRF auth, WS tickets, and Docker pre-checks."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest
from fastapi import WebSocket
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from localprod.api import app as app_module
from localprod.api.app import create_app
from localprod.api.prechecks import run_prechecks
from localprod.api.security import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    TOKEN_HEADER_NAME,
    SessionAuth,
    WsTicketStore,
    write_owner_only_file,
)
from localprod.models import PrecheckResult

pytestmark = pytest.mark.unit

SCRIPT_TAG_PATTERN = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)


def _completed(
    cmd: list[str],
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    """Create a synthetic CompletedProcess record for mocked CLI pre-checks."""
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


@pytest.mark.parametrize("bad_host", ["evil.com", "evil.com:8787", "127.0.0.1:9999"])
def test_host_allowlist_rejects_spoofed_http_and_websocket(
    tmp_path: Path,
    bad_host: str,
) -> None:
    """HostAllowlistMiddleware blocks spoofed Host on HTTP (403) and WebSocket (close 1008)."""
    app = create_app(host="127.0.0.1", port=8787, localprod_home=tmp_path)

    @app.websocket("/ws/ping")
    async def ws_ping(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text("pong")
        await websocket.close()

    client = TestClient(app, base_url="http://127.0.0.1:8787")

    http_resp = client.get("/api/health", headers={"host": bad_host})
    assert http_resp.status_code == 403

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/ping", headers={"host": bad_host}):
            pass
    assert exc_info.value.code == 1008

    # Confirm allowlisted loopback Host still connects cleanly.
    with client.websocket_connect("/ws/ping", headers={"host": "localhost:8787"}) as ws:
        assert ws.receive_text() == "pong"


def test_index_injects_auth_meta_tags_and_strict_csrf_cookie(tmp_path: Path) -> None:
    """GET / injects token/CSRF meta tags with zero inline scripts and SameSite=Strict cookie."""
    app = create_app(host="127.0.0.1", port=8787, localprod_home=tmp_path)
    auth: SessionAuth = app.state.session_auth
    client = TestClient(app, base_url="http://127.0.0.1:8787")

    resp = client.get("/")
    assert resp.status_code == 200
    assert f'<meta name="localprod-token" content="{auth.token}" />' in resp.text
    assert f'<meta name="localprod-csrf" content="{auth.csrf_token}" />' in resp.text

    for _, body in SCRIPT_TAG_PATTERN.findall(resp.text):
        assert not body.strip(), "Inline <script> bodies violate strict offline CSP"

    set_cookie = resp.headers.get("set-cookie", "")
    assert f"{CSRF_COOKIE_NAME}={auth.csrf_token}" in set_cookie
    assert "samesite=strict" in set_cookie.lower()
    assert "httponly" in set_cookie.lower()


def test_ws_ticket_endpoint_enforces_token_csrf_and_origin(tmp_path: Path) -> None:
    """POST /api/auth/ws-ticket requires valid X-LocalProd-Token, CSRF, and allowed Origin."""
    app = create_app(host="127.0.0.1", port=8787, localprod_home=tmp_path)
    auth: SessionAuth = app.state.session_auth
    ticket_store: WsTicketStore = app.state.ws_ticket_store
    client = TestClient(app, base_url="http://127.0.0.1:8787")

    # Seed double-submit cookie via GET /.
    assert client.get("/").status_code == 200

    # 1. Missing token -> 403.
    resp = client.post(
        "/api/auth/ws-ticket",
        headers={CSRF_HEADER_NAME: auth.csrf_token},
    )
    assert resp.status_code == 403

    # 2. Wrong token -> 403.
    resp = client.post(
        "/api/auth/ws-ticket",
        headers={
            TOKEN_HEADER_NAME: "wrong-token",
            CSRF_HEADER_NAME: auth.csrf_token,
        },
    )
    assert resp.status_code == 403

    # 3. Missing CSRF -> 403.
    resp = client.post(
        "/api/auth/ws-ticket",
        headers={TOKEN_HEADER_NAME: auth.token},
    )
    assert resp.status_code == 403

    # 4. Wrong CSRF -> 403.
    resp = client.post(
        "/api/auth/ws-ticket",
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: "wrong-csrf",
        },
    )
    assert resp.status_code == 403

    # 5. Spoofed Origin with valid token & CSRF -> 403.
    resp = client.post(
        "/api/auth/ws-ticket",
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
            "Origin": "https://evil.example",
        },
    )
    assert resp.status_code == 403

    # 6. Mismatched cookie vs CSRF header -> 403.
    bad_cookie_client = TestClient(app, base_url="http://127.0.0.1:8787")
    bad_cookie_client.cookies.set(CSRF_COOKIE_NAME, "tampered-cookie")
    resp = bad_cookie_client.post(
        "/api/auth/ws-ticket",
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
            "Origin": "http://127.0.0.1:8787",
        },
    )
    assert resp.status_code == 403

    # 7. Valid token + CSRF + allowed Origin -> 200 with 30s single-use ticket.
    resp = client.post(
        "/api/auth/ws-ticket",
        json={"scope": "shell"},
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
            "Origin": "http://127.0.0.1:8787",
        },
    )
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["expires_in_s"] == 30
    assert payload["scope"] == "shell"
    assert len(payload["ticket"]) >= 20

    # Issued ticket is single-use in the store.
    assert ticket_store.consume(payload["ticket"], scope="shell") is True
    assert ticket_store.consume(payload["ticket"], scope="shell") is False

    # 8. Also accepts localhost Origin and optional empty body (default scope="shell").
    resp_localhost = client.post(
        "/api/auth/ws-ticket",
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
            "Origin": "http://localhost:8787",
        },
    )
    assert resp_localhost.status_code == 200
    assert resp_localhost.json()["scope"] == "shell"


def test_ws_ticket_store_single_use_scope_expiry_and_origin() -> None:
    """WsTicketStore enforces single-use, scope isolation, 30s expiry, and strict WS Origin."""
    now = [100.0]
    store = WsTicketStore(ttl_s=30.0, clock=lambda: now[0])

    issued = store.issue(scope="shell")
    ticket = issued["ticket"]
    assert issued["expires_in_s"] == 30
    assert issued["scope"] == "shell"

    # Wrong scope is rejected without allowing unauthorized consumption.
    assert store.consume(ticket, scope="logs") is False
    # Matching scope succeeds once, then fails on replay.
    assert store.consume(ticket, scope="shell") is True
    assert store.consume(ticket, scope="shell") is False
    assert store.consume("", scope="shell") is False
    assert store.consume(None, scope="shell") is False

    # Expiry check with injected monotonic clock.
    expiring = store.issue(scope="logs")["ticket"]
    now[0] += 29.9
    assert store.consume("nonexistent", scope="logs") is False
    now[0] += 0.2  # total +30.1s -> expired
    assert store.consume(expiring, scope="logs") is False

    # Strict Origin validation.
    allowed = {"http://127.0.0.1:8787", "http://localhost:8787"}
    assert WsTicketStore.validate_ws_origin("http://127.0.0.1:8787", allowed) is True
    assert WsTicketStore.validate_ws_origin("HTTP://LOCALHOST:8787", allowed) is True
    assert WsTicketStore.validate_ws_origin("http://evil.com", allowed) is False
    assert WsTicketStore.validate_ws_origin("http://127.0.0.1:9999", allowed) is False
    assert WsTicketStore.validate_ws_origin(None, allowed) is False
    assert WsTicketStore.validate_ws_origin("", allowed) is False


def test_write_owner_only_file_and_localprod_home_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Owner-only writes emit LF UTF-8 text and respect LOCALPROD_HOME cleanly."""
    target = tmp_path / "nested" / "secret.txt"
    write_owner_only_file(target, "line1\nline2\n")

    raw_bytes = target.read_bytes()
    assert raw_bytes == b"line1\nline2\n"
    assert b"\r\n" not in raw_bytes

    env_home = tmp_path / "isolated_home"
    monkeypatch.setenv("LOCALPROD_HOME", str(env_home))
    app = create_app(host="127.0.0.1", port=8787)
    token_file = env_home / "session.token"
    assert token_file.is_file()
    assert token_file.read_text(encoding="utf-8").strip() == app.state.session_auth.token
    assert b"\r\n" not in token_file.read_bytes()


def test_prechecks_online_vm_ram_and_headroom_notice() -> None:
    """Mocked Docker/Compose online pre-check computes host vs. Docker VM RAM accurately."""

    def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        _ = timeout_s
        if cmd[:2] == ["docker", "version"]:
            return _completed(cmd, 0, "29.7.2\n")
        if cmd[:3] == ["docker", "compose", "version"]:
            return _completed(cmd, 0, "v5.3.1\n")
        if cmd[:2] == ["docker", "info"] and "{{.MemTotal}}" in cmd:
            return _completed(cmd, 0, f"{8192 * 1024 * 1024}\n")
        return _completed(cmd, 1, "", "unexpected command")

    result = run_prechecks(
        app_port=8000,
        command_runner=fake_runner,
        host_ram_bytes_fn=lambda: 32768 * 1024 * 1024,
        net_connections_fn=lambda: [],
        platform_name="win32",
    )

    assert result.docker_available is True
    assert result.docker_version == "29.7.2"
    assert result.compose_available is True
    assert result.compose_version == "5.3.1"
    assert result.host_ram_mb == 32768
    assert result.docker_vm_ram_mb == 8192
    assert result.port_conflicts == []
    assert result.rootless_port_blocked is False
    assert any("8192 MB" in w for w in result.warnings)


def test_prechecks_docker_offline_and_windows_compose_fallback(tmp_path: Path) -> None:
    """Docker offline falls back cleanly without crashing and finds Windows compose fallback."""
    fake_compose_exe = tmp_path / "docker-compose.exe"
    fake_compose_exe.write_text("", encoding="utf-8")

    def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        _ = timeout_s
        if cmd[0] == "docker":
            return _completed(cmd, 1, "", "error during connect: pipe/docker_engine")
        if cmd[0] == str(fake_compose_exe):
            return _completed(cmd, 0, "v5.3.1\n")
        raise FileNotFoundError(cmd[0])

    result = run_prechecks(
        app_port=8000,
        command_runner=fake_runner,
        host_ram_bytes_fn=lambda: 16384 * 1024 * 1024,
        net_connections_fn=lambda: [],
        platform_name="win32",
        windows_compose_fallback=fake_compose_exe,
    )

    assert result.docker_available is False
    assert result.docker_version == ""
    assert result.compose_available is True
    assert result.compose_version == "5.3.1"
    assert result.host_ram_mb == 16384
    assert result.docker_vm_ram_mb == 0
    assert any("offline" in w.lower() for w in result.warnings)


def test_prechecks_port_conflicts_and_access_denied() -> None:
    """Port conflict detection reports listening processes and degrades cleanly on AccessDenied."""
    fake_connections = [
        SimpleNamespace(
            status=psutil.CONN_LISTEN,
            laddr=SimpleNamespace(ip="0.0.0.0", port=80),
            pid=4242,
        ),
        SimpleNamespace(
            status=psutil.CONN_LISTEN,
            laddr=SimpleNamespace(ip="::", port=80),
            pid=4242,
        ),
        SimpleNamespace(
            status="ESTABLISHED",
            laddr=SimpleNamespace(ip="127.0.0.1", port=443),
            pid=9999,
        ),
        SimpleNamespace(
            status=psutil.CONN_LISTEN,
            laddr=SimpleNamespace(ip="127.0.0.1", port=8000),
            pid=7777,
        ),
    ]

    def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        _ = timeout_s
        if cmd[:2] == ["docker", "version"]:
            return _completed(cmd, 0, "28.0.1\n")
        if cmd[:3] == ["docker", "compose", "version"]:
            return _completed(cmd, 0, "2.32.4\n")
        if cmd[:2] == ["docker", "info"]:
            return _completed(cmd, 0, f"{16384 * 1024 * 1024}\n")
        return _completed(cmd, 1)

    pid_map = {4242: "nginx", 7777: "python"}
    result = run_prechecks(
        app_port=8000,
        command_runner=fake_runner,
        host_ram_bytes_fn=lambda: 16384 * 1024 * 1024,
        net_connections_fn=lambda: fake_connections,
        process_name_fn=lambda pid: pid_map.get(pid, "unknown"),
        platform_name="darwin",
    )

    assert len(result.port_conflicts) == 2
    assert result.port_conflicts[0] == {
        "port": 80,
        "pid": 4242,
        "process": "nginx",
        "status": "in_use",
    }
    assert result.port_conflicts[1] == {
        "port": 8000,
        "pid": 7777,
        "process": "python",
        "status": "in_use",
    }
    assert any("80, 8000" in w for w in result.warnings)

    def raise_access_denied() -> list[object]:
        raise psutil.AccessDenied(pid=0)

    denied_result = run_prechecks(
        app_port=8000,
        command_runner=fake_runner,
        host_ram_bytes_fn=lambda: 16384 * 1024 * 1024,
        net_connections_fn=raise_access_denied,
        platform_name="darwin",
    )
    assert denied_result.port_conflicts == []
    assert any("denied" in w.lower() for w in denied_result.warnings)


def test_prechecks_rootless_linux_port_block(tmp_path: Path) -> None:
    """Rootless Linux Docker flags port block when ip_unprivileged_port_start=1024."""
    sysctl_blocked = tmp_path / "ip_unprivileged_port_start_blocked"
    sysctl_blocked.write_text("1024\n", encoding="utf-8")

    sysctl_allowed = tmp_path / "ip_unprivileged_port_start_allowed"
    sysctl_allowed.write_text("80\n", encoding="utf-8")

    def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        _ = timeout_s
        if cmd[:2] == ["docker", "version"]:
            return _completed(cmd, 0, "27.5.0\n")
        if cmd[:3] == ["docker", "compose", "version"]:
            return _completed(cmd, 0, "2.31.0\n")
        if cmd[:2] == ["docker", "info"] and "{{.MemTotal}}" in cmd:
            return _completed(cmd, 0, f"{16384 * 1024 * 1024}\n")
        if cmd[:2] == ["docker", "info"] and "{{.SecurityOptions}}" in cmd:
            return _completed(cmd, 0, "[name=seccomp,profile=builtin name=rootless]\n")
        return _completed(cmd, 1)

    blocked = run_prechecks(
        app_port=8000,
        command_runner=fake_runner,
        host_ram_bytes_fn=lambda: 16384 * 1024 * 1024,
        net_connections_fn=lambda: [],
        platform_name="linux",
        sysctl_path=sysctl_blocked,
    )
    assert blocked.rootless_port_blocked is True
    assert any("ip_unprivileged_port_start=1024" in w for w in blocked.warnings)

    allowed = run_prechecks(
        app_port=8000,
        command_runner=fake_runner,
        host_ram_bytes_fn=lambda: 16384 * 1024 * 1024,
        net_connections_fn=lambda: [],
        platform_name="linux",
        sysctl_path=sysctl_allowed,
    )
    assert allowed.rootless_port_blocked is False


def test_prechecks_api_endpoint_and_apiclient_wiring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /api/prechecks validates query port and returns PrecheckResult schema."""
    expected = PrecheckResult(
        docker_available=True,
        docker_version="29.7.2",
        compose_available=True,
        compose_version="5.3.1",
        rootless_port_blocked=False,
        port_conflicts=[],
        host_ram_mb=32768,
        docker_vm_ram_mb=8192,
        warnings=[],
    )
    captured_ports: list[int] = []

    def fake_run_prechecks(*, app_port: int = 8000) -> PrecheckResult:
        captured_ports.append(app_port)
        return expected

    monkeypatch.setattr(app_module, "run_prechecks", fake_run_prechecks)

    app = create_app(host="127.0.0.1", port=8787, localprod_home=tmp_path)
    client = TestClient(app, base_url="http://127.0.0.1:8787")

    resp = client.get("/api/prechecks?app_port=8005")
    assert resp.status_code == 200
    assert captured_ports == [8005]
    assert PrecheckResult.model_validate(resp.json()) == expected

    # Verify apiClient.js reads meta tags and exposes prechecks + ws-ticket methods.
    js_resp = client.get("/static/apiClient.js")
    assert js_resp.status_code == 200
    for needle in (
        "localprod-token",
        "localprod-csrf",
        "X-LocalProd-Token",
        "X-LocalProd-CSRF",
        "getPrechecks",
        "requestWsTicket",
        "/api/auth/ws-ticket",
    ):
        assert needle in js_resp.text
