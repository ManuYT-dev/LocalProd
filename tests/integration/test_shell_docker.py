"""Live Docker Engine PTY WebSocket shell integration tests on ephemeral containers."""

from __future__ import annotations

import json
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from localprod.api.app import create_app
from localprod.api.security import CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.models import ProjectConfig, ResourceLimits

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"


def _pick_ephemeral_port(preferred: int) -> int:
    """Return `preferred` loopback TCP port if free on 127.0.0.1, else pick a free high port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as fallback:
        fallback.bind(("127.0.0.1", 0))
        return int(fallback.getsockname()[1])


def _run_docker_check(args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
    """Run a diagnostic `docker` CLI command with `shell=False`."""
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=timeout_s,
        check=False,
    )


def test_live_docker_pty_websocket_shell_command_resize_and_single_use_ticket(
    tmp_path: Path,
) -> None:
    """Connect over real Docker Engine PTY socket, execute command, resize, and reject reuse."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

    home_dir = tmp_path / "localprod_home"
    runtime_dir = tmp_path / "runtime"
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"shell-{short_id}",
        name="Minimal Shell Parity Target",
        domain="shell.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        resources=ResourceLimits(
            preset="tiny",
            cpus=0.5,
            memory_mb=512,
            swap_lock=True,
            pids_limit=256,
        ),
        profiles=[],
    )
    store.save_project(project)
    store.trust_workspace(app_dir)
    trusted_project = store.get_project(project.slug)

    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )
    app = create_app(
        host="127.0.0.1",
        port=8787,
        localprod_home=home_dir,
        project_store=store,
        docker_manager=manager,
    )
    auth = app.state.session_auth
    client = TestClient(app, base_url="http://127.0.0.1:8787")
    assert client.get("/").status_code == 200

    try:
        states = manager.up(
            trusted_project,
            project_dir=app_dir,
            runtime_dir=runtime_dir,
            http_port=http_port,
            https_port=https_port,
            compose_project=compose_project,
            build=True,
            pki_volume=pki_volume,
            bind_host="127.0.0.1",
        )
        by_id = {svc.id: svc for svc in states}
        assert by_id["app"].status == "running"

        # Mint a real single-use shell ticket via POST /api/auth/ws-ticket.
        ticket_resp = client.post(
            "/api/auth/ws-ticket",
            json={"scope": "shell"},
            headers={
                TOKEN_HEADER_NAME: auth.token,
                CSRF_HEADER_NAME: auth.csrf_token,
                "Origin": "http://127.0.0.1:8787",
            },
        )
        assert ticket_resp.status_code == 200
        ticket = str(ticket_resp.json()["ticket"])
        assert len(ticket) >= 20

        # Spoofed Origin is rejected with 1008 BEFORE consuming the valid ticket.
        with pytest.raises(WebSocketDisconnect) as bad_origin_exc:
            with client.websocket_connect(
                f"/ws/shell/{trusted_project.slug}/app?ticket={ticket}",
                headers={"host": "127.0.0.1:8787", "origin": "http://evil.example"},
            ):
                pass
        assert bad_origin_exc.value.code == 1008

        # Connect with valid Origin + single-use ticket, resize PTY, and run shell command.
        captured_output = ""
        with client.websocket_connect(
            f"/ws/shell/{trusted_project.slug}/app?ticket={ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ) as ws:
            ws.send_text(json.dumps({"type": "resize", "cols": 100, "rows": 30}))
            ws.send_text("echo hello-localprod\n")
            ws.send_text("exit\n")

            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                try:
                    chunk = ws.receive_text()
                except WebSocketDisconnect:
                    break
                captured_output += chunk
                if "hello-localprod" in captured_output:
                    # Drain briefly so exit completes cleanly.
                    break

        assert "hello-localprod" in captured_output

        # Replaying the exact same single-use ticket must be rejected with 1008.
        with pytest.raises(WebSocketDisconnect) as replay_exc:
            with client.websocket_connect(
                f"/ws/shell/{trusted_project.slug}/app?ticket={ticket}",
                headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
            ):
                pass
        assert replay_exc.value.code == 1008
    finally:
        try:
            manager.down(
                compose_project,
                runtime_dir=runtime_dir,
                remove_volumes=True,
                remove_orphans=True,
            )
        finally:
            _run_docker_check(["volume", "rm", "-f", pki_volume], timeout_s=10.0)

    # Confirm zero leftover containers, networks, or volumes remain.
    rem_containers = _run_docker_check(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_containers.stdout.strip() == ""

    rem_networks = _run_docker_check(
        ["network", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_networks.stdout.strip() == ""

    rem_volumes = _run_docker_check(
        ["volume", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_volumes.stdout.strip() == ""

    rem_pki = _run_docker_check(["volume", "ls", "--filter", f"name=^{pki_volume}$", "-q"])
    assert rem_pki.stdout.strip() == ""
