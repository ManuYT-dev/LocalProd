"""Live Docker integration test for recorder sidecar, Caddy hot-reload, and zero-leak disk scan."""

from __future__ import annotations

import base64
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest

from localprod.api.routes.recorder import start_recording_session, stop_recording_session
from localprod.audit.transport import build_loopback_client
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.models import EnvVarItem, ProjectConfig, ResourceLimits

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"


def _pick_ephemeral_port(preferred: int) -> int:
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


def _wait_for_root_ca(compose_project: str, pki_volume: str, out_path: Path) -> None:
    deadline = time.monotonic() + 30.0
    last_err = "no attempt"
    while time.monotonic() < deadline:
        try:
            extract_root_ca(compose_project, pki_volume=pki_volume, out_path=out_path)
            return
        except DockerError as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Caddy root CA unavailable: {last_err}")


def _wait_for_ready(
    domain: str,
    http_port: int,
    https_port: int,
    ca_cert_path: Path,
) -> None:
    deadline = time.monotonic() + 30.0
    url = f"https://{domain}:{https_port}/health"
    while time.monotonic() < deadline:
        try:
            with build_loopback_client(
                domain, http_port=http_port, https_port=https_port, ca_cert_path=ca_cert_path
            ) as client:
                if client.get(url).status_code == 200:
                    return
        except (httpx.HTTPError, ssl.SSLError, OSError):
            pass
        time.sleep(0.4)
    raise TimeoutError(f"Stack did not become ready at {url}")


def test_live_recorder_sidecar_streaming_and_zero_secret_disk_scan(tmp_path: Path) -> None:
    """Record live traffic + 1.2MB upload through Caddy -> recorder, verify clean JSON on disk."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

    raw_secret = "LiveRec+Secret/Token=99!"
    url_secret = quote(raw_secret, safe="")
    b64_secret = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")

    home_dir = tmp_path / "localprod_home"
    runtime_dir = tmp_path / "runtime"
    ca_cert_path = tmp_path / "root.crt"
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"rec-{short_id}",
        name="Recorder Live Target",
        domain="test-recorder.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        max_upload_mb=20,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        env_vars=[
            EnvVarItem(
                key="REC_API_SECRET",
                value=raw_secret,
                is_secret=True,
                storage_target=".env.secrets",
            )
        ],
        resources=ResourceLimits(preset="tiny", cpus=0.5, memory_mb=512, swap_lock=True),
        profiles=[],
    )
    store.save_project(project)
    store.trust_workspace(app_dir)
    trusted = store.get_project(project.slug)
    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )

    try:
        manager.up(
            trusted,
            project_dir=app_dir,
            runtime_dir=runtime_dir,
            http_port=http_port,
            https_port=https_port,
            compose_project=compose_project,
            build=True,
            pki_volume=pki_volume,
            bind_host="127.0.0.1",
        )
        _wait_for_root_ca(compose_project, pki_volume, ca_cert_path)
        _wait_for_ready(trusted.domain, http_port, https_port, ca_cert_path)

        start_recording_session(
            manager,
            store,
            trusted,
            runtime_dir=runtime_dir,
            compose_project=compose_project,
            http_port=http_port,
            https_port=https_port,
            pki_volume=pki_volume,
            bind_host="127.0.0.1",
        )
        time.sleep(0.4)

        upload_payload = b"L" * (1200 * 1024)  # 1.2 MiB triggers SpooledTemporaryFile rollover
        with build_loopback_client(
            trusted.domain,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=20.0,
        ) as client:
            r_echo = client.get(
                f"https://{trusted.domain}:{https_port}/echo-secret?s={url_secret}&b={b64_secret}",
                headers={
                    "Authorization": f"Bearer {raw_secret}",
                    "Cookie": "sessionid=live-secret-cookie",
                    "X-Api-Secret": raw_secret,
                },
            )
            assert r_echo.status_code == 200, r_echo.text
            assert r_echo.json()["has_authorization"] is True

            # Static noise requests (both Caddy /static/* and sidecar /assets/*) are filtered out.
            client.get(f"https://{trusted.domain}:{https_port}/static/noise.css")
            client.get(f"https://{trusted.domain}:{https_port}/assets/noise.css")

            r_up = client.post(
                f"https://{trusted.domain}:{https_port}/upload?name=hero.bin",
                content=upload_payload,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert r_up.status_code == 201, r_up.text
            assert r_up.json()["bytes"] == len(upload_payload)

        flow, review, extracted = stop_recording_session(
            manager,
            store,
            trusted,
            flow_name="Live Recorded Session",
            runtime_dir=runtime_dir,
            compose_project=compose_project,
            http_port=http_port,
            https_port=https_port,
            pki_volume=pki_volume,
        )

        paths = [s.path for s in flow.steps]
        assert any(p.startswith("/echo-secret") for p in paths), paths
        assert any(p.startswith("/upload") for p in paths), paths
        assert not any(p.endswith(".css") for p in paths), paths
        assert "hero.bin" in extracted
        assert review["counts"]["authorization"] >= 1
        assert review["counts"]["cookies"] >= 1
        assert review["counts"]["env_secrets"] >= 1

        hero_file = app_dir / ".localprod" / "recordings" / "files" / "hero.bin"
        assert hero_file.is_file()
        assert hero_file.stat().st_size == len(upload_payload)

        # Verify recursive disk scan under tmp_path finds ZERO raw/URL/b64 secret bytes
        # (excluding .env.secrets itself, which is the isolated secret store).
        forbidden_bytes = [
            raw_secret.encode("utf-8"),
            url_secret.encode("utf-8"),
            b64_secret.encode("ascii"),
            b"live-secret-cookie",
        ]
        for file_path in tmp_path.rglob("*"):
            if not file_path.is_file() or file_path.name == ".env.secrets":
                continue
            data = file_path.read_bytes()
            for needle in forbidden_bytes:
                assert needle not in data, f"Secret bytes leaked in {file_path}!"

        # Verify Caddy hot-reloaded back to normal app upstream cleanly.
        _wait_for_ready(trusted.domain, http_port, https_port, ca_cert_path)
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
