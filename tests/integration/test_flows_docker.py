"""Live Docker integration tests for HAR scrubbing and 50MB upload rejection (HTTP 413)."""

from __future__ import annotations

import asyncio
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

from localprod.audit.transport import build_loopback_client
from localprod.config.paths import safe_join
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.models import EnvVarItem, ProjectConfig, ResourceLimits
from localprod.recorder.generators import get_upload_spec, stream_upload_probe_https
from localprod.recorder.har import parse_and_scrub_har
from localprod.recorder.scrubber import FlowScrubber, write_scrubbed_flow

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
                domain,
                http_port=http_port,
                https_port=https_port,
                ca_cert_path=ca_cert_path,
            ) as client:
                if client.get(url).status_code == 200:
                    return
        except (httpx.HTTPError, ssl.SSLError, OSError):
            pass
        time.sleep(0.4)
    raise TimeoutError(f"Stack did not become ready at {url}")


def test_live_har_scrub_and_50mb_upload_rejected_413(tmp_path: Path) -> None:
    """Verify scrubbed HAR leaves zero secrets on disk and 50MB upload gets 413 from Caddy."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

    raw_secret = "LiveHar+Secret/Token=20!"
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
        slug=f"flows-{short_id}",
        name="Flows Live Target",
        domain="test-flows.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        max_upload_mb=10,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        env_vars=[
            EnvVarItem(
                key="FLOW_API_SECRET",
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

    # Import and scrub a HAR payload containing raw, URL-encoded, and Base64 secrets.
    har_payload = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "time": 12,
                    "request": {
                        "method": "GET",
                        "url": f"https://{trusted.domain}/static/app.css",
                        "headers": [],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": ""}},
                },
                {
                    "time": 180,
                    "request": {
                        "method": "POST",
                        "url": f"https://{trusted.domain}/echo-secret?s={url_secret}&b={b64_secret}",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {raw_secret}"},
                            {"name": "Cookie", "value": "sessionid=har-cookie-secret"},
                            {"name": "X-CSRFToken", "value": "har-csrf-123456"},
                        ],
                        "postData": {
                            "mimeType": "application/x-www-form-urlencoded",
                            "params": [
                                {"name": "password", "value": "har-pass-secret"},
                                {"name": "secret_note", "value": raw_secret},
                                {"name": "csrfmiddlewaretoken", "value": "har-csrf-123456"},
                            ],
                        },
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "content": {"mimeType": "text/plain", "text": raw_secret},
                    },
                },
            ],
        }
    }
    scrubber = FlowScrubber(secret_values=[raw_secret], secret_keys=["FLOW_API_SECRET"])
    flow, review = parse_and_scrub_har(
        har_payload,
        scrubber=scrubber,
        name="Live HAR Import",
        flow_id="live-har-import",
    )
    flows_dir = safe_join(app_dir, ".localprod", "flows")
    write_scrubbed_flow(flows_dir, flow)

    assert len(flow.steps) == 1
    assert review["counts"]["authorization"] >= 1
    assert review["counts"]["cookies"] >= 1
    assert review["counts"]["csrf_tokens"] >= 1
    assert review["counts"]["passwords"] >= 1
    assert review["counts"]["env_secrets"] >= 1

    forbidden_bytes = [
        raw_secret.encode("utf-8"),
        url_secret.encode("utf-8"),
        b64_secret.encode("ascii"),
        b"har-cookie-secret",
        b"har-pass-secret",
        b"har-csrf-123456",
    ]
    for file_path in tmp_path.rglob("*"):
        if not file_path.is_file() or file_path.name == ".env.secrets":
            continue
        data = file_path.read_bytes()
        for needle in forbidden_bytes:
            assert needle not in data, f"Secret bytes leaked in {file_path}!"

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

        spec_ok = get_upload_spec("2MB JPEG synthetic")
        status_ok = asyncio.run(
            stream_upload_probe_https(
                trusted.domain,
                https_port=https_port,
                upload_path="/upload?name=small.jpg",
                fixture_label=str(spec_ok["id"]),
                ca_cert_path=ca_cert_path,
                timeout_s=30.0,
            )
        )
        assert status_ok == 201, f"Expected 201 for 2MB JPEG, got {status_ok}"

        spec_big = get_upload_spec("50MB oversized synthetic")
        status_big = asyncio.run(
            stream_upload_probe_https(
                trusted.domain,
                https_port=https_port,
                upload_path="/upload?name=oversized.bin",
                fixture_label=str(spec_big["id"]),
                ca_cert_path=ca_cert_path,
                timeout_s=30.0,
            )
        )
        assert status_big == 413, f"Expected 413 for 50MB upload, got {status_big}"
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
