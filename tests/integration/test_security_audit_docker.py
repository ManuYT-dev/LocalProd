"""Live Docker integration test for expanded security audit and SIGTERM graceful drain probe."""

from __future__ import annotations

import secrets
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from localprod.audit.security import run_security_audit, run_shutdown_probe
from localprod.audit.transport import build_loopback_client
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.models import EnvVarItem, ProjectConfig, ResourceLimits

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
    """Run a diagnostic `docker` CLI inspection command with `shell=False`."""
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


def _wait_and_extract_root_ca(
    compose_project: str,
    *,
    pki_volume: str,
    out_path: Path,
    timeout_s: float = 30.0,
) -> bytes:
    """Poll `extract_root_ca` until Caddy finishes generating its ephemeral local PKI."""
    deadline = time.monotonic() + timeout_s
    last_err = "no attempt"
    while time.monotonic() < deadline:
        try:
            return extract_root_ca(
                compose_project,
                pki_volume=pki_volume,
                out_path=out_path,
            )
        except DockerError as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Caddy root CA did not become available in {timeout_s}s: {last_err}")


def _wait_for_stack_ready(
    domain: str,
    http_port: int,
    https_port: int,
    ca_cert_path: Path,
    timeout_s: float = 30.0,
) -> None:
    """Wait until HTTPS `/health` succeeds over verified TLS using extracted `root.crt`."""
    deadline = time.monotonic() + timeout_s
    url = f"https://{domain}:{https_port}/health"
    last_err = "no response"
    while time.monotonic() < deadline:
        try:
            with build_loopback_client(
                domain,
                http_port=http_port,
                https_port=https_port,
                ca_cert_path=ca_cert_path,
                timeout=4.0,
            ) as client:
                resp = client.get(url)
            if resp.status_code == 200:
                return
            last_err = f"HTTP {resp.status_code}"
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Ephemeral stack did not become ready at {url}: {last_err}")


def test_live_security_audit_and_sigterm_probe(tmp_path: Path) -> None:
    """Run expanded security audit (with intentional `DEBUG=true`) and `SIGTERM` drain probe."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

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
        slug=f"secaudit-{short_id}",
        name="Security Audit Integration Target",
        domain="test-secaudit.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        env_vars=[
            EnvVarItem(
                key="DEBUG",
                value="true",
                is_secret=False,
                storage_target="project.yaml",
            ),
        ],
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
        by_svc = {svc.id: svc for svc in states}
        assert by_svc["proxy"].status == "running"
        assert by_svc["app"].status == "running"

        _wait_and_extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            out_path=ca_cert_path,
        )
        _wait_for_stack_ready(
            trusted_project.domain,
            http_port,
            https_port,
            ca_cert_path,
        )

        # 1. Expanded security audit against live DEBUG=true minimal_app + Caddy
        checks = run_security_audit(
            trusted_project,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            compose_project=compose_project,
        )
        by_id = {item.id: item for item in checks}

        assert by_id["debug_env_check"].status in {"fail", "warn"}, by_id["debug_env_check"].detail
        assert by_id["error_leak_probes"].status == "fail", by_id["error_leak_probes"].detail
        assert "/500" in by_id["error_leak_probes"].detail
        assert by_id["non_root_container"].status == "pass", by_id["non_root_container"].detail
        assert "appuser" in by_id["non_root_container"].detail
        assert by_id["exposed_internal_ports"].status == "pass", (
            by_id["exposed_internal_ports"].detail
        )

        # 2. Mid-flight SIGTERM graceful drain probe against live minimal_app + Caddy
        drain_report = run_shutdown_probe(
            trusted_project,
            signal="SIGTERM",
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            compose_project=compose_project,
            concurrency=3,
            request_delay_ms=1000,
            grace_period_s=10,
        )
        assert drain_report["signal"] == "SIGTERM"
        assert drain_report["total_requests"] == 3
        assert drain_report["completed_200"] + drain_report["dropped_or_error"] == 3
        assert drain_report["completed_200"] == 3, drain_report
        assert drain_report["drained_cleanly"] is True, drain_report
        assert drain_report["duration_ms"] > 0.0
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
