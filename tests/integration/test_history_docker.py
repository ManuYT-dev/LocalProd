"""Live Docker integration test for history persistence, comparison, and report export."""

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

from localprod.audit.smoke import run_smoke_test, summarize_smoke_checks
from localprod.audit.transport import build_loopback_client
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.history.exporter import export_report
from localprod.history.store import HistoryStore, compare_runs
from localprod.models import ProjectConfig, ResourceLimits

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


def _wait_and_extract_root_ca(
    compose_project: str,
    *,
    pki_volume: str,
    out_path: Path,
    timeout_s: float = 30.0,
) -> bytes:
    deadline = time.monotonic() + timeout_s
    last_err = "no attempt"
    while time.monotonic() < deadline:
        try:
            return extract_root_ca(compose_project, pki_volume=pki_volume, out_path=out_path)
        except DockerError as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Caddy root CA unavailable in {timeout_s}s: {last_err}")


def _wait_for_stack_ready(
    domain: str,
    http_port: int,
    https_port: int,
    ca_cert_path: Path,
    timeout_s: float = 30.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    url = f"https://{domain}:{https_port}/health"
    while time.monotonic() < deadline:
        try:
            with build_loopback_client(
                domain,
                http_port=http_port,
                https_port=https_port,
                ca_cert_path=ca_cert_path,
                timeout=4.0,
            ) as client:
                if client.get(url).status_code == 200:
                    return
        except (httpx.HTTPError, ssl.SSLError, OSError):
            pass
        time.sleep(0.5)
    raise TimeoutError(f"Stack did not become ready at {url}")


def test_live_history_smoke_runs_compare_and_export(tmp_path: Path) -> None:
    """Save two live smoke runs against `minimal_app`, diff them, and export HTML & Markdown."""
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
        slug=f"hist-{short_id}",
        name="History Live Target",
        domain="test-hist.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        workers=2,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        resources=ResourceLimits(preset="tiny", cpus=0.5, memory_mb=512, swap_lock=True),
    )
    store.save_project(project)
    store.trust_workspace(app_dir)
    trusted = store.get_project(project.slug)
    hstore = HistoryStore(store)
    docker_manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )

    try:
        docker_manager.up(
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
        _wait_and_extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            out_path=ca_cert_path,
        )
        _wait_for_stack_ready(trusted.domain, http_port, https_port, ca_cert_path)

        checks_a = run_smoke_test(
            trusted,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
        )
        sum_a = summarize_smoke_checks(checks_a)
        run_a = hstore.save_entry(
            trusted.slug,
            kind="smoke",
            label="Run A (workers=2)",
            metrics={
                "passed": sum_a["passed"],
                "warnings": sum_a["warned"],
                "failed": sum_a["failed"],
                "workers": 2,
            },
            run_id="live-run-a",
        )

        checks_b = run_smoke_test(
            trusted,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
        )
        sum_b = summarize_smoke_checks(checks_b)
        run_b = hstore.save_entry(
            trusted.slug,
            kind="smoke",
            label="Run B (workers=4)",
            metrics={
                "passed": sum_b["passed"],
                "warnings": sum_b["warned"],
                "failed": sum_b["failed"],
                "workers": 4,
            },
            run_id="live-run-b",
        )

        rows = {row["key"]: row for row in compare_runs(run_a, run_b)}
        assert rows["workers"]["delta"] == 2.0
        assert len(hstore.list_entries(trusted.slug)) == 2

        html_out = export_report(trusted.slug, run_a, run_b, "html")
        md_out = export_report(trusted.slug, run_a, run_b, "markdown")
        assert "LocalProd Run Report" in html_out["content"]
        assert "Run B (workers=4)" in md_out["content"]
    finally:
        try:
            docker_manager.down(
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
    rem_pki = _run_docker_check(["volume", "ls", "--filter", f"name=^{pki_volume}$", "-q"])
    assert rem_pki.stdout.strip() == ""
