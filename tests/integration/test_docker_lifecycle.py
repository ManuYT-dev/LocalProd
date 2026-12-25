"""Live Docker Compose lifecycle, telemetry, logs, HTTP->HTTPS, and paired `docker update` tests."""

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


def _wait_for_caddy_redirect(
    http_port: int,
    domain: str,
    timeout_s: float = 30.0,
) -> httpx.Response:
    """Poll `http://127.0.0.1:<http_port>/health` until Caddy returns HTTP->HTTPS 301/308."""
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{http_port}/health"
    last_err = "no response"

    while time.monotonic() < deadline:
        try:
            resp = httpx.get(
                url,
                headers={"Host": domain},
                follow_redirects=False,
                timeout=3.0,
            )
            if resp.status_code in {301, 308}:
                return resp
            last_err = f"HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            last_err = str(exc)
        time.sleep(0.4)

    raise TimeoutError(f"Caddy HTTP->HTTPS redirect did not become ready at {url}: {last_err}")


def _wait_for_https_health(
    https_port: int,
    domain: str,
    caddy_cid: str,
    ca_file: Path,
    timeout_s: float = 30.0,
) -> httpx.Response:
    """Extract ephemeral Caddy `root.crt` and verify `https://<domain>/health` without OS trust."""
    deadline = time.monotonic() + timeout_s
    url = f"https://127.0.0.1:{https_port}/health"
    last_err = "CA certificate not ready"

    while time.monotonic() < deadline:
        cat_res = _run_docker_check(
            ["exec", caddy_cid, "cat", "/data/caddy/pki/authorities/local/root.crt"],
            timeout_s=5.0,
        )
        if cat_res.returncode == 0 and "BEGIN CERTIFICATE" in cat_res.stdout:
            ca_file.write_text(cat_res.stdout, encoding="utf-8", newline="\n")
            ssl_ctx = ssl.create_default_context(cafile=str(ca_file))
            try:
                with httpx.Client(verify=ssl_ctx, timeout=4.0) as client:
                    resp = client.get(
                        url,
                        headers={"Host": domain},
                        extensions={"sni_hostname": domain.encode("ascii")},
                    )
                if resp.status_code == 200:
                    return resp
                last_err = f"HTTP {resp.status_code}: {resp.text}"
            except (httpx.HTTPError, ssl.SSLError) as exc:
                last_err = str(exc)
        time.sleep(0.5)

    raise TimeoutError(f"HTTPS health endpoint did not become ready at {url}: {last_err}")


def test_live_docker_lifecycle_telemetry_logs_redirect_and_paired_update(
    tmp_path: Path,
) -> None:
    """Build and run `minimal_app` + Caddy on ephemeral resources and verify clean teardown."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

    home_dir = tmp_path / "localprod_home"
    runtime_dir = tmp_path / "runtime"
    ca_cert_path = tmp_path / "ephemeral_root.crt"
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"minimal-{short_id}",
        name="Minimal Parity Target",
        domain="minimal.internal",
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
        probe_cgroup_throttling=True,
    )

    try:
        # 1. Start ephemeral stack (`caddy` + `app`).
        initial_states = manager.up(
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
        by_id = {svc.id: svc for svc in initial_states}
        assert by_id["proxy"].status == "running"
        assert by_id["app"].status == "running"

        # 2. Verify HTTP -> HTTPS redirect on 18080 and verified TLS healthcheck on 18443.
        redirect_resp = _wait_for_caddy_redirect(http_port, trusted_project.domain)
        assert redirect_resp.status_code in {301, 308}
        location = redirect_resp.headers.get("location", "")
        assert location.startswith(f"https://{trusted_project.domain}/")

        caddy_cid = manager._find_container_id(compose_project, "caddy", include_stopped=False)
        app_cid = manager._find_container_id(compose_project, "app", include_stopped=False)

        https_resp = _wait_for_https_health(
            https_port,
            trusted_project.domain,
            caddy_cid,
            ca_cert_path,
        )
        assert https_resp.status_code == 200
        assert https_resp.json() == {"status": "ok"}

        # 3. Live `get_service_states()` returns running telemetry (`cpu_pct`, `ram_mb`, caps).
        live_states = {
            svc.id: svc
            for svc in manager.get_service_states(trusted_project, compose_project=compose_project)
        }
        assert live_states["proxy"].status == "running"
        assert live_states["proxy"].ram_mb > 0.0
        assert live_states["app"].status == "running"
        assert live_states["app"].cpu_pct >= 0.0
        assert live_states["app"].ram_mb > 0.0
        assert live_states["app"].cpu_cap_pct == 50.0
        assert live_states["app"].ram_cap_mb == 512.0

        # 4. Live `get_logs()` returns server startup output.
        app_logs = manager.get_logs(
            compose_project,
            "app",
            tail=100,
            runtime_dir=runtime_dir,
        )
        assert any("listening on 0.0.0.0:8000" in line for line in app_logs)

        # 5. Live paired `docker update` changes limits without crashing or restarting container.
        started_before = _run_docker_check(
            ["inspect", "--format", "{{.State.StartedAt}}", app_cid]
        ).stdout.strip()

        update_res = manager.update_container_resources(
            compose_project,
            "app",
            cpus=0.75,
            memory_mb=768,
            swap_lock=True,
            project_slug=trusted_project.slug,
        )
        assert update_res["updated"] is True
        assert update_res["memory_swap_mb"] == 768

        started_after = _run_docker_check(
            ["inspect", "--format", "{{.State.StartedAt}}", app_cid]
        ).stdout.strip()
        assert started_after == started_before

        updated_states = {
            svc.id: svc
            for svc in manager.get_service_states(
                store.get_project(trusted_project.slug),
                compose_project=compose_project,
            )
        }
        assert updated_states["app"].status == "running"
        assert updated_states["app"].cpu_cap_pct == 75.0
        assert updated_states["app"].ram_cap_mb == 768.0
        assert store.get_project(trusted_project.slug).resources.memory_mb == 768

        # 6. Live `restart(signal="SIGTERM")` drains cleanly and comes back healthy.
        manager.restart(
            compose_project,
            "app",
            runtime_dir=runtime_dir,
            signal="SIGTERM",
            grace_period_s=10,
        )
        post_restart_https = _wait_for_https_health(
            https_port,
            trusted_project.domain,
            caddy_cid,
            ca_cert_path,
        )
        assert post_restart_https.status_code == 200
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

    # 7. Verify zero orphan containers, networks, or volumes remain after teardown.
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
