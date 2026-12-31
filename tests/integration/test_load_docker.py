"""Live Docker integration test for Stage 2 multiprocess load engine over HTTP/2 TLS."""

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

from localprod.api.routes.load import _build_container_telemetry_fn
from localprod.audit.transport import build_loopback_client
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.load.manager import LoadTestManager
from localprod.models import (
    FlowDefinition,
    FlowStep,
    LoadTestConfig,
    PersonaConfig,
    ProjectConfig,
    ResourceLimits,
)

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"
BUGGY_DEMO_DIR = REPO_ROOT / "examples" / "buggy-demo"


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


def test_live_load_mix_breakpoint_and_abort_over_https_h2(tmp_path: Path) -> None:
    """Run Traffic Mix, Breakpoint, and hard Abort against live Caddy + `minimal_app`."""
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
    secret_sentinel = f"LoadSecretSentinel-{short_id}"
    project = ProjectConfig(
        slug=f"load-{short_id}",
        name="Load Integration Target",
        domain="test-load.internal",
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

    docker_manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )
    load_manager = LoadTestManager()
    load_manager.prewarm()

    try:
        states = docker_manager.up(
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

        # 1. Traffic Mix over HTTP/2 TLS targeting `/` and `/health`.
        mix_flow = FlowDefinition(
            id="flow-mix-root-health",
            name="Root & Health Mix",
            source="manual",
            steps=[
                FlowStep(id="s1", method="GET", path="/", status_expected=200),
                FlowStep(id="s2", method="GET", path="/health", status_expected=200),
            ],
        )
        mix_cfg = LoadTestConfig(
            mode="mix",
            ramp_up_s=0,
            duration_s=3,
            personas=[
                PersonaConfig(
                    id="p-readers",
                    name="Readers",
                    flow_id=mix_flow.id,
                    virtual_users=3,
                    think_time_s=0.05,
                )
            ],
        )
        load_manager.start(
            trusted_project.slug,
            trusted_project,
            mix_cfg,
            [mix_flow],
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            secret_values=[secret_sentinel],
            secret_keys=["APP_SECRET"],
            snapshot_interval_s=0.5,
        )
        mix_snap = load_manager.wait_for_completion(trusted_project.slug, timeout_s=300.0)
        assert mix_snap.state == "completed"
        assert mix_snap.rps > 0.0
        assert mix_snap.p50_ms >= 0.0
        assert mix_snap.p95_ms >= mix_snap.p50_ms
        assert mix_snap.error_rate_pct == 0.0
        assert secret_sentinel not in mix_snap.model_dump_json()

        # 2. Auto-Breakpoint ("Find My Limit") against `/slow?ms=120` with tight 50ms p95 cap.
        bp_flow = FlowDefinition(
            id="flow-bp-slow",
            name="Slow Endpoint Breakpoint",
            source="manual",
            steps=[FlowStep(id="s1", method="GET", path="/slow?ms=120", status_expected=200)],
        )
        bp_cfg = LoadTestConfig(
            mode="breakpoint",
            ramp_up_s=0,
            duration_s=15,
            step_users=2,
            step_interval_s=2,
            p95_threshold_ms=50.0,
            error_rate_threshold_pct=5.0,
            personas=[
                PersonaConfig(
                    id="p-bp",
                    name="Breakpoint Users",
                    flow_id=bp_flow.id,
                    virtual_users=2,
                    think_time_s=0.02,
                )
            ],
        )
        load_manager.start(
            trusted_project.slug,
            trusted_project,
            bp_cfg,
            [bp_flow],
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            snapshot_interval_s=0.5,
        )
        bp_snap = load_manager.wait_for_completion(trusted_project.slug, timeout_s=300.0)
        bp_result = load_manager.get_last_result(trusted_project.slug)
        assert bp_snap.state == "completed"
        assert bp_snap.p95_ms > 50.0
        assert bp_result is not None
        assert bp_result["breakpoint_tripped"] is True

        # 3. Hard Abort kill-switch stops a 30s run in < 3.5s with active_vus == 0.
        long_cfg = LoadTestConfig(
            mode="mix",
            ramp_up_s=0,
            duration_s=30,
            personas=[
                PersonaConfig(
                    id="p-long",
                    name="Long Mix",
                    flow_id=mix_flow.id,
                    virtual_users=2,
                    think_time_s=0.05,
                )
            ],
        )
        load_manager.start(
            trusted_project.slug,
            trusted_project,
            long_cfg,
            [mix_flow],
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            snapshot_interval_s=0.5,
        )
        active_deadline = time.monotonic() + 60.0
        while time.monotonic() < active_deadline:
            live_snap = load_manager.get_snapshot(trusted_project.slug)
            if len(live_snap.series) >= 1 or live_snap.rps > 0.0:
                break
            time.sleep(0.25)
        t_abort = time.monotonic()
        aborted = load_manager.abort(trusted_project.slug)
        abort_elapsed = time.monotonic() - t_abort
        assert aborted.state == "aborted"
        assert aborted.active_vus == 0
        assert abort_elapsed < 3.5
    finally:
        load_manager.shutdown()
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


def test_live_soak_rss_leak_slope_against_buggy_demo(tmp_path: Path) -> None:
    """Measure sustained post-warmup RSS climb against `examples/buggy-demo` retained leak."""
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
    app_dir = tmp_path / "buggy_demo"
    shutil.copytree(
        BUGGY_DEMO_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"soak-{short_id}",
        name="Buggy Demo Soak Target",
        domain="test-soak.internal",
        mode="managed",
        path=str(app_dir),
        framework="fastapi",
        packager="requirements",
        app_port=8002,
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

    docker_manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )
    load_manager = LoadTestManager()
    load_manager.prewarm()

    try:
        states = docker_manager.up(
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

        leak_flow = FlowDefinition(
            id="flow-soak-leak",
            name="Retained RSS Leak Soak",
            source="manual",
            steps=[
                FlowStep(
                    id="s1",
                    method="GET",
                    path="/bug/memory-spike?mb=6&retain=true",
                    status_expected=200,
                )
            ],
        )
        soak_cfg = LoadTestConfig(
            mode="mix",
            ramp_up_s=0,
            duration_s=7,
            soak_warmup_s=1.0,
            personas=[
                PersonaConfig(
                    id="p-soak",
                    name="Soak Leak VU",
                    flow_id=leak_flow.id,
                    virtual_users=1,
                    think_time_s=0.8,
                )
            ],
        )
        telemetry_fn = _build_container_telemetry_fn(
            docker_manager,
            trusted_project,
            compose_project,
        )
        load_manager.start(
            trusted_project.slug,
            trusted_project,
            soak_cfg,
            [leak_flow],
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            telemetry_fn=telemetry_fn,
            snapshot_interval_s=0.5,
        )
        soak_snap = load_manager.wait_for_completion(trusted_project.slug, timeout_s=300.0)
        assert soak_snap.state == "completed"
        assert soak_snap.error_rate_pct == 0.0
        assert soak_snap.rss_slope_mb_per_min > 0.0, soak_snap.model_dump()
        assert soak_snap.rss_r_squared > 0.5, soak_snap.model_dump()
        assert soak_snap.rss_eta_oom_s is not None
    finally:
        load_manager.shutdown()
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
