"""Live Docker integration test for `py-spy` CPU profiling against non-root custom Dockerfile."""

from __future__ import annotations

import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest

from localprod.audit.transport import build_loopback_client
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.models import ProjectConfig, ResourceLimits
from localprod.profiler.manager import ProfilerManager

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"
GO_EXAMPLE_DIR = REPO_ROOT / "examples" / "go"
NODE_EXAMPLE_DIR = REPO_ROOT / "examples" / "node"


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
            return extract_root_ca(
                compose_project,
                pki_volume=pki_volume,
                out_path=out_path,
            )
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


def test_live_pyspy_cpu_profile_non_root_container(tmp_path: Path) -> None:
    """Capture a 15s `py-spy` CPU profile against non-root `minimal_app` under `/cpu-burn` load."""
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
        slug=f"prof-{short_id}",
        name="Profiler Integration Target",
        domain="test-prof.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        resources=ResourceLimits(preset="small", cpus=1.0, memory_mb=1024, swap_lock=True),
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
    profiler = ProfilerManager()
    stop_load = threading.Event()
    load_threads: list[threading.Thread] = []

    def _burn_loop() -> None:
        url = f"https://{trusted_project.domain}:{https_port}/cpu-burn?ms=150"
        with build_loopback_client(
            trusted_project.domain,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=5.0,
        ) as client:
            while not stop_load.is_set():
                try:
                    client.get(url)
                except (httpx.HTTPError, OSError):
                    time.sleep(0.05)

    try:
        docker_manager.up(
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
        _wait_and_extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            out_path=ca_cert_path,
        )
        _wait_for_stack_ready(trusted_project.domain, http_port, https_port, ca_cert_path)

        for idx in range(2):
            t = threading.Thread(target=_burn_loop, name=f"cpu-burn-{idx}", daemon=True)
            t.start()
            load_threads.append(t)

        profile = profiler.capture_pyspy(
            docker_manager,
            trusted_project,
            duration_s=15,
            compose_project=compose_project,
            runtime_dir=runtime_dir,
        )
        assert profile.status == "completed"
        assert profile.tool == "py-spy"
        assert profile.total_samples > 0
        assert len(profile.hotspots) > 0
        assert "<svg" in profile.flamegraph_svg
        assert "<script" not in profile.flamegraph_svg.lower()
    finally:
        stop_load.set()
        for t in load_threads:
            t.join(timeout=3.0)
        try:
            docker_manager.down(
                compose_project,
                runtime_dir=runtime_dir,
                remove_volumes=True,
                remove_orphans=True,
            )
        finally:
            _run_docker_check(
                ["volume", "rm", "-f", f"{compose_project}_profiler_data"],
                timeout_s=10.0,
            )
            _run_docker_check(["volume", "rm", "-f", pki_volume], timeout_s=10.0)

    rem_containers = _run_docker_check(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_containers.stdout.strip() == ""
    rem_volumes = _run_docker_check(
        ["volume", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_volumes.stdout.strip() == ""
    rem_pki = _run_docker_check(["volume", "ls", "--filter", f"name=^{pki_volume}$", "-q"])
    assert rem_pki.stdout.strip() == ""


def test_live_go_pprof_cpu_and_heap_profile(tmp_path: Path) -> None:
    """Capture live Go `pprof-cpu` and `pprof-heap` profiles against `examples/go` `/work` load."""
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
    app_dir = tmp_path / "go_app"
    shutil.copytree(
        GO_EXAMPLE_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"goprof-{short_id}",
        name="Go pprof Integration Target",
        domain="test-goprof.internal",
        mode="managed",
        path=str(app_dir),
        framework="go",
        packager="go_mod",
        app_port=8080,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        resources=ResourceLimits(preset="tiny", cpus=0.5, memory_mb=512, swap_lock=True),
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
    profiler = ProfilerManager()
    stop_load = threading.Event()
    load_threads: list[threading.Thread] = []

    def _work_loop() -> None:
        url = f"https://{trusted_project.domain}:{https_port}/work?iterations=60000"
        with build_loopback_client(
            trusted_project.domain,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=10.0,
        ) as client:
            while not stop_load.is_set():
                try:
                    client.get(url)
                except (httpx.HTTPError, ssl.SSLError, OSError):
                    time.sleep(0.05)

    try:
        docker_manager.up(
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
        _wait_and_extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            out_path=ca_cert_path,
        )
        _wait_for_stack_ready(trusted_project.domain, http_port, https_port, ca_cert_path)

        # Verify /debug/pprof/ is NOT exposed on the public app port (:8080 via Caddy).
        with build_loopback_client(
            trusted_project.domain,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=5.0,
        ) as client:
            public_pprof = client.get(
                f"https://{trusted_project.domain}:{https_port}/debug/pprof/"
            )
            assert public_pprof.status_code == 404

        for idx in range(2):
            t = threading.Thread(target=_work_loop, name=f"go-work-{idx}", daemon=True)
            t.start()
            load_threads.append(t)

        cpu_profile = profiler.capture(
            docker_manager,
            trusted_project,
            tool="pprof-cpu",
            duration_s=6,
            compose_project=compose_project,
            runtime_dir=runtime_dir,
        )
        assert cpu_profile.status == "completed"
        assert cpu_profile.tool == "pprof-cpu"
        assert cpu_profile.total_samples > 0
        assert len(cpu_profile.hotspots) > 0
        assert "<svg" in cpu_profile.flamegraph_svg
        assert "<script" not in cpu_profile.flamegraph_svg.lower()

        heap_profile = profiler.capture(
            docker_manager,
            trusted_project,
            tool="pprof-heap",
            duration_s=3,
            compose_project=compose_project,
            runtime_dir=runtime_dir,
        )
        assert heap_profile.status == "completed"
        assert heap_profile.tool == "pprof-heap"
        assert heap_profile.total_samples > 0
        assert len(heap_profile.hotspots) > 0
        assert "<svg" in heap_profile.flamegraph_svg
        assert "<script" not in heap_profile.flamegraph_svg.lower()
    finally:
        stop_load.set()
        for t in load_threads:
            t.join(timeout=3.0)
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


def test_live_node_cpu_and_heap_profile(tmp_path: Path) -> None:
    """Capture live Node.js `node-cpu` and `node-heap` V8 profiles against `examples/node`."""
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
    app_dir = tmp_path / "node_app"
    shutil.copytree(
        NODE_EXAMPLE_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "node_modules"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"nodeprof-{short_id}",
        name="Node V8 Profiler Integration Target",
        domain="test-nodeprof.internal",
        mode="managed",
        path=str(app_dir),
        framework="node",
        packager="npm",
        app_port=3000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        resources=ResourceLimits(preset="tiny", cpus=0.5, memory_mb=512, swap_lock=True),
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
    profiler = ProfilerManager()
    stop_load = threading.Event()
    load_threads: list[threading.Thread] = []

    def _work_loop() -> None:
        url = f"https://{trusted_project.domain}:{https_port}/work?iterations=3000"
        with build_loopback_client(
            trusted_project.domain,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=10.0,
        ) as client:
            while not stop_load.is_set():
                try:
                    client.get(url)
                except (httpx.HTTPError, ssl.SSLError, OSError):
                    time.sleep(0.05)

    try:
        docker_manager.up(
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
        _wait_and_extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            out_path=ca_cert_path,
        )
        _wait_for_stack_ready(trusted_project.domain, http_port, https_port, ca_cert_path)

        for idx in range(2):
            t = threading.Thread(target=_work_loop, name=f"node-work-{idx}", daemon=True)
            t.start()
            load_threads.append(t)

        cpu_profile = profiler.capture(
            docker_manager,
            trusted_project,
            tool="node-cpu",
            duration_s=5,
            compose_project=compose_project,
            runtime_dir=runtime_dir,
        )
        assert cpu_profile.status == "completed"
        assert cpu_profile.tool == "node-cpu"
        assert cpu_profile.total_samples > 0
        assert len(cpu_profile.hotspots) > 0
        assert "<svg" in cpu_profile.flamegraph_svg
        assert "<script" not in cpu_profile.flamegraph_svg.lower()

        _wait_for_stack_ready(trusted_project.domain, http_port, https_port, ca_cert_path)

        heap_profile = profiler.capture(
            docker_manager,
            trusted_project,
            tool="node-heap",
            duration_s=5,
            compose_project=compose_project,
            runtime_dir=runtime_dir,
        )
        assert heap_profile.status == "completed"
        assert heap_profile.tool == "node-heap"
        assert heap_profile.total_samples > 0
        assert len(heap_profile.hotspots) > 0
        assert "<svg" in heap_profile.flamegraph_svg
        assert "<script" not in heap_profile.flamegraph_svg.lower()
    finally:
        stop_load.set()
        for t in load_threads:
            t.join(timeout=3.0)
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
