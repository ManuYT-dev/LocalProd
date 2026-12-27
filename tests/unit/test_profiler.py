"""Unit tests for py-spy sidecar override, memray override, Speedscope parser, and profiler API."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.compose import build_compose_dict, write_runtime_configs
from localprod.config.store import ProjectStore
from localprod.models import ProfileResult, ProjectConfig, ResourceLimits
from localprod.profiler.manager import (
    ProfilerManager,
    ProfilerUnsupportedRuntimeError,
)
from localprod.profiler.memray_runner import (
    build_memray_override_dict,
    parse_memray_stats_json,
    write_memray_override,
)
from localprod.profiler.pyspy import (
    build_pyspy_override_dict,
    build_pyspy_record_cmd,
    parse_speedscope_json,
    render_flamegraph_svg,
    render_pyspy_dockerfile,
    validate_profile_id,
    write_pyspy_override,
)

pytestmark = pytest.mark.unit
WINDOWS_COMPOSE_EXE = Path(r"C:\Program Files\Docker\cli-plugins\docker-compose.exe")


def _compose_cmd() -> list[str]:
    if sys.platform == "win32" and WINDOWS_COMPOSE_EXE.is_file():
        return [str(WINDOWS_COMPOSE_EXE)]
    if shutil.which("docker") is not None:
        return ["docker", "compose"]
    pytest.fail("Docker Compose v2 binary not found.")


def _sample_project(
    tmp_path: Path,
    *,
    framework: str = "wagtail",
    mode: str = "managed",
) -> ProjectConfig:
    return ProjectConfig(
        slug="prof-app",
        name="Profile Target",
        domain="prof.internal",
        mode=mode,  # type: ignore[arg-type]
        path=str(tmp_path) if mode == "managed" else None,
        framework=framework,
        app_port=8000,
        start_cmd="gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers 2",
        resources=ResourceLimits(preset="small", cpus=1.0, memory_mb=2048, swap_lock=True),
    )


def test_pyspy_omitted_from_default_compose_and_no_privileged(tmp_path: Path) -> None:
    """Default prod Compose omits `pyspy`; opt-in override uses `SYS_PTRACE` without privileged."""
    project = _sample_project(tmp_path)
    default_compose = build_compose_dict(project, project_dir=tmp_path)
    assert "pyspy" not in default_compose["services"]

    override = build_pyspy_override_dict(runtime_dir=tmp_path / "runtime")
    pyspy_svc = override["services"]["pyspy"]
    assert pyspy_svc["user"] == "0:0"
    assert pyspy_svc["pid"] == "service:app"
    assert pyspy_svc["cap_add"] == ["SYS_PTRACE"]
    assert "privileged" not in pyspy_svc

    dockerfile = render_pyspy_dockerfile()
    assert "python:3.12-slim" in dockerfile
    assert "py-spy==" in dockerfile
    assert "\r\n" not in dockerfile

    rec_cmd = build_pyspy_record_cmd(
        target_pid=42,
        duration_s=15,
        output_path="/profiles/p1.speedscope.json",
    )
    assert "--subprocesses" in rec_cmd
    assert "--pid" in rec_cmd and "42" in rec_cmd

    with pytest.raises(ValueError):
        validate_profile_id("../escape")


def test_docker_compose_config_validates_pyspy_and_memray_overrides(tmp_path: Path) -> None:
    """Both profiler override files merge cleanly with base `docker-compose.yml`."""
    runtime_dir = tmp_path / "runtime"
    project = _sample_project(tmp_path)
    written = write_runtime_configs(project, runtime_dir, project_dir=tmp_path)
    pyspy_written = write_pyspy_override(runtime_dir)
    memray_override = write_memray_override(runtime_dir, project, profile_id="mem-test-01")

    assert b"\r\n" not in pyspy_written["dockerfile"].read_bytes()
    assert b"\r\n" not in pyspy_written["override"].read_bytes()
    assert b"\r\n" not in memray_override.read_bytes()

    base_cmd = _compose_cmd()
    for override_file in (pyspy_written["override"], memray_override):
        res = subprocess.run(
            [*base_cmd, "-f", str(written["compose"]), "-f", str(override_file), "config"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=15.0,
            check=False,
        )
        assert res.returncode == 0, f"compose config failed for {override_file}:\n{res.stderr}"
        parsed = yaml.safe_load(res.stdout)
        assert "app" in parsed["services"]


def test_speedscope_and_memray_parsers_and_csp_safe_svg() -> None:
    """Parse Speedscope & memray JSON and emit XSS-safe, script-free, URL-free SVG."""
    speedscope = {
        "shared": {
            "frames": [
                {"name": "handle_request", "file": "app/views.py", "line": 12},
                {"name": "burn_cpu", "file": "app/cpu.py", "line": 44},
                {"name": "<script>xss()</script>", "file": "evil.py", "line": 1},
            ]
        },
        "profiles": [
            {
                "type": "sampled",
                "samples": [
                    [0, 1],
                    [0, 1],
                    [0, 1],
                    [0, 2],
                ],
                "weights": [1, 1, 1, 1],
            }
        ],
    }
    total_samples, hotspots = parse_speedscope_json(json.dumps(speedscope))
    assert total_samples == 4
    assert len(hotspots) == 3
    assert hotspots[0].function == "burn_cpu"
    assert hotspots[0].self_pct == 75.0
    assert hotspots[0].total_pct == 75.0

    svg = render_flamegraph_svg(hotspots, tool="py-spy", total_samples=total_samples)
    assert "<svg" in svg and "</svg>" in svg
    assert "<script" not in svg.lower()
    assert "&lt;script&gt;xss()&lt;/script&gt;" in svg
    assert not re.search(r"https?://", svg, re.IGNORECASE)

    mem_stats = {
        "metadata": {"total_allocations": 500},
        "top_locations_by_size": [
            {"location": ["load_image", "media/loader.py", 88], "size": 300},
            {"location": ["parse_json", "api/codec.py", 22], "size": 100},
        ],
    }
    total_allocs, mem_hotspots = parse_memray_stats_json(mem_stats)
    assert total_allocs == 500
    assert mem_hotspots[0].function == "load_image"
    assert mem_hotspots[0].self_pct == 75.0

    mem_override = build_memray_override_dict(
        ProjectConfig(
            slug="mem-app",
            name="Mem App",
            domain="mem.internal",
            mode="managed",
            path=None,
            framework="fastapi",
            app_port=8000,
        ),
        profile_id="mem-01",
    )
    assert "memray" in " ".join(mem_override["services"]["app"]["command"])
    assert "gdb" not in " ".join(mem_override["services"]["app"]["command"]).lower()


def test_profiler_rejects_non_python_with_todo_and_attach_mode(tmp_path: Path) -> None:
    """Reject Node, Go, and Attach Mode cleanly with explicit TODO message."""
    manager = ProfilerManager()
    for fw in ("node", "go"):
        with pytest.raises(ProfilerUnsupportedRuntimeError, match="TODO"):
            manager._validate_target(_sample_project(tmp_path, framework=fw))

    with pytest.raises(ProfilerUnsupportedRuntimeError, match="Managed Mode"):
        manager._validate_target(_sample_project(tmp_path, mode="attach"))


def test_profiler_api_routes_auth_and_capture(tmp_path: Path) -> None:
    """POST /profile enforces 403 auth and returns validated ProfileResult."""
    home = tmp_path / "localprod_home"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    store = ProjectStore(localprod_home=home)
    project = _sample_project(repo_dir)
    store.save_project(project)

    class _StubProfiler(ProfilerManager):
        def capture(self, docker_manager, proj, **kwargs) -> ProfileResult:  # type: ignore[override]
            res = ProfileResult(
                id="prof-stub",
                tool=kwargs.get("tool", "py-spy"),
                duration_s=kwargs.get("duration_s", 15),
                total_samples=120,
                status="completed",
                hotspots=[],
                flamegraph_svg="<svg viewBox='0 0 400 80'></svg>",
            )
            return self._store_result(proj.slug, res)

    app = create_app(
        localprod_home=home,
        project_store=store,
        profiler_manager=_StubProfiler(),
    )
    auth = app.state.session_auth
    headers = {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
    }
    cookies = {CSRF_COOKIE_NAME: auth.csrf_token}

    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        assert client.post("/api/projects/prof-app/profile", json={}).status_code == 403
        empty_resp = client.get("/api/projects/prof-app/profile")
        assert empty_resp.status_code == 200
        assert empty_resp.json()["profile"] is None

        post_resp = client.post(
            "/api/projects/prof-app/profile",
            json={"tool": "py-spy", "duration_s": 15},
            headers=headers,
            cookies=cookies,
        )
        assert post_resp.status_code == 200
        data = post_resp.json()
        assert data["profile"]["id"] == "prof-stub"
        assert data["profile"]["status"] == "completed"
        assert "<svg" in data["profile"]["flamegraph_svg"]

        get_resp = client.get("/api/projects/prof-app/profile")
        assert get_resp.status_code == 200
        assert get_resp.json()["profile"]["id"] == "prof-stub"
