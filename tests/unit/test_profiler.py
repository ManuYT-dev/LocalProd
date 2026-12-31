"""Unit tests for py-spy sidecar override, memray override, Speedscope parser, and profiler API."""

from __future__ import annotations

import gzip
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
from localprod.profiler.node_profiler import (
    NODE_PROFILES_DIR,
    build_node_prof_override_dict,
    parse_v8_cpuprofile_json,
    parse_v8_heapprofile_json,
    write_node_prof_override,
)
from localprod.profiler.pprof_parser import (
    build_pprof_override_dict,
    parse_pprof_protobuf,
    write_pprof_override,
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
    """Validate Python/Go/Node runtime-tool matrix, TODOs for Rust/Java/Ruby, & Attach Mode."""
    manager = ProfilerManager()

    # Python accepts py-spy/memray and rejects Go/Node tools.
    py_proj = _sample_project(tmp_path, framework="wagtail")
    manager._validate_target(py_proj, tool="py-spy")
    manager._validate_target(py_proj, tool="memray")
    for go_tool in ("pprof-cpu", "pprof-heap"):
        with pytest.raises(ProfilerUnsupportedRuntimeError, match="Go runtime"):
            manager._validate_target(py_proj, tool=go_tool)  # type: ignore[arg-type]
    for node_tool in ("node-cpu", "node-heap"):
        with pytest.raises(ProfilerUnsupportedRuntimeError, match="Node.js runtime"):
            manager._validate_target(py_proj, tool=node_tool)  # type: ignore[arg-type]

    # Go accepts pprof-cpu/pprof-heap and rejects Python/Node tools.
    for go_fw in ("go", "golang"):
        go_proj = _sample_project(tmp_path, framework=go_fw)
        manager._validate_target(go_proj, tool="pprof-cpu")
        manager._validate_target(go_proj, tool="pprof-heap")
        for py_tool in ("py-spy", "memray"):
            with pytest.raises(ProfilerUnsupportedRuntimeError, match="Python runtime"):
                manager._validate_target(go_proj, tool=py_tool)  # type: ignore[arg-type]
        for node_tool in ("node-cpu", "node-heap"):
            with pytest.raises(ProfilerUnsupportedRuntimeError, match="Node.js runtime"):
                manager._validate_target(go_proj, tool=node_tool)  # type: ignore[arg-type]

    # Node.js accepts node-cpu/node-heap and rejects Python/Go tools.
    for node_fw in ("node", "express", "nextjs"):
        node_proj = _sample_project(tmp_path, framework=node_fw)
        manager._validate_target(node_proj, tool="node-cpu")
        manager._validate_target(node_proj, tool="node-heap")
        for py_tool in ("py-spy", "memray"):
            with pytest.raises(ProfilerUnsupportedRuntimeError, match="Python runtime"):
                manager._validate_target(node_proj, tool=py_tool)  # type: ignore[arg-type]
        for go_tool in ("pprof-cpu", "pprof-heap"):
            with pytest.raises(ProfilerUnsupportedRuntimeError, match="Go runtime"):
                manager._validate_target(node_proj, tool=go_tool)  # type: ignore[arg-type]

    # Rust/Java/Ruby raise ProfilerUnsupportedRuntimeError with explicit TODO.
    for fw in ("rust", "java", "ruby"):
        with pytest.raises(ProfilerUnsupportedRuntimeError, match="TODO"):
            manager._validate_target(_sample_project(tmp_path, framework=fw), tool="py-spy")
        with pytest.raises(ProfilerUnsupportedRuntimeError, match="TODO"):
            manager._validate_target(_sample_project(tmp_path, framework=fw), tool="pprof-cpu")
        with pytest.raises(ProfilerUnsupportedRuntimeError, match="TODO"):
            manager._validate_target(_sample_project(tmp_path, framework=fw), tool="node-cpu")

    # Attach Mode is always rejected cleanly.
    with pytest.raises(ProfilerUnsupportedRuntimeError, match="Managed Mode"):
        manager._validate_target(_sample_project(tmp_path, mode="attach"), tool="py-spy")
    with pytest.raises(ProfilerUnsupportedRuntimeError, match="Managed Mode"):
        manager._validate_target(
            _sample_project(tmp_path, framework="go", mode="attach"),
            tool="pprof-cpu",
        )
    with pytest.raises(ProfilerUnsupportedRuntimeError, match="Managed Mode"):
        manager._validate_target(
            _sample_project(tmp_path, framework="node", mode="attach"),
            tool="node-cpu",
        )


def _encode_varint(value: int) -> bytes:
    """Encode a signed or unsigned 64-bit integer as protobuf base-128 varint."""
    if value < 0:
        value = (1 << 64) + value
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def _pb_varint(field_num: int, value: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(value)


def _pb_bytes(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _build_pprof_payload(*, packed: bool = True) -> bytes:
    """Construct a valid `perftools.profiles.Profile` protobuf with inlined frames."""
    strings = [
        "",
        "samples",
        "count",
        "cpu",
        "nanoseconds",
        "inuse_space",
        "bytes",
        "alloc_space",
        "main.computeDigestWork",
        "examples/go/main.go",
        "crypto/sha256.Sum256",
        "crypto/sha256/sha256.go",
        "net/http.(*ServeMux).ServeHTTP",
        "net/http/server.go",
    ]
    idx = {name: i for i, name in enumerate(strings)}

    buf = bytearray()
    for st_name, st_unit in (
        ("samples", "count"),
        ("cpu", "nanoseconds"),
        ("inuse_space", "bytes"),
        ("alloc_space", "bytes"),
    ):
        vt = _pb_varint(1, idx[st_name]) + _pb_varint(2, idx[st_unit])
        buf += _pb_bytes(1, vt)

    # Functions: 1=sha256.Sum256 (inlined leaf), 2=computeDigestWork, 3=ServeHTTP (root)
    fn1 = (
        _pb_varint(1, 1)
        + _pb_varint(2, idx["crypto/sha256.Sum256"])
        + _pb_varint(4, idx["crypto/sha256/sha256.go"])
        + _pb_varint(5, 210)
    )
    fn2 = (
        _pb_varint(1, 2)
        + _pb_varint(2, idx["main.computeDigestWork"])
        + _pb_varint(4, idx["examples/go/main.go"])
        + _pb_varint(5, 42)
    )
    fn3 = (
        _pb_varint(1, 3)
        + _pb_varint(2, idx["net/http.(*ServeMux).ServeHTTP"])
        + _pb_varint(4, idx["net/http/server.go"])
        + _pb_varint(5, 2500)
    )
    for fn_msg in (fn1, fn2, fn3):
        buf += _pb_bytes(5, fn_msg)

    # Location 10 has TWO inlined Line entries: innermost sha256.Sum256 -> computeDigestWork
    line_leaf = _pb_varint(1, 1) + _pb_varint(2, 215)
    line_inlined_caller = _pb_varint(1, 2) + _pb_varint(2, 55)
    loc10 = _pb_varint(1, 10) + _pb_bytes(4, line_leaf) + _pb_bytes(4, line_inlined_caller)
    # Location 20: computeDigestWork direct
    loc20 = _pb_varint(1, 20) + _pb_bytes(4, _pb_varint(1, 2) + _pb_varint(2, 60))
    # Location 30: ServeHTTP root
    loc30 = _pb_varint(1, 30) + _pb_bytes(4, _pb_varint(1, 3) + _pb_varint(2, 2510))
    for loc_msg in (loc10, loc20, loc30):
        buf += _pb_bytes(4, loc_msg)

    def _encode_sample(loc_ids: list[int], values: list[int]) -> bytes:
        s = bytearray()
        if packed:
            s += _pb_bytes(1, b"".join(_encode_varint(x) for x in loc_ids))
            s += _pb_bytes(2, b"".join(_encode_varint(v) for v in values))
        else:
            for x in loc_ids:
                s += _pb_varint(1, x)
            for v in values:
                s += _pb_varint(2, v)
        return bytes(s)

    # Sample A: leaf=loc10 (sha256 inlined into computeDigestWork) -> loc30 (ServeHTTP)
    buf += _pb_bytes(2, _encode_sample([10, 30], [3, 30_000_000, 16384, 65536]))
    # Sample B: leaf=loc20 (computeDigestWork) -> loc30 (ServeHTTP)
    buf += _pb_bytes(2, _encode_sample([20, 30], [1, 10_000_000, 49152, 98304]))
    # Sample C: negative/zero values must be ignored safely
    buf += _pb_bytes(2, _encode_sample([30], [0, -500, 0, -1024]))

    for s_val in strings:
        buf += _pb_bytes(6, s_val.encode("utf-8"))

    return bytes(buf)


@pytest.mark.parametrize("packed", [True, False])
@pytest.mark.parametrize("compressed", [True, False])
def test_pprof_protobuf_parser_cpu_and_heap_inlined_frames(
    packed: bool,
    compressed: bool,
) -> None:
    """Parse packed/unpacked, raw/gzipped Go pprof protobufs with inlined Line frames."""
    raw = _build_pprof_payload(packed=packed)
    payload = gzip.compress(raw) if compressed else raw

    total_cpu, cpu_hotspots = parse_pprof_protobuf(payload, mode="pprof-cpu")
    assert total_cpu == 40_000_000
    assert len(cpu_hotspots) == 3
    # Innermost inlined leaf (sha256.Sum256) gets 75% self & 75% total.
    assert cpu_hotspots[0].function == "crypto/sha256.Sum256"
    assert cpu_hotspots[0].module == "crypto/sha256/sha256.go:210"
    assert cpu_hotspots[0].self_pct == 75.0
    assert cpu_hotspots[0].total_pct == 75.0
    # computeDigestWork has 25% self (loc20) and 100% total (inlined in loc10 + direct in loc20).
    by_fn = {h.function: h for h in cpu_hotspots}
    assert by_fn["main.computeDigestWork"].self_pct == 25.0
    assert by_fn["main.computeDigestWork"].total_pct == 100.0
    assert by_fn["net/http.(*ServeMux).ServeHTTP"].self_pct == 0.0
    assert by_fn["net/http.(*ServeMux).ServeHTTP"].total_pct == 100.0

    # Heap mode prefers inuse_space (16384 + 49152 = 65536).
    total_heap, heap_hotspots = parse_pprof_protobuf(payload, mode="heap")
    assert total_heap == 65536
    assert heap_hotspots[0].function == "main.computeDigestWork"
    assert heap_hotspots[0].self_pct == 75.0

    svg_cpu = render_flamegraph_svg(cpu_hotspots, tool="pprof-cpu", total_samples=total_cpu)
    assert "root (Go pprof CPU" in svg_cpu
    assert "<script" not in svg_cpu.lower()
    assert not re.search(r"https?://", svg_cpu, re.IGNORECASE)

    svg_heap = render_flamegraph_svg(heap_hotspots, tool="pprof-heap", total_samples=total_heap)
    assert "root (Go pprof heap" in svg_heap
    assert "<script" not in svg_heap.lower()


def test_pprof_parser_rejects_malformed_and_truncated_inputs() -> None:
    """Truncated protobufs, invalid wire types, and corrupt gzip raise `ValueError`."""
    for bad in (
        b"",
        b"\x1f\x8b\x08\x00not-valid-gzip",
        b"\x0a\x7fshort",  # length-delimited claims 127 bytes, truncated
        b"\x08\x80\x80",  # truncated varint
        b"\x0b",  # wire type 3 (deprecated group) unsupported
        b"\x00",  # field number 0 invalid
    ):
        with pytest.raises(ValueError):
            parse_pprof_protobuf(bad, mode="cpu")

    with pytest.raises(ValueError):
        parse_pprof_protobuf(_build_pprof_payload(), mode="invalid")  # type: ignore[arg-type]


def test_docker_compose_config_validates_pprof_override_no_host_ports(tmp_path: Path) -> None:
    """`docker-compose.pprof.yml` merges cleanly, uses LF endings, and exposes zero host ports."""
    runtime_dir = tmp_path / "runtime"
    project = _sample_project(tmp_path, framework="go")
    written = write_runtime_configs(project, runtime_dir, project_dir=tmp_path)
    pprof_override = write_pprof_override(runtime_dir)

    raw_bytes = pprof_override.read_bytes()
    assert b"\r\n" not in raw_bytes

    override_dict = build_pprof_override_dict()
    app_override = override_dict["services"]["app"]
    assert app_override["environment"]["LOCALPROD_ENABLE_PPROF"] == "1"
    assert app_override["environment"]["LOCALPROD_PPROF_ADDR"] == "0.0.0.0:6060"
    assert "ports" not in app_override

    base_cmd = _compose_cmd()
    res = subprocess.run(
        [*base_cmd, "-f", str(written["compose"]), "-f", str(pprof_override), "config"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=15.0,
        check=False,
    )
    assert res.returncode == 0, f"compose config failed for pprof override:\n{res.stderr}"
    parsed = yaml.safe_load(res.stdout)
    merged_app = parsed["services"]["app"]
    assert merged_app["environment"]["LOCALPROD_ENABLE_PPROF"] == "1"
    assert merged_app["environment"]["LOCALPROD_PPROF_ADDR"] == "0.0.0.0:6060"
    assert not merged_app.get("ports")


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

        pprof_resp = client.post(
            "/api/projects/prof-app/profile",
            json={"tool": "pprof-cpu", "duration_s": 10},
            headers=headers,
            cookies=cookies,
        )
        assert pprof_resp.status_code == 200
        assert pprof_resp.json()["profile"]["tool"] == "pprof-cpu"

        node_cpu_resp = client.post(
            "/api/projects/prof-app/profile",
            json={"tool": "node-cpu", "duration_s": 10},
            headers=headers,
            cookies=cookies,
        )
        assert node_cpu_resp.status_code == 200
        assert node_cpu_resp.json()["profile"]["tool"] == "node-cpu"

        node_heap_resp = client.post(
            "/api/projects/prof-app/profile",
            json={"tool": "node-heap", "duration_s": 10},
            headers=headers,
            cookies=cookies,
        )
        assert node_heap_resp.status_code == 200
        assert node_heap_resp.json()["profile"]["tool"] == "node-heap"


def test_v8_cpuprofile_parser_excludes_idle_and_avoids_recursive_double_count() -> None:
    """Parse V8 `.cpuprofile` JSON with (root)/(idle) filtering, 1-based lines, and recursion."""
    cpuprofile = {
        "nodes": [
            {
                "id": 1,
                "callFrame": {"functionName": "(root)", "url": "", "lineNumber": -1},
                "hitCount": 0,
                "children": [2, 3],
            },
            {
                "id": 2,
                "callFrame": {"functionName": "(idle)", "url": "", "lineNumber": -1},
                "hitCount": 80,
                "children": [],
            },
            {
                "id": 3,
                "callFrame": {
                    "functionName": "handleRequest",
                    "url": "file:///app/server.js",
                    "lineNumber": 41,
                },
                "hitCount": 5,
                "children": [4],
            },
            {
                "id": 4,
                "callFrame": {
                    "functionName": "computeNodeWork",
                    "url": "file:///app/server.js",
                    "lineNumber": 19,
                },
                "hitCount": 10,
                "children": [5],
            },
            {
                "id": 5,
                "callFrame": {
                    "functionName": "computeNodeWork",
                    "url": "file:///app/server.js",
                    "lineNumber": 19,
                },
                "hitCount": 5,
                "children": [],
            },
        ]
    }

    total_samples, hotspots = parse_v8_cpuprofile_json(json.dumps(cpuprofile))
    assert total_samples == 20
    by_fn = {h.function: h for h in hotspots}
    assert "(root)" not in by_fn
    assert "(idle)" not in by_fn
    assert hotspots[0].function == "computeNodeWork"
    assert hotspots[0].module == "file:///app/server.js:20"
    assert hotspots[0].self_pct == 75.0
    assert hotspots[0].total_pct == 75.0
    assert by_fn["handleRequest"].module == "file:///app/server.js:42"
    assert by_fn["handleRequest"].self_pct == 25.0
    assert by_fn["handleRequest"].total_pct == 100.0

    # Including idle counts all 100 samples and exposes `(idle)` with `<native>`.
    total_with_idle, idle_hotspots = parse_v8_cpuprofile_json(cpuprofile, include_idle=True)
    assert total_with_idle == 100
    assert idle_hotspots[0].function == "(idle)"
    assert idle_hotspots[0].module == "<native>"
    assert idle_hotspots[0].self_pct == 80.0

    # Fallback to `samples[]` when `hitCount` is absent.
    samples_only = {
        "nodes": [
            {
                "id": 1,
                "callFrame": {"functionName": "(root)", "url": "", "lineNumber": -1},
                "children": [2],
            },
            {
                "id": 2,
                "callFrame": {"functionName": "", "url": "/app/worker.js", "lineNumber": 0},
                "children": [],
            },
        ],
        "samples": [2, 2, 2, 2],
    }
    fb_total, fb_spots = parse_v8_cpuprofile_json(samples_only)
    assert fb_total == 4
    assert fb_spots[0].function == "<anonymous>"
    assert fb_spots[0].module == "/app/worker.js:1"
    assert fb_spots[0].self_pct == 100.0

    svg_cpu = render_flamegraph_svg(hotspots, tool="node-cpu", total_samples=total_samples)
    assert "root (Node.js V8 CPU" in svg_cpu
    assert "<script" not in svg_cpu.lower()
    assert not re.search(r"https?://", svg_cpu, re.IGNORECASE)


def test_v8_heapprofile_parser_nested_and_recursive() -> None:
    """Parse V8 `.heapprofile` call tree without double-counting recursive ancestors."""
    heapprofile = {
        "head": {
            "id": 1,
            "callFrame": {"functionName": "(root)", "url": "", "lineNumber": -1},
            "selfSize": 0,
            "children": [
                {
                    "id": 2,
                    "callFrame": {
                        "functionName": "handleRequest",
                        "url": "/app/server.js",
                        "lineNumber": 50,
                    },
                    "selfSize": 1000,
                    "children": [
                        {
                            "id": 3,
                            "callFrame": {
                                "functionName": "computeNodeWork",
                                "url": "/app/server.js",
                                "lineNumber": 24,
                            },
                            "selfSize": 2000,
                            "children": [
                                {
                                    "id": 4,
                                    "callFrame": {
                                        "functionName": "computeNodeWork",
                                        "url": "/app/server.js",
                                        "lineNumber": 24,
                                    },
                                    "selfSize": 3000,
                                    "children": [],
                                }
                            ],
                        },
                        {
                            "id": 5,
                            "callFrame": {"functionName": "", "url": "", "lineNumber": -1},
                            "selfSize": 4000,
                            "children": [],
                        },
                    ],
                }
            ],
        }
    }

    total_bytes, hotspots = parse_v8_heapprofile_json(json.dumps(heapprofile))
    assert total_bytes == 10000
    by_fn = {h.function: h for h in hotspots}
    assert "(root)" not in by_fn
    assert hotspots[0].function == "computeNodeWork"
    assert hotspots[0].module == "/app/server.js:25"
    assert hotspots[0].self_pct == 50.0
    assert hotspots[0].total_pct == 50.0
    assert by_fn["handleRequest"].module == "/app/server.js:51"
    assert by_fn["handleRequest"].self_pct == 10.0
    assert by_fn["handleRequest"].total_pct == 100.0
    assert by_fn["<anonymous>"].module == "<native>"
    assert by_fn["<anonymous>"].self_pct == 40.0

    svg_heap = render_flamegraph_svg(hotspots, tool="node-heap", total_samples=total_bytes)
    assert "root (Node.js V8 heap" in svg_heap
    assert "<script" not in svg_heap.lower()
    assert not re.search(r"https?://", svg_heap, re.IGNORECASE)


def test_v8_profile_parsers_handle_malformed_and_empty_inputs() -> None:
    """Malformed JSON or missing root structures raise `ValueError`; empty trees return empty."""
    for bad in ("", "not-json{", "[]", json.dumps({"wrong": 1})):
        with pytest.raises(ValueError):
            parse_v8_cpuprofile_json(bad)
        with pytest.raises(ValueError):
            parse_v8_heapprofile_json(bad)

    assert parse_v8_cpuprofile_json({"nodes": []}) == (0, [])
    assert parse_v8_heapprofile_json(
        {"head": {"callFrame": {"functionName": "(root)"}, "selfSize": 0, "children": []}}
    ) == (0, [])


def test_docker_compose_config_validates_node_prof_override(tmp_path: Path) -> None:
    """`docker-compose.node-prof.yml` merges cleanly, uses LF endings, and runs `exec`."""
    runtime_dir = tmp_path / "runtime"
    project = _sample_project(tmp_path, framework="node")
    project.start_cmd = ""
    written = write_runtime_configs(project, runtime_dir, project_dir=tmp_path)

    with pytest.raises(ValueError):
        build_node_prof_override_dict(project, tool="node-cpu", profile_id="../bad")

    base_cmd = _compose_cmd()
    for tool_name, expected_flag, expected_ext in (
        ("node-cpu", "--cpu-prof", ".cpuprofile"),
        ("node-heap", "--heap-prof", ".heapprofile"),
    ):
        override_path = write_node_prof_override(
            runtime_dir,
            project,
            tool=tool_name,  # type: ignore[arg-type]
            profile_id="node-check-01",
        )
        raw_bytes = override_path.read_bytes()
        assert b"\r\n" not in raw_bytes

        res = subprocess.run(
            [*base_cmd, "-f", str(written["compose"]), "-f", str(override_path), "config"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=15.0,
            check=False,
        )
        assert res.returncode == 0, f"compose config failed for {tool_name}:\n{res.stderr}"
        parsed = yaml.safe_load(res.stdout)
        merged_app = parsed["services"]["app"]
        node_opts = merged_app["environment"]["NODE_OPTIONS"]
        assert expected_flag in node_opts
        assert f"{expected_flag}-dir={NODE_PROFILES_DIR}" in node_opts
        assert f"{expected_flag}-name=node-check-01{expected_ext}" in node_opts
        cmd_str = " ".join(merged_app["command"])
        assert f"mkdir -p {NODE_PROFILES_DIR}" in cmd_str
        assert "exec node server.js" in cmd_str
        assert not merged_app.get("ports")
