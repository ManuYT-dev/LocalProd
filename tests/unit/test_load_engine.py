"""Unit tests for Stage 2 multiprocess load engine, metrics, scrubber, and FastAPI routes."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import pickle
import queue
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.store import ProjectStore
from localprod.load.manager import LoadTestManager
from localprod.load.metrics import (
    build_scrubbed_failure_sample,
    compute_rss_leak_slope,
    detect_worker_starvation,
    percentile,
    summarize_samples,
)
from localprod.load.transport import AsyncLocalProdLoopbackTransport
from localprod.load.worker import (
    execute_load_async,
    run_load_worker_daemon,
    run_load_worker_process,
)
from localprod.models import (
    FlowDefinition,
    FlowStep,
    LoadTestConfig,
    PersonaConfig,
    ProjectConfig,
)
from localprod.recorder.scrubber import CSRF_PLACEHOLDER, REDACTED, FlowScrubber

pytestmark = pytest.mark.unit


class _ThreadProcess:
    """In-process thread shim matching the subset of `multiprocessing.Process` used by manager."""

    def __init__(
        self,
        *,
        target: Any,
        args: tuple[Any, ...],
        daemon: bool = True,
        name: str = "",
    ) -> None:
        self._thread = threading.Thread(target=target, args=args, daemon=daemon, name=name)

    def start(self) -> None:
        """Start the worker thread."""
        self._thread.start()

    def join(self, timeout: float | None = None) -> None:
        """Join the worker thread."""
        self._thread.join(timeout=timeout)

    def is_alive(self) -> bool:
        """Return whether the worker thread is still running."""
        return self._thread.is_alive()

    def terminate(self) -> None:
        """No-op for thread workers (cooperative `abort_event` stops them promptly)."""

    def kill(self) -> None:
        """No-op for thread workers (cooperative `abort_event` stops them promptly)."""


class _ThreadQueue(queue.Queue[Any]):
    """Thread queue adding `close()` compatibility with `multiprocessing.Queue`."""

    def close(self) -> None:
        """No-op close hook matching `multiprocessing.Queue.close()`."""


class _ThreadMpContext:
    """Fast in-process context avoiding SMB Python spawn startup inside `@pytest.mark.unit`."""

    def Queue(self, maxsize: int = 0) -> _ThreadQueue:  # noqa: N802
        return _ThreadQueue(maxsize=maxsize)

    def Event(self) -> threading.Event:  # noqa: N802
        return threading.Event()

    def Process(  # noqa: N802
        self,
        *,
        target: Any,
        args: tuple[Any, ...],
        daemon: bool = True,
        name: str = "",
    ) -> _ThreadProcess:
        return _ThreadProcess(target=target, args=args, daemon=daemon, name=name)


class _EphemeralAsyncHttpServer:
    """Lightweight local asyncio HTTP/1.1 server for fast unit & `spawn` worker tests."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop_future: asyncio.Future[None] | None = None
        self.port: int = 0
        self.csrf_submissions: list[str] = []

    @property
    def base_url(self) -> str:
        """Return loopback base URL for this ephemeral test server."""
        return f"http://127.0.0.1:{self.port}"

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
        except Exception:
            writer.close()
            return

        head_text = raw_head.decode("latin-1", errors="replace")
        lines = head_text.split("\r\n")
        if not lines:
            writer.close()
            return
        parts = lines[0].split(" ")
        method = parts[0].upper() if len(parts) >= 1 else "GET"
        raw_target = parts[1] if len(parts) >= 2 else "/"

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        content_length = int(headers.get("content-length", "0") or "0")
        if content_length > 0:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(reader.readexactly(content_length), timeout=2.0)

        split = urlsplit(raw_target)
        path = split.path
        params = parse_qs(split.query)

        status_line = "200 OK"
        extra_headers: list[str] = []
        body = b'{"status":"ok"}'
        content_type = "application/json"

        if path == "/health":
            body = b'{"status":"ok"}'
        elif path == "/slow":
            ms = int((params.get("ms") or ["60"])[0])
            await asyncio.sleep(max(0, ms) / 1000.0)
            body = f'{{"slept_ms":{ms}}}'.encode("ascii")
        elif path == "/csrf-form":
            content_type = "text/html; charset=utf-8"
            extra_headers.append("Set-Cookie: csrftoken=tok-csrf-998877; Path=/")
            body = (
                b'<form><input type="hidden" name="csrfmiddlewaretoken" '
                b'value="tok-csrf-998877"></form>'
            )
        elif path == "/csrf-submit" and method == "POST":
            got_csrf = headers.get("x-csrftoken", "")
            self.csrf_submissions.append(got_csrf)
            if got_csrf == "tok-csrf-998877":
                body = b'{"accepted":true}'
            else:
                status_line = "403 Forbidden"
                body = b'{"error":"bad_csrf"}'
        elif path == "/500-secret":
            status_line = "500 Internal Server Error"
            body = (
                b"Crash dump: Authorization: Bearer raw-bearer-xyz; "
                b"Cookie: sessionid=raw-sess-123; secret=SuperTopSecretValue99!"
            )
        else:
            status_line = "404 Not Found"
            body = b'{"error":"not_found"}'

        resp_lines = [
            f"HTTP/1.1 {status_line}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Connection: close",
            *extra_headers,
            "",
            "",
        ]
        writer.write("\r\n".join(resp_lines).encode("latin-1") + body)
        with contextlib.suppress(Exception):
            await writer.drain()
        writer.close()

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop

        async def _serve() -> None:
            server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
            sock = server.sockets[0]
            self.port = int(sock.getsockname()[1])
            self._stop_future = loop.create_future()
            self._ready.set()
            async with server:
                await self._stop_future

        try:
            loop.run_until_complete(_serve())
        finally:
            loop.close()

    def start(self) -> None:
        """Start the background asyncio server thread and wait until bound."""
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        assert self._ready.wait(timeout=5.0)

    def stop(self) -> None:
        """Stop the background asyncio server cleanly."""
        stop_future = self._stop_future
        if self._loop is not None and stop_future is not None:
            def _resolve() -> None:
                if not stop_future.done():
                    stop_future.set_result(None)

            with contextlib.suppress(RuntimeError):
                self._loop.call_soon_threadsafe(_resolve)
        if self._thread is not None:
            self._thread.join(timeout=3.0)


@pytest.fixture()
def ephemeral_http_server() -> Iterator[_EphemeralAsyncHttpServer]:
    """Provide a running local HTTP server torn down cleanly after each test."""
    server = _EphemeralAsyncHttpServer()
    server.start()
    try:
        yield server
    finally:
        server.stop()


def test_percentile_and_summarize_samples() -> None:
    """Verify percentile interpolation and overall/per-persona metric summarization."""
    assert percentile([], 95.0) == 0.0
    assert percentile([42.0], 95.0) == 42.0
    assert percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50.0) == 30.0
    assert percentile([10.0, 20.0, 30.0, 40.0, 50.0], 95.0) == 48.0

    samples = [
        {"latency_ms": 10.0, "status_code": 200, "ok": True, "persona_id": "readers"},
        {"latency_ms": 20.0, "status_code": 200, "ok": True, "persona_id": "readers"},
        {"latency_ms": 100.0, "status_code": 502, "ok": False, "persona_id": "editors"},
        {"latency_ms": 200.0, "status_code": 504, "ok": False, "persona_id": "editors"},
    ]
    summary = summarize_samples(samples, elapsed_s=2.0)
    assert summary["total_requests"] == 4
    assert summary["rps"] == 2.0
    assert summary["error_rate_pct"] == 50.0
    assert summary["gateway_502_504_count"] == 2
    assert summary["gateway_502_504_pct"] == 50.0
    assert summary["p50_ms"] == 60.0
    assert summary["p95_ms"] > summary["p50_ms"]
    assert summary["p99_ms"] >= summary["p95_ms"]
    assert set(summary["per_persona"].keys()) == {"readers", "editors"}
    assert summary["per_persona"]["readers"]["error_rate_pct"] == 0.0
    assert summary["per_persona"]["editors"]["gateway_502_504_pct"] == 100.0


def test_detect_worker_starvation_positive_and_negative_cases() -> None:
    """Verify worker starvation heuristic across latency ratio, 502/504 %, CPU, and RAM caps."""
    # Positive via p95/p50 >= 5x with low CPU & RAM headroom.
    assert (
        detect_worker_starvation(
            p50_ms=40.0,
            p95_ms=220.0,
            gateway_502_504_pct=0.0,
            cpu_pct=25.0,
            cpu_cap_pct=100.0,
            ram_mb=900.0,
            ram_cap_mb=2048.0,
        )
        is True
    )
    # Positive via 502/504 > 1% with None caps (uses default <40% CPU threshold).
    assert (
        detect_worker_starvation(
            p50_ms=40.0,
            p95_ms=80.0,
            gateway_502_504_pct=2.5,
            cpu_pct=35.0,
            cpu_cap_pct=None,
            ram_mb=512.0,
            ram_cap_mb=None,
        )
        is True
    )
    # Negative: CPU already saturated (>= 40% of 100% cap).
    assert (
        detect_worker_starvation(
            p50_ms=40.0,
            p95_ms=300.0,
            gateway_502_504_pct=5.0,
            cpu_pct=65.0,
            cpu_cap_pct=100.0,
            ram_mb=800.0,
            ram_cap_mb=2048.0,
        )
        is False
    )
    # Negative: RAM near cap (>= 80% of 1000 MiB).
    assert (
        detect_worker_starvation(
            p50_ms=40.0,
            p95_ms=300.0,
            gateway_502_504_pct=5.0,
            cpu_pct=15.0,
            cpu_cap_pct=100.0,
            ram_mb=850.0,
            ram_cap_mb=1000.0,
        )
        is False
    )
    # Negative: neither p95/p50 >= 5x nor 502/504 > 1%.
    assert (
        detect_worker_starvation(
            p50_ms=50.0,
            p95_ms=150.0,
            gateway_502_504_pct=0.5,
            cpu_pct=10.0,
            cpu_cap_pct=100.0,
            ram_mb=300.0,
            ram_cap_mb=2048.0,
        )
        is False
    )


def test_compute_rss_leak_slope_flat_warmup_climb_and_min_points() -> None:
    """Verify post-warmup linear-regression RSS slope, R^2, ETA to OOM, and leak flagging."""
    # 1. Flat RSS yields slope=0.0, r_squared=0.0 (not NaN/1.0), and no leak alert.
    flat = compute_rss_leak_slope(
        [(6.0, 128.0), (12.0, 128.0), (18.0, 128.0), (24.0, 128.0)],
        warmup_s=5.0,
        ram_cap_mb=512.0,
    )
    assert flat["sample_count"] == 4
    assert flat["rss_slope_mb_per_min"] == 0.0
    assert flat["rss_r_squared"] == 0.0
    assert flat["rss_eta_oom_s"] is None
    assert flat["memory_leak_suspected"] is False

    # 2. Warmup-only spike (< warmup_s) is excluded cleanly from regression.
    warmup_only = compute_rss_leak_slope(
        [
            (0.5, 40.0),
            (2.0, 160.0),
            (4.5, 220.0),
            (6.0, 120.0),
            (10.0, 120.0),
            (14.0, 120.0),
            (18.0, 120.0),
        ],
        warmup_s=5.0,
        ram_cap_mb=512.0,
    )
    assert warmup_only["sample_count"] == 4
    assert warmup_only["rss_slope_mb_per_min"] == 0.0
    assert warmup_only["rss_r_squared"] == 0.0
    assert warmup_only["memory_leak_suspected"] is False

    # 3. Sustained linear climb (+0.5 MB/s = +30.0 MB/min) flags leak with exact ETA to 512 MB.
    climbing = compute_rss_leak_slope(
        [
            (1.0, 999.0),  # excluded warmup outlier
            (6.0, 100.0),
            (12.0, 103.0),
            (18.0, 106.0),
            (24.0, 109.0),
            (30.0, 112.0),
        ],
        warmup_s=5.0,
        ram_cap_mb=512.0,
    )
    assert climbing["sample_count"] == 5
    assert climbing["rss_slope_mb_per_min"] == 30.0
    assert climbing["rss_r_squared"] > 0.99
    assert climbing["rss_eta_oom_s"] == 800.0
    assert climbing["memory_leak_suspected"] is True

    # 4. At or above cap reports 0.0s ETA.
    at_cap = compute_rss_leak_slope(
        [(6.0, 500.0), (12.0, 506.0), (18.0, 512.0), (24.0, 518.0)],
        warmup_s=5.0,
        ram_cap_mb=512.0,
    )
    assert at_cap["rss_eta_oom_s"] == 0.0
    assert at_cap["memory_leak_suspected"] is True

    # 5. Insufficient post-warmup points (< min_points) computes slope but does not flag leak.
    too_few = compute_rss_leak_slope(
        [(6.0, 100.0), (12.0, 106.0), (18.0, 112.0)],
        warmup_s=5.0,
        ram_cap_mb=512.0,
        min_points=4,
    )
    assert too_few["sample_count"] == 3
    assert too_few["rss_slope_mb_per_min"] == 60.0
    assert too_few["rss_r_squared"] > 0.99
    assert too_few["memory_leak_suspected"] is False

    # 6. Zero variance in x returns safe zeros without ZeroDivisionError.
    zero_x = compute_rss_leak_slope([(10.0, 100.0), (10.0, 120.0)], warmup_s=5.0, ram_cap_mb=512.0)
    assert zero_x["rss_slope_mb_per_min"] == 0.0
    assert zero_x["rss_r_squared"] == 0.0
    assert zero_x["rss_eta_oom_s"] is None
    assert zero_x["memory_leak_suspected"] is False


def test_load_manager_tracks_rss_slope_and_preserves_on_zero_final_telemetry() -> None:
    """`LoadTestManager` computes RSS slope from telemetry and retains it if final RAM reads 0."""
    readings = iter([(10.0, 100.0), (10.0, 106.0), (10.0, 112.0), (10.0, 118.0), (0.0, 0.0)])
    manager = LoadTestManager(mp_context=_ThreadMpContext())
    from localprod.load.manager import _RunHandle

    handle = _RunHandle(
        slug="soak-unit",
        process=None,
        snapshot_queue=None,
        abort_event=threading.Event(),
        cpu_cap_pct=100.0,
        ram_cap_mb=512.0,
        telemetry_fn=lambda: next(readings),
        soak_warmup_s=5.0,
    )
    series: list[dict[str, Any]] = []
    failures_by_id: dict[str, Any] = {}
    failure_order: list[str] = []

    for elapsed_s in (6.0, 12.0, 18.0, 24.0):
        manager._apply_worker_message(
            handle,
            {"state": "running", "elapsed_s": elapsed_s, "rps": 20.0, "active_vus": 1},
            series,
            failures_by_id,
            failure_order,
        )
    # Final message arrives with telemetry returning (0.0, 0.0) -> slope must NOT be zeroed out.
    manager._apply_worker_message(
        handle,
        {"state": "completed", "final": True, "elapsed_s": 30.0, "rps": 20.0, "active_vus": 1},
        series,
        failures_by_id,
        failure_order,
    )

    snap = manager.get_snapshot("soak-unit")
    last = manager.get_last_result("soak-unit")
    assert snap.rss_slope_mb_per_min == 60.0
    assert snap.rss_r_squared > 0.99
    assert snap.memory_leak_suspected is True
    assert snap.rss_eta_oom_s == 394.0
    assert last is not None
    assert last["rss_slope_mb_per_min"] == 60.0
    assert last["memory_leak_suspected"] is True


def test_build_scrubbed_failure_sample_redacts_all_secret_variants() -> None:
    """Verify raw, URL-encoded, Base64 `.env.secrets`, Authorization, Cookie, and passwords."""
    secret_val = "SuperSecret!Value/42"
    url_encoded = quote(secret_val, safe="")
    b64_encoded = base64.b64encode(secret_val.encode("utf-8")).decode("ascii")
    scrubber = FlowScrubber(
        secret_values=[secret_val],
        secret_keys=["STRIPE_SECRET_KEY"],
        initial_csrf_values=["csrf-live-token-1234"],
    )

    raw_path = (
        f"/checkout?token={url_encoded}"
        "&password=my-plain-pass&csrf_token=csrf-live-token-1234"
    )
    sample = build_scrubbed_failure_sample(
        sample_id="fail-secret-test",
        method="post",
        path=raw_path,
        status_code=500,
        latency_ms=88.456,
        error=f"Upstream error leaked {secret_val}",
        raw_snippet=(
            f"Authorization: Bearer abc-raw-jwt; Cookie: sessionid=raw-sid-999; "
            f"password=hunter2; raw={secret_val}; url={url_encoded}; b64={b64_encoded}; "
            f"X-CSRFToken: csrf-live-token-1234"
        ),
        scrubber=scrubber,
    )

    serialized = sample.model_dump_json()
    for forbidden in (
        secret_val,
        url_encoded,
        b64_encoded,
        "abc-raw-jwt",
        "raw-sid-999",
        "hunter2",
        "my-plain-pass",
        "csrf-live-token-1234",
    ):
        assert forbidden not in serialized

    assert REDACTED in sample.redacted_snippet
    assert CSRF_PLACEHOLDER in sample.path
    assert sample.method == "POST"
    assert sample.status_code == 500


def test_async_transport_domain_validation() -> None:
    """Ensure loopback async transport rejects header-injectable domains."""
    transport = AsyncLocalProdLoopbackTransport("App.Internal")
    assert transport.target_domain == "app.internal"
    assert transport.connect_ip == "127.0.0.1"
    with pytest.raises(ValueError):
        AsyncLocalProdLoopbackTransport("bad\r\nhost.internal")


def test_execute_load_async_csrf_propagation_and_failure_scrubbing(
    ephemeral_http_server: _EphemeralAsyncHttpServer,
) -> None:
    """Verify isolated VU CSRF propagation and in-memory failure scrubbing in async engine."""
    flow = FlowDefinition(
        id="flow-csrf-and-err",
        name="CSRF + Error Flow",
        source="recorded",
        steps=[
            FlowStep(id="s1", method="GET", path="/csrf-form", status_expected=200),
            FlowStep(
                id="s2",
                method="POST",
                path="/csrf-submit",
                status_expected=200,
                csrf_templated=True,
            ),
            FlowStep(id="s3", method="GET", path="/500-secret", status_expected=200),
        ],
    )
    config = LoadTestConfig(
        mode="mix",
        ramp_up_s=0,
        duration_s=5,
        personas=[
            PersonaConfig(
                id="p-csrf",
                name="Editors",
                flow_id=flow.id,
                virtual_users=1,
                think_time_s=0.05,
            )
        ],
    )
    payload = {
        "domain": "csrf.internal",
        "https_port": ephemeral_http_server.port,
        "use_tls": False,
        "target_base_url": ephemeral_http_server.base_url,
        "config": config.model_dump(mode="json"),
        "flows": [flow.model_dump(mode="json")],
        "secret_values": ["SuperTopSecretValue99!"],
        "secret_keys": ["SECRET"],
        "snapshot_interval_s": 0.2,
    }

    result = asyncio.run(execute_load_async(payload, None, None))
    assert result["state"] == "completed"
    assert result["total_requests"] >= 3, result
    assert "tok-csrf-998877" in ephemeral_http_server.csrf_submissions
    assert len(result["failures"]) >= 1
    first_fail = result["failures"][0]
    assert "SuperTopSecretValue99!" not in first_fail["redacted_snippet"]
    assert "raw-bearer-xyz" not in first_fail["redacted_snippet"]
    assert "raw-sess-123" not in first_fail["redacted_snippet"]
    assert REDACTED in first_fail["redacted_snippet"]


def test_default_manager_uses_spawn_and_picklable_ipc() -> None:
    """Verify default `LoadTestManager` uses Windows-safe `spawn` and picklable IPC payload."""
    manager = LoadTestManager()
    assert manager._ctx.get_start_method() == "spawn"

    flow = FlowDefinition(
        id="flow-pickle",
        name="Pickle Check",
        source="manual",
        steps=[FlowStep(id="s1", method="GET", path="/health", status_expected=200)],
    )
    cfg = LoadTestConfig(
        mode="mix",
        ramp_up_s=0,
        duration_s=1,
        personas=[
            PersonaConfig(
                id="p1",
                name="Users",
                flow_id=flow.id,
                virtual_users=1,
                think_time_s=0.1,
            )
        ],
    )
    payload = {
        "domain": "pickle.internal",
        "https_port": 18443,
        "connect_ip": "127.0.0.1",
        "ca_cert_path": None,
        "use_tls": False,
        "target_base_url": None,
        "http2": False,
        "timeout_s": 5.0,
        "config": cfg.model_dump(mode="json"),
        "flows": [flow.model_dump(mode="json")],
        "health_path": "/health",
        "secret_values": ["secret-value-1"],
        "secret_keys": ["SECRET_KEY"],
        "csv_accounts": [],
        "snapshot_interval_s": 0.5,
    }
    restored_fn, restored_payload = pickle.loads(pickle.dumps((run_load_worker_process, payload)))
    assert restored_fn is run_load_worker_process
    assert restored_payload["domain"] == "pickle.internal"


def test_spawn_load_manager_mix_and_breakpoint_modes(
    ephemeral_http_server: _EphemeralAsyncHttpServer,
) -> None:
    """Run load manager in both Traffic Mix and Auto-Breakpoint modes."""
    manager = LoadTestManager(mp_context=_ThreadMpContext())
    project = ProjectConfig(
        slug="load-unit",
        name="Load Unit Target",
        domain="load-unit.internal",
        mode="attach",
        app_port=ephemeral_http_server.port,
    )

    mix_flow = FlowDefinition(
        id="flow-health",
        name="Health Mix",
        source="manual",
        steps=[FlowStep(id="s1", method="GET", path="/health", status_expected=200)],
    )
    mix_cfg = LoadTestConfig(
        mode="mix",
        ramp_up_s=0,
        duration_s=1,
        personas=[
            PersonaConfig(
                id="p-readers",
                name="Readers",
                flow_id=mix_flow.id,
                virtual_users=2,
                think_time_s=0.02,
            )
        ],
    )
    manager.start(
        project.slug,
        project,
        mix_cfg,
        [mix_flow],
        target_base_url=ephemeral_http_server.base_url,
        use_tls=False,
        snapshot_interval_s=0.2,
        telemetry_fn=lambda: (18.5, 256.0),
    )
    mix_snap = manager.wait_for_completion(project.slug, timeout_s=45.0)
    assert mix_snap.state == "completed"
    assert mix_snap.rps > 0.0
    assert mix_snap.p50_ms >= 0.0
    assert mix_snap.p95_ms >= mix_snap.p50_ms
    assert mix_snap.active_vus >= 2
    assert mix_snap.cpu_pct == 18.5
    assert mix_snap.ram_mb == 256.0

    # Breakpoint ("Find My Limit") mode trips on tight p95 threshold against /slow?ms=60.
    bp_flow = FlowDefinition(
        id="flow-slow",
        name="Slow Breakpoint",
        source="manual",
        steps=[FlowStep(id="s1", method="GET", path="/slow?ms=60", status_expected=200)],
    )
    bp_cfg = LoadTestConfig(
        mode="breakpoint",
        ramp_up_s=0,
        duration_s=8,
        step_users=2,
        step_interval_s=1,
        p95_threshold_ms=25.0,
        error_rate_threshold_pct=5.0,
        personas=[
            PersonaConfig(
                id="p-bp",
                name="Breakpoint VUs",
                flow_id=bp_flow.id,
                virtual_users=2,
                think_time_s=0.01,
            )
        ],
    )
    t0 = time.monotonic()
    manager.start(
        project.slug,
        project,
        bp_cfg,
        [bp_flow],
        target_base_url=ephemeral_http_server.base_url,
        use_tls=False,
        snapshot_interval_s=0.2,
    )
    bp_snap = manager.wait_for_completion(project.slug, timeout_s=45.0)
    elapsed = time.monotonic() - t0
    last_result = manager.get_last_result(project.slug)
    assert bp_snap.state == "completed"
    assert bp_snap.p95_ms > 25.0
    assert bp_snap.rps > 0.0
    assert last_result is not None
    assert last_result["breakpoint_tripped"] is True
    assert elapsed < 45.0


def test_load_api_routes_auth_and_instant_abort(
    tmp_path: Path,
    ephemeral_http_server: _EphemeralAsyncHttpServer,
) -> None:
    """Verify 403 auth guard and live start -> status poll -> instant abort API cycle."""
    home = tmp_path / "localprod_home"
    store = ProjectStore(localprod_home=home)
    project = ProjectConfig(
        slug="api-load",
        name="API Load Target",
        domain="api-load.internal",
        mode="attach",
        app_port=ephemeral_http_server.port,
    )
    store.save_project(project)

    app = create_app(
        localprod_home=home,
        project_store=store,
        load_manager=LoadTestManager(mp_context=_ThreadMpContext()),
    )
    app.state.load_target_base_url = ephemeral_http_server.base_url
    app.state.load_use_tls = False

    auth = app.state.session_auth
    auth_headers = {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
    }
    cookies = {CSRF_COOKIE_NAME: auth.csrf_token}

    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        # Mutating endpoints must reject missing auth with 403.
        unauth_start = client.post(f"/api/projects/{project.slug}/load/start", json={})
        assert unauth_start.status_code == 403
        unauth_abort = client.post(f"/api/projects/{project.slug}/load/abort", json={})
        assert unauth_abort.status_code == 403

        # Idle status check.
        idle_resp = client.get(f"/api/projects/{project.slug}/load/status")
        assert idle_resp.status_code == 200
        assert idle_resp.json()["load_snapshot"]["state"] == "idle"

        # Start a long 30s load run, poll status, then immediately hard-abort.
        start_resp = client.post(
            f"/api/projects/{project.slug}/load/start",
            json={
                "mode": "mix",
                "ramp_up_s": 0,
                "duration_s": 30,
                "snapshot_interval_s": 0.2,
                "personas": [
                    {
                        "id": "p-abort",
                        "name": "Abort Test VUs",
                        "flow_id": "flow-default-health",
                        "virtual_users": 2,
                        "think_time_s": 0.02,
                    }
                ],
            },
            headers=auth_headers,
            cookies=cookies,
        )
        assert start_resp.status_code == 200
        assert start_resp.json()["load_snapshot"]["state"] == "running"

        # Brief wait to let the spawned worker start issuing requests.
        time.sleep(0.5)
        status_resp = client.get(f"/api/projects/{project.slug}/load/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["slug"] == project.slug

        t_abort = time.monotonic()
        abort_resp = client.post(
            f"/api/projects/{project.slug}/load/abort",
            json={},
            headers=auth_headers,
            cookies=cookies,
        )
        abort_elapsed = time.monotonic() - t_abort
        assert abort_resp.status_code == 200
        aborted = abort_resp.json()["load_snapshot"]
        assert aborted["state"] == "aborted"
        assert aborted["active_vus"] == 0
        assert abort_elapsed < 4.0


def test_run_load_worker_daemon_handles_sequential_jobs_and_abort(
    ephemeral_http_server: _EphemeralAsyncHttpServer,
) -> None:
    """Verify persistent standby daemon isolates run tokens across sequential mix/abort/mix."""
    job_q: queue.Queue[Any] = queue.Queue()
    snap_q: queue.Queue[Any] = queue.Queue()
    abort_evt = threading.Event()

    worker_thread = threading.Thread(
        target=run_load_worker_daemon,
        args=(job_q, snap_q, abort_evt),
        daemon=True,
    )
    worker_thread.start()

    flow = FlowDefinition(
        id="flow-daemon-health",
        name="Daemon Health",
        source="manual",
        steps=[FlowStep(id="s1", method="GET", path="/health", status_expected=200)],
    )

    def _make_payload(duration_s: int) -> dict[str, Any]:
        cfg = LoadTestConfig(
            mode="mix",
            ramp_up_s=0,
            duration_s=duration_s,
            personas=[
                PersonaConfig(
                    id="p-d",
                    name="Users",
                    flow_id=flow.id,
                    virtual_users=1,
                    think_time_s=0.02,
                )
            ],
        )
        return {
            "domain": "daemon.internal",
            "https_port": ephemeral_http_server.port,
            "use_tls": False,
            "target_base_url": ephemeral_http_server.base_url,
            "config": cfg.model_dump(mode="json"),
            "flows": [flow.model_dump(mode="json")],
            "snapshot_interval_s": 0.2,
        }

    def _wait_final(token: str, timeout_s: float = 10.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            msg = snap_q.get(timeout=timeout_s)
            if msg.get("run_token") == token and msg.get("final"):
                return msg
        raise TimeoutError(f"Did not receive final snapshot for {token}")

    try:
        # 1. Normal completion.
        job_q.put(("tok-1", _make_payload(1)))
        res1 = _wait_final("tok-1")
        assert res1["state"] == "completed"
        assert res1["total_requests"] >= 1

        # 2. Cooperative abort leaves daemon alive for next job.
        job_q.put(("tok-2", _make_payload(15)))
        time.sleep(0.25)
        abort_evt.set()
        res2 = _wait_final("tok-2")
        assert res2["state"] == "aborted"
        assert res2["active_vus"] == 0
        abort_evt.clear()

        # 3. Clean follow-up job with zero leaked abort state.
        job_q.put(("tok-3", _make_payload(1)))
        res3 = _wait_final("tok-3")
        assert res3["state"] == "completed"
        assert res3["total_requests"] >= 1
    finally:
        job_q.put(None)
        worker_thread.join(timeout=3.0)
    assert not worker_thread.is_alive()
