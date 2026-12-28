"""Windows `spawn`-safe multiprocess async load worker for Traffic Mix & Auto-Breakpoint."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import re
import secrets
import ssl
import time
from collections.abc import AsyncIterator, Mapping
from typing import Any, Final

import httpcore
import httpx

from localprod.load.metrics import build_scrubbed_failure_sample, summarize_samples
from localprod.load.transport import build_async_loopback_client
from localprod.models import FlowDefinition, FlowStep, LoadTestConfig
from localprod.recorder.assertions import evaluate_step_assertion, expand_placeholders
from localprod.recorder.generators import get_upload_spec, iter_synthetic_upload
from localprod.recorder.scrubber import FlowScrubber

_MAX_FAILURE_SAMPLES: Final[int] = 25
_MAX_BODY_READ_BYTES: Final[int] = 65536
_UNVERIFIED_SSL_CTX: Final[ssl.SSLContext] = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_UNVERIFIED_SSL_CTX.check_hostname = False
_UNVERIFIED_SSL_CTX.verify_mode = ssl.CERT_NONE
_ = httpcore
_CSRF_COOKIE_NAMES: Final[frozenset[str]] = frozenset(
    {"csrftoken", "csrf_token", "xsrf-token", "_csrf"}
)
_SET_COOKIE_CSRF_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?:csrftoken|csrf_token|xsrf-token|_csrf)=([^;\s]{4,256})""",
    re.IGNORECASE,
)
_HTML_CSRF_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"""<input[^>]+name=["'](?:csrfmiddlewaretoken|csrf_token|_csrf_token|"""
        r"""authenticity_token)["'][^>]*value=["']([^"']{4,256})["']""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""<input[^>]+value=["']([^"']{4,256})["'][^>]*name=["']"""
        r"""(?:csrfmiddlewaretoken|csrf_token|_csrf_token|authenticity_token)["']""",
        re.IGNORECASE,
    ),
)


def _is_aborted(abort_event: Any) -> bool:
    """Return True when the cross-process `abort_event` is set."""
    return bool(abort_event is not None and abort_event.is_set())


def _safe_queue_put(snapshot_queue: Any, item: dict[str, Any]) -> None:
    """Push a snapshot dict onto `snapshot_queue` without blocking on full/closed pipes."""
    if snapshot_queue is None:
        return
    with contextlib.suppress(Exception):
        snapshot_queue.put(item, timeout=0.5)


def _format_elapsed(seconds: float) -> str:
    """Format elapsed seconds as `MM:SS` for Chart.js time labels."""
    total = max(0, int(round(seconds)))
    mins, secs = divmod(total, 60)
    return f"{mins:02d}:{secs:02d}"


def _extract_csrf_token(response: httpx.Response, body_text: str) -> str | None:
    """Extract a CSRF token from response cookies, `Set-Cookie`, or hidden HTML `<input>`."""
    for name, val in response.cookies.items():
        if name.strip().lower() in _CSRF_COOKIE_NAMES and val.strip():
            return val.strip()

    for header_val in response.headers.get_list("set-cookie"):
        match = _SET_COOKIE_CSRF_RE.search(header_val)
        if match:
            token = match.group(1).strip()
            if token:
                return token

    if body_text and "<input" in body_text[:16384].lower():
        sample = body_text[:32768]
        for pattern in _HTML_CSRF_PATTERNS:
            match = pattern.search(sample)
            if match:
                token = match.group(1).strip()
                if token:
                    return token
    return None


async def _sleep_interruptible(
    seconds: float,
    stop_event: asyncio.Event,
    abort_event: Any,
) -> None:
    """Sleep up to `seconds` while waking promptly when stopped or aborted."""
    if seconds <= 0.0:
        await asyncio.sleep(0)
        return
    deadline = time.monotonic() + seconds
    while not stop_event.is_set() and not _is_aborted(abort_event):
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            break
        await asyncio.sleep(min(0.05, remaining))


async def _async_upload_chunks(fixture_id: str) -> AsyncIterator[bytes]:
    """Yield synthetic upload fixture bytes asynchronously without full buffering."""
    for chunk in iter_synthetic_upload(fixture_id, chunk_size=64 * 1024):
        yield chunk
        await asyncio.sleep(0)


def _build_default_flow(health_path: str) -> FlowDefinition:
    """Construct a fallback single-step flow targeting `health_path`."""
    safe_path = health_path if health_path.startswith("/") else f"/{health_path or 'health'}"
    return FlowDefinition(
        id="flow-default-health",
        name="Default Healthcheck Flow",
        source="manual",
        steps=[
            FlowStep(
                id="step-health",
                method="GET",
                path=safe_path,
                status_expected=200,
                wait_after_ms=0,
            )
        ],
    )


def _resolve_persona_specs(
    config: LoadTestConfig,
    flows: list[FlowDefinition],
    health_path: str,
) -> list[dict[str, Any]]:
    """Pair each configured persona with a non-empty `FlowDefinition`."""
    non_empty_flows = [flow for flow in flows if flow.steps]
    fallback_flow = non_empty_flows[0] if non_empty_flows else _build_default_flow(health_path)
    flows_by_id = {flow.id: flow for flow in non_empty_flows}

    if not config.personas:
        return [
            {
                "id": "persona-default",
                "name": "Default Virtual Users",
                "flow": fallback_flow,
                "virtual_users": 1,
                "think_time_s": 0.1,
            }
        ]

    specs: list[dict[str, Any]] = []
    for persona in config.personas:
        resolved_flow = flows_by_id.get(persona.flow_id, fallback_flow)
        specs.append(
            {
                "id": persona.id,
                "name": persona.name,
                "flow": resolved_flow,
                "virtual_users": max(1, int(persona.virtual_users)),
                "think_time_s": max(0.0, float(persona.think_time_s)),
            }
        )
    return specs


def _build_vu_client(
    *,
    domain: str,
    https_port: int,
    connect_ip: str,
    ca_cert_path: str | None,
    ssl_context: ssl.SSLContext | None = None,
    use_tls: bool,
    target_base_url: str | None,
    http2: bool,
    timeout_s: float,
) -> httpx.AsyncClient:
    """Create an isolated `httpx.AsyncClient` with its own cookie jar for a single VU."""
    if target_base_url or not use_tls:
        return httpx.AsyncClient(
            verify=_UNVERIFIED_SSL_CTX,
            timeout=timeout_s,
            follow_redirects=False,
            trust_env=False,
        )
    return build_async_loopback_client(
        domain,
        https_port=https_port,
        ca_cert_path=ca_cert_path,
        ssl_context=ssl_context,
        connect_ip=connect_ip,
        http2=http2,
        timeout=timeout_s,
        follow_redirects=False,
    )


def _build_request_url(
    resolved_path: str,
    *,
    domain: str,
    https_port: int,
    connect_ip: str,
    use_tls: bool,
    target_base_url: str | None,
) -> str:
    """Assemble the target request URL for either HTTPS loopback or plain HTTP test servers."""
    clean_path = resolved_path if resolved_path.startswith("/") else f"/{resolved_path}"
    if target_base_url:
        return f"{target_base_url.rstrip('/')}{clean_path}"
    if use_tls:
        return f"https://{domain}:{https_port}{clean_path}"
    return f"http://{connect_ip}:{https_port}{clean_path}"


def _pin_httpcore_asyncio_backend() -> None:
    """Avoid repeated failing `import sniffio` path scans in `httpcore` under asyncio."""
    try:
        import sniffio  # noqa: F401
    except ImportError:
        import httpcore._backends.auto as _hc_auto
        import httpcore._synchronization as _hc_sync

        def _asyncio_only() -> str:
            return "asyncio"

        _hc_sync.current_async_library = _asyncio_only  # type: ignore[assignment]
        _hc_auto.current_async_library = _asyncio_only  # type: ignore[assignment]


async def execute_load_async(
    payload: dict[str, Any],
    snapshot_queue: Any,
    abort_event: Any,
    *,
    run_token: str | None = None,
) -> dict[str, Any]:
    """Execute a Traffic Mix or Auto-Breakpoint load test inside one async event loop."""
    _pin_httpcore_asyncio_backend()
    domain = str(payload.get("domain") or "app.internal")
    https_port = int(payload.get("https_port", 443))
    connect_ip = str(payload.get("connect_ip") or "127.0.0.1")
    ca_cert_path = payload.get("ca_cert_path")
    use_tls = bool(payload.get("use_tls", True))
    target_base_url = payload.get("target_base_url")
    http2 = bool(payload.get("http2", use_tls and not target_base_url))
    timeout_s = max(0.5, float(payload.get("timeout_s", 15.0)))
    health_path = str(payload.get("health_path") or "/health")
    snapshot_interval_s = max(0.1, float(payload.get("snapshot_interval_s", 1.0)))

    config = LoadTestConfig.model_validate(payload.get("config") or {})
    flows = [FlowDefinition.model_validate(item) for item in (payload.get("flows") or [])]
    csv_accounts: list[Mapping[str, str]] = [
        dict(row) for row in (payload.get("csv_accounts") or []) if isinstance(row, Mapping)
    ]

    scrubber = FlowScrubber(
        secret_values=payload.get("secret_values") or [],
        secret_keys=payload.get("secret_keys") or [],
    )
    persona_specs = _resolve_persona_specs(config, flows, health_path)

    samples: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    failure_seq = 0
    stop_event = asyncio.Event()
    vu_tasks: list[asyncio.Task[None]] = []
    active_vus = 0
    peak_vus = 0
    vu_counter = 0
    consecutive_conn_errors = 0
    auto_stopped = False
    auto_stop_reason = ""

    def _record_failure(
        *,
        method: str,
        path: str,
        status_code: int,
        latency_ms: float,
        error: str,
        raw_snippet: str,
    ) -> None:
        nonlocal failure_seq
        failure_seq += 1
        sample = build_scrubbed_failure_sample(
            sample_id=f"fail-{failure_seq}",
            method=method,
            path=path,
            status_code=status_code,
            latency_ms=latency_ms,
            error=error,
            raw_snippet=raw_snippet,
            scrubber=scrubber,
        )
        failures.insert(0, sample.model_dump(mode="json"))
        if len(failures) > _MAX_FAILURE_SAMPLES:
            del failures[_MAX_FAILURE_SAMPLES:]

    async def _run_vu(vu_index: int, spec: dict[str, Any]) -> None:
        nonlocal active_vus, consecutive_conn_errors
        active_vus += 1
        flow: FlowDefinition = spec["flow"]
        persona_id: str = spec["id"]
        think_time_s: float = spec["think_time_s"]
        csv_row = csv_accounts[vu_index % len(csv_accounts)] if csv_accounts else None
        csrf_token = ""

        client = _build_vu_client(
            domain=domain,
            https_port=https_port,
            connect_ip=connect_ip,
            ca_cert_path=str(ca_cert_path) if ca_cert_path is not None else None,
            ssl_context=shared_ssl_ctx,
            use_tls=use_tls,
            target_base_url=str(target_base_url) if target_base_url else None,
            http2=http2,
            timeout_s=timeout_s,
        )
        try:
            async with client:
                while not stop_event.is_set() and not _is_aborted(abort_event):
                    for step in flow.steps:
                        if stop_event.is_set() or _is_aborted(abort_event):
                            break

                        resolved_path = expand_placeholders(
                            step.path,
                            csrf_token=csrf_token,
                            csv_row=csv_row,
                        )
                        url = _build_request_url(
                            resolved_path,
                            domain=domain,
                            https_port=https_port,
                            connect_ip=connect_ip,
                            use_tls=use_tls,
                            target_base_url=str(target_base_url) if target_base_url else None,
                        )
                        req_headers: dict[str, str] = {}
                        if step.csrf_templated and csrf_token:
                            req_headers["X-CSRFToken"] = csrf_token

                        req_kwargs: dict[str, Any] = {"headers": req_headers}
                        if step.upload_fixture:
                            try:
                                upload_spec = get_upload_spec(step.upload_fixture)
                            except ValueError:
                                upload_spec = None
                            if upload_spec is not None:
                                req_headers["Content-Type"] = str(upload_spec["content_type"])
                                req_kwargs["content"] = _async_upload_chunks(str(upload_spec["id"]))
                        elif step.method in {"POST", "PUT", "PATCH"} and step.csrf_templated:
                            req_kwargs["data"] = {"csrfmiddlewaretoken": csrf_token}

                        t0 = time.perf_counter()
                        try:
                            response = await client.request(step.method, url, **req_kwargs)
                            latency_ms = (time.perf_counter() - t0) * 1000.0
                            raw_bytes = response.content[:_MAX_BODY_READ_BYTES]
                            body_text = raw_bytes.decode("utf-8", errors="replace")

                            extracted_csrf = _extract_csrf_token(response, body_text)
                            if extracted_csrf:
                                csrf_token = extracted_csrf
                            consecutive_conn_errors = 0

                            assertion = evaluate_step_assertion(
                                step,
                                response.status_code,
                                body_text,
                            )
                            is_gw = response.status_code in (502, 504)
                            samples.append(
                                {
                                    "latency_ms": latency_ms,
                                    "status_code": int(response.status_code),
                                    "ok": assertion.passed,
                                    "persona_id": persona_id,
                                    "is_gateway_502_504": is_gw,
                                }
                            )
                            if not assertion.passed:
                                _record_failure(
                                    method=step.method,
                                    path=resolved_path,
                                    status_code=int(response.status_code),
                                    latency_ms=latency_ms,
                                    error=assertion.detail,
                                    raw_snippet=body_text[:500],
                                )
                        except asyncio.CancelledError:
                            raise
                        except (httpx.HTTPError, OSError, TimeoutError) as exc:
                            consecutive_conn_errors += 1
                            latency_ms = (time.perf_counter() - t0) * 1000.0
                            is_timeout = isinstance(exc, (httpx.TimeoutException, TimeoutError))
                            err_status = 504 if is_timeout else 502
                            samples.append(
                                {
                                    "latency_ms": latency_ms,
                                    "status_code": err_status,
                                    "ok": False,
                                    "persona_id": persona_id,
                                    "is_gateway_502_504": True,
                                }
                            )
                            _record_failure(
                                method=step.method,
                                path=resolved_path,
                                status_code=err_status,
                                latency_ms=latency_ms,
                                error=type(exc).__name__,
                                raw_snippet=str(exc),
                            )

                        if step.wait_after_ms > 0:
                            wait_s = min(step.wait_after_ms / 1000.0, 5.0)
                            await _sleep_interruptible(wait_s, stop_event, abort_event)

                    await _sleep_interruptible(think_time_s, stop_event, abort_event)
        except asyncio.CancelledError:
            return
        finally:
            active_vus = max(0, active_vus - 1)

    def _spawn_vu(spec: dict[str, Any]) -> None:
        nonlocal vu_counter, peak_vus
        task = asyncio.create_task(_run_vu(vu_counter, spec))
        vu_counter += 1
        vu_tasks.append(task)
        peak_vus = max(peak_vus, len(vu_tasks))

    # Pre-warm async HTTP/2 imports and build one shared SSLContext before the duration clock.
    shared_ssl_ctx: ssl.SSLContext | None = None
    if use_tls and not target_base_url and ca_cert_path is not None:
        shared_ssl_ctx = ssl.create_default_context(cafile=str(ca_cert_path))
        if http2:
            shared_ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])

    for _mod_name in (
        "anyio._backends._asyncio",
        "anyio.streams.tls",
        "httpcore._backends.anyio",
        "httpcore._async.connection",
        "httpcore._async.http11",
        "httpcore._async.http2",
        "h11",
        "h2.connection",
        "h2.config",
        "h2.events",
        "hpack",
        "encodings.idna",
    ):
        with contextlib.suppress(ImportError):
            importlib.import_module(_mod_name)

    if config.duration_s >= 1 and persona_specs:
        warm_client = _build_vu_client(
            domain=domain,
            https_port=https_port,
            connect_ip=connect_ip,
            ca_cert_path=str(ca_cert_path) if ca_cert_path is not None else None,
            ssl_context=shared_ssl_ctx,
            use_tls=use_tls,
            target_base_url=str(target_base_url) if target_base_url else None,
            http2=http2,
            timeout_s=timeout_s,
        )
        if use_tls and not target_base_url:
            warm_url = _build_request_url(
                health_path,
                domain=domain,
                https_port=https_port,
                connect_ip=connect_ip,
                use_tls=use_tls,
                target_base_url=None,
            )
            with contextlib.suppress(Exception):
                await warm_client.get(warm_url, timeout=min(5.0, timeout_s))
        await warm_client.aclose()

    start_ts = time.monotonic()
    deadline = start_ts + float(config.duration_s)
    last_snapshot_ts = start_ts
    last_series_idx = 0
    breakpoint_tripped = False
    breakpoint_reason = ""

    def _check_auto_stop() -> bool:
        """Stop runaway broken targets after sustained near-total connection failures."""
        nonlocal auto_stopped, auto_stop_reason
        if config.duration_s <= 10 or len(samples) < 50:
            return False
        if consecutive_conn_errors < 50:
            return False
        err_count = sum(1 for item in samples if not bool(item.get("ok", True)))
        err_pct = (err_count / len(samples)) * 100.0
        if err_pct >= 98.0:
            auto_stopped = True
            auto_stop_reason = (
                f"auto-stopped after {len(samples)} requests ({err_pct:.1f}% errors, "
                f"{consecutive_conn_errors} consecutive connection failures)"
            )
            return True
        return False

    def _emit_snapshot(
        state: str,
        *,
        final: bool = False,
        reported_vus: int | None = None,
    ) -> dict[str, Any]:
        nonlocal last_series_idx, last_snapshot_ts
        now = time.monotonic()
        elapsed = max(now - start_ts, 0.001)
        overall = summarize_samples(samples, elapsed_s=elapsed)

        tick_samples = samples[last_series_idx:]
        tick_elapsed = max(now - last_snapshot_ts, 0.001)
        last_series_idx = len(samples)
        last_snapshot_ts = now

        if tick_samples:
            tick_stats = summarize_samples(tick_samples, elapsed_s=tick_elapsed)
        else:
            tick_stats = overall

        series_point = {
            "t": _format_elapsed(elapsed),
            "p50": tick_stats["p50_ms"],
            "p95": tick_stats["p95_ms"],
            "p99": tick_stats["p99_ms"],
            "rps": tick_stats["rps"],
            "cpu": 0.0,
            "ram": 0.0,
        }

        if reported_vus is not None:
            eff_vus = reported_vus
        elif state == "aborted":
            eff_vus = 0
        else:
            eff_vus = max(active_vus, len(vu_tasks))

        msg: dict[str, Any] = {
            "state": state,
            "final": final,
            "rps": overall["rps"],
            "p50_ms": overall["p50_ms"],
            "p95_ms": overall["p95_ms"],
            "p99_ms": overall["p99_ms"],
            "error_rate_pct": overall["error_rate_pct"],
            "active_vus": eff_vus,
            "gateway_502_504_pct": overall["gateway_502_504_pct"],
            "gateway_502_504_count": overall["gateway_502_504_count"],
            "total_requests": overall["total_requests"],
            "per_persona": overall["per_persona"],
            "series_point": series_point,
            "failures": list(failures),
            "breakpoint_tripped": breakpoint_tripped,
            "breakpoint_reason": breakpoint_reason,
            "auto_stopped": auto_stopped,
            "auto_stop_reason": auto_stop_reason,
        }
        if run_token is not None:
            msg["run_token"] = run_token
        _safe_queue_put(snapshot_queue, msg)
        return msg

    if config.mode == "mix":
        spawn_schedule: list[tuple[float, dict[str, Any]]] = []
        expanded_specs: list[dict[str, Any]] = []
        for spec in persona_specs:
            expanded_specs.extend([spec] * int(spec["virtual_users"]))

        ramp_window = min(float(config.ramp_up_s), float(config.duration_s))
        total_to_spawn = len(expanded_specs)
        for idx, spec in enumerate(expanded_specs):
            if ramp_window <= 0.0 or total_to_spawn <= 1:
                offset = 0.0
            else:
                offset = (ramp_window * idx) / (total_to_spawn - 1)
            spawn_schedule.append((start_ts + offset, spec))

        spawn_cursor = 0
        while not _is_aborted(abort_event) and time.monotonic() < deadline:
            now = time.monotonic()
            while spawn_cursor < total_to_spawn and spawn_schedule[spawn_cursor][0] <= now:
                _spawn_vu(spawn_schedule[spawn_cursor][1])
                spawn_cursor += 1

            if now - last_snapshot_ts >= snapshot_interval_s:
                _emit_snapshot("running")
            if _check_auto_stop():
                break

            await asyncio.sleep(0.05)
    else:
        # Breakpoint ("Find My Limit") mode: start at baseline VUs and step up every interval.
        for spec in persona_specs:
            for _ in range(int(spec["virtual_users"])):
                _spawn_vu(spec)

        step_start_idx = 0
        next_step_at = start_ts + float(config.step_interval_s)
        round_robin_idx = 0

        while not _is_aborted(abort_event) and time.monotonic() < deadline:
            now = time.monotonic()
            if now - last_snapshot_ts >= snapshot_interval_s:
                _emit_snapshot("running")
            if _check_auto_stop():
                break

            if now >= next_step_at:
                window = samples[step_start_idx:] or samples
                win_stats = summarize_samples(window, elapsed_s=float(config.step_interval_s))
                current_count = max(active_vus, len(vu_tasks))
                if win_stats["total_requests"] > 0:
                    if win_stats["p95_ms"] > float(config.p95_threshold_ms):
                        breakpoint_tripped = True
                        breakpoint_reason = (
                            f"p95 {win_stats['p95_ms']:.1f}ms exceeded "
                            f"{config.p95_threshold_ms:.1f}ms at {current_count} VUs"
                        )
                        break
                    if win_stats["error_rate_pct"] > float(config.error_rate_threshold_pct):
                        breakpoint_tripped = True
                        breakpoint_reason = (
                            f"error rate {win_stats['error_rate_pct']:.2f}% exceeded "
                            f"{config.error_rate_threshold_pct:.2f}% at {current_count} VUs"
                        )
                        break

                for _ in range(int(config.step_users)):
                    chosen = persona_specs[round_robin_idx % len(persona_specs)]
                    round_robin_idx += 1
                    _spawn_vu(chosen)

                step_start_idx = len(samples)
                next_step_at = now + float(config.step_interval_s)

            await asyncio.sleep(0.05)

    was_aborted = _is_aborted(abort_event)
    stop_event.set()

    if vu_tasks:
        if was_aborted:
            for task in vu_tasks:
                task.cancel()
            await asyncio.gather(*vu_tasks, return_exceptions=True)
        else:
            _, pending = await asyncio.wait(vu_tasks, timeout=min(1.5, timeout_s))
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    if (
        config.mode == "breakpoint"
        and not was_aborted
        and not breakpoint_tripped
        and samples
    ):
        final_check = summarize_samples(samples, elapsed_s=max(time.monotonic() - start_ts, 0.001))
        if final_check["p95_ms"] > float(config.p95_threshold_ms):
            breakpoint_tripped = True
            breakpoint_reason = (
                f"p95 {final_check['p95_ms']:.1f}ms exceeded "
                f"{config.p95_threshold_ms:.1f}ms at {peak_vus} VUs"
            )
        elif final_check["error_rate_pct"] > float(config.error_rate_threshold_pct):
            breakpoint_tripped = True
            breakpoint_reason = (
                f"error rate {final_check['error_rate_pct']:.2f}% exceeded "
                f"{config.error_rate_threshold_pct:.2f}% at {peak_vus} VUs"
            )

    if was_aborted:
        return _emit_snapshot("aborted", final=True, reported_vus=0)
    return _emit_snapshot("completed", final=True, reported_vus=peak_vus)


def _emit_worker_error(
    snapshot_queue: Any,
    abort_event: Any,
    exc: BaseException,
    *,
    run_token: str | None = None,
) -> None:
    """Emit a crash-safe final snapshot dict tagged with `run_token` on unexpected error."""
    msg: dict[str, Any] = {
        "state": "aborted" if _is_aborted(abort_event) else "completed",
        "final": True,
        "rps": 0.0,
        "p50_ms": 0.0,
        "p95_ms": 0.0,
        "p99_ms": 0.0,
        "error_rate_pct": 100.0,
        "active_vus": 0,
        "gateway_502_504_pct": 0.0,
        "gateway_502_504_count": 0,
        "total_requests": 0,
        "per_persona": {},
        "series_point": None,
        "failures": [],
        "breakpoint_tripped": False,
        "breakpoint_reason": f"worker error: {type(exc).__name__}",
    }
    if run_token is not None:
        msg["run_token"] = run_token
    _safe_queue_put(snapshot_queue, msg)


def run_load_worker_process(
    payload: dict[str, Any],
    snapshot_queue: Any,
    abort_event: Any,
) -> None:
    """Top-level Windows `spawn`-safe entrypoint for the isolated Stage 2 load worker process."""
    try:
        asyncio.run(execute_load_async(payload, snapshot_queue, abort_event))
    except Exception as exc:  # pragma: no cover - defensive crash boundary
        _emit_worker_error(snapshot_queue, abort_event, exc)


def run_load_worker_daemon(
    job_queue: Any,
    snapshot_queue: Any,
    abort_event: Any,
) -> None:
    """Persistent Windows `spawn`-safe worker loop eliminating repeated SMB cold-import costs."""
    while True:
        try:
            job = job_queue.get()
        except (EOFError, OSError, ValueError):
            break
        if job is None:
            break
        if not isinstance(job, tuple) or len(job) != 2:
            continue
        run_token, payload = job
        token_str = str(run_token) if run_token is not None else secrets.token_hex(8)
        try:
            asyncio.run(
                execute_load_async(
                    payload,
                    snapshot_queue,
                    abort_event,
                    run_token=token_str,
                )
            )
        except Exception as exc:  # pragma: no cover - defensive crash boundary
            _emit_worker_error(snapshot_queue, abort_event, exc, run_token=token_str)


__all__ = [
    "execute_load_async",
    "run_load_worker_daemon",
    "run_load_worker_process",
]
