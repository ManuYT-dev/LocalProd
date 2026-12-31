"""Multiprocess (`spawn`) load test lifecycle manager with live telemetry merging."""

from __future__ import annotations

import contextlib
import copy
import multiprocessing
import queue as stdlib_queue
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from localprod.load.metrics import compute_rss_leak_slope, detect_worker_starvation
from localprod.load.worker import run_load_worker_daemon, run_load_worker_process
from localprod.models import (
    FlowDefinition,
    LoadFailureSample,
    LoadTestConfig,
    LoadTestSnapshot,
    ProjectConfig,
)
from localprod.recorder.scrubber import FlowScrubber

MAX_SERIES_POINTS: Final[int] = 60
MAX_FAILURE_SAMPLES: Final[int] = 25
MAX_RSS_SAMPLES: Final[int] = 300


@dataclass
class _StandbyWorker:
    """Reusable persistent `spawn` worker process that stays warm across sequential runs."""

    process: Any
    job_queue: Any
    snapshot_queue: Any
    abort_event: Any


@dataclass
class _RunHandle:
    """Internal handle tracking one active load worker run and its consumer thread."""

    slug: str
    process: Any
    snapshot_queue: Any
    abort_event: Any
    cpu_cap_pct: float | None
    ram_cap_mb: float | None
    telemetry_fn: Callable[[], tuple[float, float]] | None
    proxy_log_fn: Callable[[], list[str]] | None = None
    on_complete: Callable[[str, LoadTestSnapshot, dict[str, Any]], None] | None = None
    secret_values: tuple[str, ...] = ()
    secret_keys: tuple[str, ...] = ()
    consumer_thread: threading.Thread | None = None
    telemetry_thread: threading.Thread | None = None
    temp_ca_path: Path | None = None
    stop_consumer: threading.Event = field(default_factory=threading.Event)
    stop_telemetry: threading.Event = field(default_factory=threading.Event)
    latest_telemetry: tuple[float, float] | None = None
    pending_rss_samples: list[tuple[float, float]] = field(default_factory=list)
    aborted_by_manager: bool = False
    completion_notified: bool = False
    run_token: str | None = None
    standby_worker: _StandbyWorker | None = None
    discard_standby: bool = False
    soak_warmup_s: float = 5.0
    start_monotonic: float = field(default_factory=time.monotonic)
    rss_samples: list[tuple[float, float]] = field(default_factory=list)
    last_rss_stats: dict[str, Any] = field(
        default_factory=lambda: {
            "sample_count": 0,
            "rss_slope_mb_per_min": 0.0,
            "rss_r_squared": 0.0,
            "rss_eta_oom_s": None,
            "memory_leak_suspected": False,
        }
    )


class LoadTestManager:
    """Orchestrates one isolated `spawn` load worker process per project slug."""

    def __init__(self, *, mp_context: Any | None = None) -> None:
        self._use_standby_daemon: bool = mp_context is None
        self._ctx = mp_context if mp_context is not None else multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._runs: dict[str, _RunHandle] = {}
        self._snapshots: dict[str, LoadTestSnapshot] = {}
        self._last_results: dict[str, dict[str, Any]] = {}
        self._idle_standby: _StandbyWorker | None = None

    def _spawn_standby_worker(self) -> _StandbyWorker:
        """Spawn a persistent `spawn` daemon worker ready to accept `(run_token, payload)` jobs."""
        job_queue = self._ctx.Queue(maxsize=4)
        snapshot_queue = self._ctx.Queue(maxsize=256)
        abort_event = self._ctx.Event()
        process = self._ctx.Process(
            target=run_load_worker_daemon,
            args=(job_queue, snapshot_queue, abort_event),
            daemon=True,
            name="localprod-load-daemon",
        )
        process.start()
        return _StandbyWorker(
            process=process,
            job_queue=job_queue,
            snapshot_queue=snapshot_queue,
            abort_event=abort_event,
        )

    def _close_standby_worker(self, worker: _StandbyWorker, *, force: bool = False) -> None:
        """Cleanly terminate a standby worker and close its IPC queues."""
        if not force and worker.process.is_alive():
            with contextlib.suppress(Exception):
                worker.job_queue.put_nowait(None)
            with contextlib.suppress(Exception):
                worker.process.join(timeout=1.5)
        if worker.process.is_alive():
            with contextlib.suppress(Exception):
                worker.process.terminate()
            with contextlib.suppress(Exception):
                worker.process.join(timeout=1.0)
        if worker.process.is_alive() and hasattr(worker.process, "kill"):
            with contextlib.suppress(Exception):
                worker.process.kill()
            with contextlib.suppress(Exception):
                worker.process.join(timeout=0.5)
        with contextlib.suppress(Exception):
            worker.job_queue.close()
        with contextlib.suppress(Exception):
            worker.snapshot_queue.close()

    def _drain_snapshot_queue(self, snapshot_queue: Any) -> None:
        """Discard any stale buffered messages before reusing a standby worker."""
        while True:
            try:
                snapshot_queue.get_nowait()
            except (stdlib_queue.Empty, EOFError, OSError, ValueError):
                break

    def prewarm(self) -> None:
        """Lazily start one idle standby `spawn` worker to overlap cold Python imports."""
        if not self._use_standby_daemon:
            return
        with self._lock:
            existing = self._idle_standby
            if existing is not None and existing.process.is_alive():
                return
            if self._runs:
                return
            self._idle_standby = None
        if existing is not None:
            self._close_standby_worker(existing, force=True)
        worker = self._spawn_standby_worker()
        with self._lock:
            if self._idle_standby is None and not self._runs:
                self._idle_standby = worker
                return
        self._close_standby_worker(worker)

    def shutdown(self) -> None:
        """Stop all active runs and cleanly shut down any idle standby worker."""
        with self._lock:
            active_slugs = list(self._runs.keys())
        for slug in active_slugs:
            self.abort(slug)
        with self._lock:
            idle = self._idle_standby
            self._idle_standby = None
        if idle is not None:
            self._close_standby_worker(idle)

    def _safe_read_telemetry(
        self,
        telemetry_fn: Callable[[], tuple[float, float]] | None,
    ) -> tuple[float, float]:
        """Read `(cpu_pct, ram_mb)` safely from optional container telemetry callback."""
        if telemetry_fn is None:
            return 0.0, 0.0
        try:
            cpu_raw, ram_raw = telemetry_fn()
            return max(0.0, round(float(cpu_raw), 2)), max(0.0, round(float(ram_raw), 2))
        except Exception:
            return 0.0, 0.0

    def _cleanup_temp_ca(self, handle: _RunHandle) -> None:
        """Delete an owned temporary `root.crt` file once the worker exits."""
        if handle.temp_ca_path is not None:
            with contextlib.suppress(OSError):
                handle.temp_ca_path.unlink(missing_ok=True)
            handle.temp_ca_path = None

    def _safe_read_proxy_502_504_logs(self, handle: _RunHandle) -> list[str]:
        """Collect and scrub recent proxy `502`/`504` log lines strictly in memory."""
        if handle.proxy_log_fn is None:
            return []
        try:
            raw_lines = handle.proxy_log_fn() or []
        except Exception:
            return []
        scrubber = FlowScrubber(
            secret_values=handle.secret_values,
            secret_keys=handle.secret_keys,
        )
        matched: list[str] = []
        for line in raw_lines:
            text = str(line)
            lower = text.lower()
            if "502" in text or "504" in text or "bad gateway" in lower or "timeout" in lower:
                scrubbed, _ = scrubber.scrub_text(text, field_label="Proxy log")
                matched.append(scrubbed[:400])
        return matched[-20:]

    def _run_telemetry_poller(self, handle: _RunHandle) -> None:
        """Poll `handle.telemetry_fn` off the consumer thread so slow Docker stats never lag."""
        if handle.telemetry_fn is None:
            return
        while not handle.stop_telemetry.is_set():
            poll_start = time.monotonic()
            cpu_pct, ram_mb = self._safe_read_telemetry(handle.telemetry_fn)
            if handle.stop_telemetry.is_set():
                break
            sample_elapsed = max(0.0, time.monotonic() - handle.start_monotonic)
            with self._lock:
                handle.latest_telemetry = (cpu_pct, ram_mb)
                if ram_mb > 0.0:
                    handle.pending_rss_samples.append((sample_elapsed, ram_mb))
            remaining = max(0.0, 1.0 - (time.monotonic() - poll_start))
            if remaining > 0.0:
                handle.stop_telemetry.wait(timeout=remaining)

    def _apply_worker_message(
        self,
        handle: _RunHandle,
        msg: dict[str, Any],
        series: list[dict[str, Any]],
        failures_by_id: dict[str, LoadFailureSample],
        failure_order: list[str],
    ) -> None:
        """Merge a worker queue payload + container telemetry into the stored snapshot."""
        if handle.telemetry_thread is not None:
            with self._lock:
                cached = handle.latest_telemetry
                new_rss = list(handle.pending_rss_samples)
                handle.pending_rss_samples.clear()
            cpu_pct, ram_mb = cached if cached is not None else (0.0, 0.0)
            if new_rss:
                handle.rss_samples.extend(new_rss)
                if len(handle.rss_samples) > MAX_RSS_SAMPLES:
                    del handle.rss_samples[: len(handle.rss_samples) - MAX_RSS_SAMPLES]
                rss_stats = compute_rss_leak_slope(
                    handle.rss_samples,
                    warmup_s=handle.soak_warmup_s,
                    ram_cap_mb=handle.ram_cap_mb,
                )
                handle.last_rss_stats = rss_stats
            else:
                rss_stats = handle.last_rss_stats
        else:
            cpu_pct, ram_mb = self._safe_read_telemetry(handle.telemetry_fn)

            if ram_mb > 0.0:
                raw_elapsed = msg.get("elapsed_s")
                if (
                    isinstance(raw_elapsed, (int, float))
                    and not isinstance(raw_elapsed, bool)
                    and raw_elapsed >= 0.0
                ):
                    elapsed_s = float(raw_elapsed)
                else:
                    elapsed_s = max(0.0, time.monotonic() - handle.start_monotonic)
                handle.rss_samples.append((elapsed_s, ram_mb))
                if len(handle.rss_samples) > MAX_RSS_SAMPLES:
                    del handle.rss_samples[: len(handle.rss_samples) - MAX_RSS_SAMPLES]
                rss_stats = compute_rss_leak_slope(
                    handle.rss_samples,
                    warmup_s=handle.soak_warmup_s,
                    ram_cap_mb=handle.ram_cap_mb,
                )
                handle.last_rss_stats = rss_stats
            else:
                rss_stats = handle.last_rss_stats

        raw_point = msg.get("series_point")
        if isinstance(raw_point, dict):
            point = dict(raw_point)
            point["cpu"] = cpu_pct
            point["ram"] = ram_mb
            series.append(point)
            if len(series) > MAX_SERIES_POINTS:
                del series[: len(series) - MAX_SERIES_POINTS]

        raw_failures = msg.get("failures")
        if isinstance(raw_failures, list):
            for raw_item in raw_failures:
                try:
                    sample = LoadFailureSample.model_validate(raw_item)
                except Exception:
                    continue
                if sample.id not in failures_by_id:
                    failure_order.insert(0, sample.id)
                failures_by_id[sample.id] = sample
            if len(failure_order) > MAX_FAILURE_SAMPLES:
                stale_ids = failure_order[MAX_FAILURE_SAMPLES:]
                del failure_order[MAX_FAILURE_SAMPLES:]
                for stale_id in stale_ids:
                    failures_by_id.pop(stale_id, None)

        ordered_failures = [
            failures_by_id[fid] for fid in failure_order if fid in failures_by_id
        ]

        p50_ms = max(0.0, float(msg.get("p50_ms", 0.0)))
        p95_ms = max(0.0, float(msg.get("p95_ms", 0.0)))
        p99_ms = max(0.0, float(msg.get("p99_ms", 0.0)))
        rps = max(0.0, float(msg.get("rps", 0.0)))
        error_rate_pct = max(0.0, min(100.0, float(msg.get("error_rate_pct", 0.0))))
        gateway_pct = max(0.0, float(msg.get("gateway_502_504_pct", 0.0)))
        raw_state = str(msg.get("state") or "running")
        valid_state = (
            raw_state if raw_state in {"idle", "running", "aborted", "completed"} else "running"
        )
        active_vus = 0 if valid_state == "aborted" else max(0, int(msg.get("active_vus", 0)))

        starved = detect_worker_starvation(
            p50_ms=p50_ms,
            p95_ms=p95_ms,
            gateway_502_504_pct=gateway_pct,
            cpu_pct=cpu_pct,
            cpu_cap_pct=handle.cpu_cap_pct,
            ram_mb=ram_mb,
            ram_cap_mb=handle.ram_cap_mb,
        )

        snapshot = LoadTestSnapshot(
            state=valid_state,  # type: ignore[arg-type]
            rps=rps,
            p50_ms=p50_ms,
            p95_ms=p95_ms,
            p99_ms=p99_ms,
            error_rate_pct=error_rate_pct,
            active_vus=active_vus,
            cpu_pct=cpu_pct,
            ram_mb=ram_mb,
            worker_starvation=starved,
            rss_slope_mb_per_min=float(rss_stats["rss_slope_mb_per_min"]),
            rss_r_squared=float(rss_stats["rss_r_squared"]),
            rss_eta_oom_s=rss_stats["rss_eta_oom_s"],
            memory_leak_suspected=bool(rss_stats["memory_leak_suspected"]),
            series=[dict(pt) for pt in series],
            failures=ordered_failures,
        )

        gateway_count = int(msg.get("gateway_502_504_count", 0))
        proxy_logs: list[str] = []
        if gateway_count > 0 and (msg.get("final") or handle.proxy_log_fn is not None):
            proxy_logs = self._safe_read_proxy_502_504_logs(handle)

        with self._lock:
            if handle.aborted_by_manager:
                snapshot = snapshot.model_copy(update={"state": "aborted", "active_vus": 0})
            self._snapshots[handle.slug] = snapshot
            self._last_results[handle.slug] = {
                "slug": handle.slug,
                "snapshot": snapshot.model_dump(mode="json"),
                "per_persona": copy.deepcopy(msg.get("per_persona") or {}),
                "total_requests": int(msg.get("total_requests", 0)),
                "gateway_502_504_pct": gateway_pct,
                "gateway_502_504_count": gateway_count,
                "proxy_502_504_logs": proxy_logs,
                "breakpoint_tripped": bool(msg.get("breakpoint_tripped", False)),
                "breakpoint_reason": str(msg.get("breakpoint_reason") or ""),
                "auto_stopped": bool(msg.get("auto_stopped", False)),
                "auto_stop_reason": str(msg.get("auto_stop_reason") or ""),
                "rss_slope_mb_per_min": snapshot.rss_slope_mb_per_min,
                "rss_r_squared": snapshot.rss_r_squared,
                "rss_eta_oom_s": snapshot.rss_eta_oom_s,
                "memory_leak_suspected": snapshot.memory_leak_suspected,
            }

    def _consume_queue(self, handle: _RunHandle) -> None:
        """Drain snapshots from the worker process until completion or abort."""
        series: list[dict[str, Any]] = []
        failures_by_id: dict[str, LoadFailureSample] = {}
        failure_order: list[str] = []
        saw_final = False

        def _matches_run(item: dict[str, Any]) -> bool:
            if handle.run_token is None:
                return True
            return item.get("run_token") == handle.run_token

        try:
            while not handle.stop_consumer.is_set():
                try:
                    msg = handle.snapshot_queue.get(timeout=0.15)
                except stdlib_queue.Empty:
                    if not handle.process.is_alive():
                        # Drain any remaining buffered items before exiting.
                        while True:
                            try:
                                tail_msg = handle.snapshot_queue.get_nowait()
                            except stdlib_queue.Empty:
                                break
                            if isinstance(tail_msg, dict) and _matches_run(tail_msg):
                                self._apply_worker_message(
                                    handle,
                                    tail_msg,
                                    series,
                                    failures_by_id,
                                    failure_order,
                                )
                                if tail_msg.get("final"):
                                    saw_final = True
                        break
                    continue
                except (EOFError, OSError, ValueError):
                    break

                if isinstance(msg, dict) and _matches_run(msg):
                    self._apply_worker_message(
                        handle,
                        msg,
                        series,
                        failures_by_id,
                        failure_order,
                    )
                    if msg.get("final"):
                        saw_final = True
                        break
        finally:
            handle.stop_telemetry.set()
            standby = handle.standby_worker
            if standby is not None:
                return_to_idle = False
                if saw_final and not handle.discard_standby and standby.process.is_alive():
                    standby.abort_event.clear()
                    self._drain_snapshot_queue(standby.snapshot_queue)
                    with self._lock:
                        if self._idle_standby is None:
                            self._idle_standby = standby
                            return_to_idle = True
                if not return_to_idle:
                    self._close_standby_worker(standby, force=handle.discard_standby)
            else:
                with contextlib.suppress(Exception):
                    handle.process.join(timeout=1.5)
                with contextlib.suppress(Exception):
                    handle.snapshot_queue.close()
            self._cleanup_temp_ca(handle)

            with self._lock:
                current = self._snapshots.get(handle.slug)
                if not saw_final and current is not None and current.state == "running":
                    terminal_state = (
                        "aborted"
                        if (handle.aborted_by_manager or handle.abort_event.is_set())
                        else "completed"
                    )
                    updated = current.model_copy(
                        update={
                            "state": terminal_state,
                            "active_vus": 0 if terminal_state == "aborted" else current.active_vus,
                        }
                    )
                    self._snapshots[handle.slug] = updated
                    if handle.slug in self._last_results:
                        self._last_results[handle.slug]["snapshot"] = updated.model_dump(
                            mode="json"
                        )
                if self._runs.get(handle.slug) is handle:
                    self._runs.pop(handle.slug, None)
                final_snap = self._snapshots.get(handle.slug)
                final_result = copy.deepcopy(self._last_results.get(handle.slug) or {})
                should_notify = (
                    handle.on_complete is not None
                    and not handle.completion_notified
                    and final_snap is not None
                    and final_snap.state in {"completed", "aborted"}
                )
                if should_notify:
                    handle.completion_notified = True
            if should_notify and handle.on_complete is not None and final_snap is not None:
                with contextlib.suppress(Exception):
                    handle.on_complete(handle.slug, final_snap, final_result)

    def start(
        self,
        slug: str,
        project: ProjectConfig,
        config: LoadTestConfig,
        flows: Sequence[FlowDefinition],
        *,
        https_port: int = 443,
        ca_cert_path: Path | str | None = None,
        secret_values: Sequence[str] | None = None,
        secret_keys: Sequence[str] | None = None,
        cpu_cap_pct: float | None = None,
        ram_cap_mb: float | None = None,
        telemetry_fn: Callable[[], tuple[float, float]] | None = None,
        proxy_log_fn: Callable[[], list[str]] | None = None,
        on_complete: Callable[[str, LoadTestSnapshot, dict[str, Any]], None] | None = None,
        target_base_url: str | None = None,
        use_tls: bool = True,
        snapshot_interval_s: float = 1.0,
        cleanup_ca_cert: bool = False,
        csv_accounts: Sequence[Mapping[str, str]] | None = None,
    ) -> LoadTestSnapshot:
        """Spawn an isolated load worker process for `slug` and return its initial snapshot."""
        with self._lock:
            existing = self._runs.get(slug)
        if existing is not None:
            self.abort(slug)

        eff_cpu_cap = (
            cpu_cap_pct
            if cpu_cap_pct is not None
            else (
                round(float(project.resources.cpus) * 100.0, 2)
                if project.resources.cpus is not None
                else None
            )
        )
        eff_ram_cap = (
            ram_cap_mb
            if ram_cap_mb is not None
            else (
                float(project.resources.memory_mb)
                if project.resources.memory_mb is not None
                else None
            )
        )

        payload: dict[str, Any] = {
            "domain": project.domain,
            "https_port": int(https_port),
            "connect_ip": "127.0.0.1",
            "ca_cert_path": str(ca_cert_path) if ca_cert_path is not None else None,
            "use_tls": bool(use_tls),
            "target_base_url": target_base_url,
            "http2": bool(use_tls and target_base_url is None),
            "timeout_s": 15.0,
            "config": config.model_dump(mode="json"),
            "flows": [flow.model_dump(mode="json") for flow in flows],
            "health_path": project.health_path or "/health",
            "secret_values": [str(v) for v in (secret_values or ()) if v],
            "secret_keys": [str(k) for k in (secret_keys or ()) if k],
            "csv_accounts": [dict(row) for row in (csv_accounts or ())],
            "snapshot_interval_s": max(0.1, float(snapshot_interval_s)),
        }

        owned_ca = (
            Path(ca_cert_path) if (cleanup_ca_cert and ca_cert_path is not None) else None
        )
        initial_snapshot = LoadTestSnapshot(state="running")

        standby: _StandbyWorker | None = None
        run_token: str | None = None
        if self._use_standby_daemon:
            with self._lock:
                candidate = self._idle_standby
                self._idle_standby = None
            if candidate is not None and candidate.process.is_alive():
                standby = candidate
            else:
                if candidate is not None:
                    self._close_standby_worker(candidate, force=True)
                standby = self._spawn_standby_worker()
            standby.abort_event.clear()
            self._drain_snapshot_queue(standby.snapshot_queue)
            run_token = secrets.token_hex(8)
            process = standby.process
            snapshot_queue = standby.snapshot_queue
            abort_event = standby.abort_event
        else:
            snapshot_queue = self._ctx.Queue(maxsize=256)
            abort_event = self._ctx.Event()
            process = self._ctx.Process(
                target=run_load_worker_process,
                args=(payload, snapshot_queue, abort_event),
                daemon=True,
                name=f"localprod-load-{slug}",
            )

        handle = _RunHandle(
            slug=slug,
            process=process,
            snapshot_queue=snapshot_queue,
            abort_event=abort_event,
            cpu_cap_pct=eff_cpu_cap,
            ram_cap_mb=eff_ram_cap,
            telemetry_fn=telemetry_fn,
            proxy_log_fn=proxy_log_fn,
            on_complete=on_complete,
            secret_values=tuple(str(v) for v in (secret_values or ()) if v),
            secret_keys=tuple(str(k) for k in (secret_keys or ()) if k),
            temp_ca_path=owned_ca,
            run_token=run_token,
            standby_worker=standby,
            soak_warmup_s=float(config.soak_warmup_s),
            start_monotonic=time.monotonic(),
        )
        if telemetry_fn is not None:
            handle.telemetry_thread = threading.Thread(
                target=self._run_telemetry_poller,
                args=(handle,),
                name=f"localprod-load-telemetry-{slug}",
                daemon=True,
            )
        handle.consumer_thread = threading.Thread(
            target=self._consume_queue,
            args=(handle,),
            name=f"localprod-load-consumer-{slug}",
            daemon=True,
        )

        with self._lock:
            self._runs[slug] = handle
            self._snapshots[slug] = initial_snapshot
            self._last_results[slug] = {
                "slug": slug,
                "snapshot": initial_snapshot.model_dump(mode="json"),
                "per_persona": {},
                "total_requests": 0,
                "gateway_502_504_pct": 0.0,
                "gateway_502_504_count": 0,
                "proxy_502_504_logs": [],
                "breakpoint_tripped": False,
                "breakpoint_reason": "",
                "auto_stopped": False,
                "auto_stop_reason": "",
                "rss_slope_mb_per_min": 0.0,
                "rss_r_squared": 0.0,
                "rss_eta_oom_s": None,
                "memory_leak_suspected": False,
            }

        if handle.telemetry_thread is not None:
            handle.telemetry_thread.start()
        if standby is not None:
            standby.job_queue.put((run_token, payload))
        else:
            process.start()
        handle.consumer_thread.start()
        return initial_snapshot.model_copy(deep=True)

    def get_snapshot(self, slug: str) -> LoadTestSnapshot:
        """Return the latest `LoadTestSnapshot` for `slug` (or `state='idle'`)."""
        with self._lock:
            snap = self._snapshots.get(slug)
            if snap is None:
                return LoadTestSnapshot(state="idle")
            return snap.model_copy(deep=True)

    def abort(self, slug: str) -> LoadTestSnapshot:
        """Immediately halt an active load worker for `slug`, enforcing `state='aborted'`."""
        with self._lock:
            handle = self._runs.get(slug)
            if handle is not None:
                handle.aborted_by_manager = True

        if handle is not None:
            handle.stop_telemetry.set()
            with contextlib.suppress(Exception):
                handle.abort_event.set()

            if handle.standby_worker is not None:
                # Cooperative abort keeps the warm standby worker alive across runs.
                if handle.consumer_thread is not None:
                    handle.consumer_thread.join(timeout=2.0)
                if handle.consumer_thread is not None and handle.consumer_thread.is_alive():
                    handle.discard_standby = True
                    handle.stop_consumer.set()
                    if handle.process.is_alive():
                        with contextlib.suppress(Exception):
                            handle.process.terminate()
                        with contextlib.suppress(Exception):
                            handle.process.join(timeout=1.0)
                        if handle.process.is_alive() and hasattr(handle.process, "kill"):
                            with contextlib.suppress(Exception):
                                handle.process.kill()
                            with contextlib.suppress(Exception):
                                handle.process.join(timeout=0.5)
                    handle.consumer_thread.join(timeout=1.5)
            else:
                with contextlib.suppress(Exception):
                    handle.process.join(timeout=2.0)

                if handle.process.is_alive():
                    with contextlib.suppress(Exception):
                        handle.process.terminate()
                    with contextlib.suppress(Exception):
                        handle.process.join(timeout=1.0)
                    if handle.process.is_alive() and hasattr(handle.process, "kill"):
                        with contextlib.suppress(Exception):
                            handle.process.kill()
                        with contextlib.suppress(Exception):
                            handle.process.join(timeout=0.5)

                handle.stop_consumer.set()
                if handle.consumer_thread is not None:
                    handle.consumer_thread.join(timeout=1.5)
            self._cleanup_temp_ca(handle)

        with self._lock:
            current = self._snapshots.get(slug) or LoadTestSnapshot(state="aborted")
            aborted_snap = current.model_copy(update={"state": "aborted", "active_vus": 0})
            self._snapshots[slug] = aborted_snap
            if slug in self._last_results:
                self._last_results[slug]["snapshot"] = aborted_snap.model_dump(mode="json")
            if self._runs.get(slug) is handle:
                self._runs.pop(slug, None)
            return aborted_snap.model_copy(deep=True)

    def get_last_result(self, slug: str) -> dict[str, Any] | None:
        """Return full summary dict (per-persona and breakpoint metadata) for `slug`."""
        with self._lock:
            result = self._last_results.get(slug)
            return copy.deepcopy(result) if result is not None else None

    def wait_for_completion(self, slug: str, *, timeout_s: float = 30.0) -> LoadTestSnapshot:
        """Wait until the active worker for `slug` reaches a terminal state or `timeout_s` ends."""
        deadline = time.monotonic() + max(0.1, float(timeout_s))
        while time.monotonic() < deadline:
            snap = self.get_snapshot(slug)
            with self._lock:
                active = self._runs.get(slug)
            if snap.state in {"completed", "aborted", "idle"} and active is None:
                return snap
            time.sleep(0.05)
        return self.get_snapshot(slug)


__all__ = [
    "LoadTestManager",
    "MAX_FAILURE_SAMPLES",
    "MAX_SERIES_POINTS",
]
