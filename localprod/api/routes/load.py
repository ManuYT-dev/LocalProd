"""FastAPI routes for Stage 2 multiprocess load testing, status polling, and hard abort."""

from __future__ import annotations

import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field

from localprod.api.routes.recorder import (
    _get_docker_manager,
    _get_store,
    _load_project_or_http_error,
    collect_project_secrets_for_scrubber,
    list_saved_flows,
)
from localprod.api.security import require_auth
from localprod.config.compose import DEFAULT_PKI_VOLUME
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.load.manager import LoadTestManager
from localprod.models import (
    FlowDefinition,
    FlowStep,
    LoadTestConfig,
    LoadTestSnapshot,
    LocalProdModel,
    ProjectConfig,
)

router = APIRouter(prefix="/api/projects", tags=["load"])


class LoadStartRequest(LoadTestConfig):
    """Request body for `POST /api/projects/{slug}/load/start`."""

    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    pki_volume: str = DEFAULT_PKI_VOLUME
    flows: list[FlowDefinition] | None = None
    snapshot_interval_s: float = Field(default=1.0, ge=0.1, le=30.0)


class LoadSnapshotResponse(LocalProdModel):
    """Response payload returned by load start, status, and abort endpoints."""

    slug: str
    load_snapshot: LoadTestSnapshot


def _get_load_manager(request: Request) -> LoadTestManager:
    """Resolve the active `LoadTestManager` attached to FastAPI application state."""
    manager: LoadTestManager | None = getattr(request.app.state, "load_manager", None)
    if manager is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="LoadTestManager is not initialized",
        )
    return manager


def _extract_scoped_root_ca(
    manager: DockerManager,
    compose_project: str,
    *,
    pki_volume: str = DEFAULT_PKI_VOLUME,
) -> Path | None:
    """Extract Caddy `root.crt` into a closed temp file owned by the load run."""
    try:
        pem_bytes = extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            runner=manager._runner,
        )
    except DockerError:
        return None

    with tempfile.NamedTemporaryFile(
        mode="wb",
        suffix=".crt",
        prefix="localprod-load-ca-",
        delete=False,
    ) as handle:
        handle.write(pem_bytes)
        return Path(handle.name)


def _build_container_telemetry_fn(
    manager: DockerManager,
    project: ProjectConfig,
    compose_project: str,
) -> Callable[[], tuple[float, float]]:
    """Build a rate-limited telemetry callback reading live app container CPU/RAM."""
    last_sample: list[float] = [0.0, 0.0, 0.0]

    def _poll() -> tuple[float, float]:
        now = time.monotonic()
        if now - last_sample[2] < 1.0:
            return last_sample[0], last_sample[1]
        last_sample[2] = now
        try:
            states = manager.get_service_states(project, compose_project=compose_project)
        except Exception:
            return last_sample[0], last_sample[1]
        for svc in states:
            if svc.id == "app" or svc.role == "app":
                last_sample[0] = float(svc.cpu_pct)
                last_sample[1] = float(svc.ram_mb)
                break
        return last_sample[0], last_sample[1]

    return _poll


def _build_proxy_log_fn(
    manager: DockerManager,
    compose_project: str,
) -> Callable[[], list[str]]:
    """Build a callback reading recent proxy log lines for 502/504 failure correlation."""

    def _read_logs() -> list[str]:
        return manager.get_logs(compose_project, "proxy", tail=100)

    return _read_logs


def _build_fallback_health_flow(project: ProjectConfig) -> FlowDefinition:
    """Create a minimal single-step flow targeting `project.health_path`."""
    raw_path = (project.health_path or "/health").strip() or "/health"
    safe_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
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


@router.post(
    "/{slug}/load/start",
    response_model=LoadSnapshotResponse,
    dependencies=[Depends(require_auth)],
)
async def start_project_load_test(
    slug: str,
    request: Request,
    payload: Annotated[LoadStartRequest | None, Body()] = None,
) -> LoadSnapshotResponse:
    """Start an isolated multiprocess Stage 2 Traffic Mix or Auto-Breakpoint load test."""
    store = _get_store(request)
    docker_manager = _get_docker_manager(request)
    load_manager = _get_load_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    opts = payload if payload is not None else LoadStartRequest()

    config = LoadTestConfig(
        mode=opts.mode,
        ramp_up_s=opts.ramp_up_s,
        duration_s=opts.duration_s,
        step_users=opts.step_users,
        step_interval_s=opts.step_interval_s,
        p95_threshold_ms=opts.p95_threshold_ms,
        error_rate_threshold_pct=opts.error_rate_threshold_pct,
        soak_warmup_s=opts.soak_warmup_s,
        personas=opts.personas,
    )

    flows = list(opts.flows) if opts.flows else list_saved_flows(store, valid_slug)
    if not flows:
        flows = [_build_fallback_health_flow(project)]

    secret_keys, secret_values = collect_project_secrets_for_scrubber(store, valid_slug)

    target_base_url: str | None = getattr(request.app.state, "load_target_base_url", None)
    use_tls: bool = bool(
        getattr(request.app.state, "load_use_tls", target_base_url is None)
    )
    telemetry_fn = getattr(request.app.state, "load_telemetry_fn", None)

    compose_project = docker_manager.resolve_compose_project(valid_slug)

    def _launch() -> LoadTestSnapshot:
        ca_cert_path: Path | None = None
        cleanup_ca = False
        if use_tls and target_base_url is None:
            ca_cert_path = _extract_scoped_root_ca(
                docker_manager,
                compose_project,
                pki_volume=opts.pki_volume,
            )
            cleanup_ca = ca_cert_path is not None

        eff_telemetry = telemetry_fn
        if eff_telemetry is None and target_base_url is None:
            eff_telemetry = _build_container_telemetry_fn(
                docker_manager,
                project,
                compose_project,
            )

        eff_proxy_log_fn = None if target_base_url is not None else _build_proxy_log_fn(
            docker_manager,
            compose_project,
        )
        history_store = getattr(request.app.state, "history_store", None)

        def _persist_load_history(
            run_slug: str,
            final_snap: LoadTestSnapshot,
            final_result: dict[str, object],
        ) -> None:
            if history_store is None:
                return
            bp_tripped = bool(final_result.get("breakpoint_tripped", False))
            label = (
                f"Load Breakpoint ({project.workers} workers)"
                if opts.mode == "breakpoint"
                else f"Load Mix ({project.workers} workers)"
            )
            summary = (
                f"{final_snap.state}: {final_snap.rps:.1f} RPS, "
                f"p95 {final_snap.p95_ms:.1f} ms, err {final_snap.error_rate_pct:.2f}%"
            )
            if bp_tripped and final_result.get("breakpoint_reason"):
                summary = f"{summary} ({final_result['breakpoint_reason']})"
            history_store.save_entry(
                run_slug,
                kind="load",
                label=label,
                summary=summary,
                metrics={
                    "rps": final_snap.rps,
                    "p50_ms": final_snap.p50_ms,
                    "p95_ms": final_snap.p95_ms,
                    "p99_ms": final_snap.p99_ms,
                    "error_rate_pct": final_snap.error_rate_pct,
                    "active_vus": final_snap.active_vus,
                    "workers": project.workers,
                    "rss_slope_mb_per_min": final_snap.rss_slope_mb_per_min,
                    "rss_r_squared": final_snap.rss_r_squared,
                },
            )

        return load_manager.start(
            valid_slug,
            project,
            config,
            flows,
            https_port=opts.https_port,
            ca_cert_path=ca_cert_path,
            secret_values=secret_values,
            secret_keys=secret_keys,
            telemetry_fn=eff_telemetry,
            proxy_log_fn=eff_proxy_log_fn,
            on_complete=_persist_load_history if history_store is not None else None,
            target_base_url=target_base_url,
            use_tls=use_tls,
            snapshot_interval_s=opts.snapshot_interval_s,
            cleanup_ca_cert=cleanup_ca,
        )

    snapshot = await run_in_threadpool(_launch)
    return LoadSnapshotResponse(slug=valid_slug, load_snapshot=snapshot)


@router.get("/{slug}/load/status", response_model=LoadSnapshotResponse)
async def get_project_load_status(slug: str, request: Request) -> LoadSnapshotResponse:
    """Return the latest live or completed Stage 2 load test snapshot for `slug`."""
    store = _get_store(request)
    load_manager = _get_load_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    snapshot = load_manager.get_snapshot(valid_slug)
    return LoadSnapshotResponse(slug=valid_slug, load_snapshot=snapshot)


@router.post(
    "/{slug}/load/abort",
    response_model=LoadSnapshotResponse,
    dependencies=[Depends(require_auth)],
)
async def abort_project_load_test(slug: str, request: Request) -> LoadSnapshotResponse:
    """Trigger the immediate hard Abort kill-switch for `slug`'s active load worker."""
    store = _get_store(request)
    load_manager = _get_load_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    snapshot = await run_in_threadpool(load_manager.abort, valid_slug)
    return LoadSnapshotResponse(slug=valid_slug, load_snapshot=snapshot)


__all__ = [
    "LoadSnapshotResponse",
    "LoadStartRequest",
    "router",
]
