"""FastAPI routes for Docker stack lifecycle, service actions, SSE logs, and live resource caps."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import Field

from localprod.api.security import require_auth
from localprod.config.caddy import render_caddyfile
from localprod.config.paths import validate_slug
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import detect_lan_ip
from localprod.models import LocalProdModel, ProjectConfig, ServiceState

router = APIRouter(prefix="/api/projects", tags=["docker"])

ServiceActionName = Literal["start", "stop", "restart", "sigkill", "reload"]


class StackUpRequest(LocalProdModel):
    """Request payload for starting a project's Docker Compose stack."""

    stop_current: bool = Field(
        default=False,
        description="Stop any currently active project stack claiming ports 80/443 first.",
    )
    build: bool = Field(
        default=True,
        description="Build or rebuild Managed Mode container images before starting.",
    )


class StackLifecycleResponse(LocalProdModel):
    """Response payload returned after stack `up` or `stop` lifecycle operations."""

    slug: str
    compose_project: str
    services: list[ServiceState]


class ServiceActionRequest(LocalProdModel):
    """Request payload for executing a single-service lifecycle or reload operation."""

    action: ServiceActionName
    grace_period_s: int = Field(
        default=10,
        ge=0,
        le=300,
        description="SIGTERM drain timeout in seconds for stop/restart actions.",
    )


class ServiceActionResponse(LocalProdModel):
    """Response payload returned after a single-service lifecycle operation."""

    slug: str
    action: ServiceActionName
    service: ServiceState | None = None
    services: list[ServiceState]
    logs: list[str]


class ServiceLogsResponse(LocalProdModel):
    """Snapshot response containing recent redacted log lines for a service."""

    slug: str
    service: str
    lines: list[str]


class ResourceUpdateRequest(LocalProdModel):
    """Request payload for live cgroup resource updates (`docker update`)."""

    cpus: float | None = Field(default=None, gt=0.0, description="CPU core cap (vCPUs).")
    memory_mb: int | None = Field(default=None, gt=0, description="RAM cap in MiB.")
    swap_lock: bool = Field(
        default=True,
        description="When true, pairs `--memory-swap` equal to `--memory`.",
    )


def _get_store(request: Request) -> ProjectStore:
    """Resolve the active `ProjectStore` attached to FastAPI application state."""
    store: ProjectStore | None = getattr(request.app.state, "project_store", None)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ProjectStore is not initialized",
        )
    return store


def _get_docker_manager(request: Request) -> DockerManager:
    """Resolve the active `DockerManager` attached to FastAPI application state."""
    manager: DockerManager | None = getattr(request.app.state, "docker_manager", None)
    if manager is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="DockerManager is not initialized",
        )
    return manager


def _load_project_or_http_error(store: ProjectStore, raw_slug: str) -> tuple[str, ProjectConfig]:
    """Validate `raw_slug` and load its masked `ProjectConfig`, mapping errors to HTTP codes."""
    try:
        valid_slug = validate_slug(raw_slug)
        project = store.get_project(valid_slug, mask_secrets=True)
        return valid_slug, project
    except (KeyError, FileNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


def _find_matching_service_state(
    states: list[ServiceState],
    requested_service: str,
) -> ServiceState | None:
    """Locate the matching `ServiceState` row for a UI or Compose service identifier."""
    norm = requested_service.strip().lower()
    for item in states:
        if item.id == norm:
            return item
        if norm == "caddy" and item.role == "proxy":
            return item
        if norm in {"postgres", "redis"} and item.role == "db":
            return item
    return None


@router.get("/{slug}/services", response_model=list[ServiceState])
async def get_project_services(slug: str, request: Request) -> list[ServiceState]:
    """Return live service lifecycle states and cgroup telemetry for `slug`."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    _, project = _load_project_or_http_error(store, slug)
    return await run_in_threadpool(manager.get_service_states, project)


@router.post(
    "/{slug}/stack/up",
    response_model=StackLifecycleResponse,
    dependencies=[Depends(require_auth)],
)
async def start_project_stack(
    slug: str,
    request: Request,
    payload: Annotated[StackUpRequest | None, Body()] = None,
) -> StackLifecycleResponse | JSONResponse:
    """Launch a project's Compose stack, enforcing single-active-stack and workspace trust."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    req = payload if payload is not None else StackUpRequest()

    if (
        project.mode == "managed"
        and not project.workspace_trusted
        and (project.pre_start_cmd.strip() or project.start_cmd.strip())
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Workspace trust approval is required before starting this project.",
        )

    def _start() -> StackLifecycleResponse | JSONResponse:
        guard = manager.switch_active_stack(valid_slug, stop_current=req.stop_current)
        if guard.get("conflict"):
            return JSONResponse(status_code=status.HTTP_409_CONFLICT, content=guard)

        services = manager.up(project, build=req.build)
        store.set_active_project(valid_slug)
        return StackLifecycleResponse(
            slug=valid_slug,
            compose_project=manager.compose_project_name(valid_slug),
            services=services,
        )

    try:
        return await run_in_threadpool(_start)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DockerError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post(
    "/{slug}/stack/stop",
    response_model=StackLifecycleResponse,
    dependencies=[Depends(require_auth)],
)
async def stop_project_stack(slug: str, request: Request) -> StackLifecycleResponse:
    """Stop all running containers for `slug`."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    cp_name = manager.compose_project_name(valid_slug)

    def _stop() -> StackLifecycleResponse:
        _, runtime_dir = manager.resolve_runtime_dir(project)
        manager.stop(cp_name, runtime_dir=runtime_dir)
        services = manager.get_service_states(project, compose_project=cp_name)
        return StackLifecycleResponse(
            slug=valid_slug,
            compose_project=cp_name,
            services=services,
        )

    try:
        return await run_in_threadpool(_stop)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DockerError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post(
    "/{slug}/services/{service}/action",
    response_model=ServiceActionResponse,
    dependencies=[Depends(require_auth)],
)
async def execute_service_action(
    slug: str,
    service: str,
    request: Request,
    payload: Annotated[ServiceActionRequest, Body(...)],
) -> ServiceActionResponse:
    """Execute `start`, `stop`, `restart` (`SIGTERM`), `sigkill`, or Caddy `reload`."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    norm_service = service.strip().lower()

    if (
        project.mode == "attach"
        and norm_service == "app"
        and payload.action in {"start", "stop", "restart", "sigkill"}
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="App container lifecycle actions are disabled in Attach Mode.",
        )

    if payload.action == "reload" and norm_service not in {"proxy", "caddy"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reload action is only supported on the Caddy proxy service.",
        )

    cp_name = manager.compose_project_name(valid_slug)

    def _run_action() -> ServiceActionResponse:
        _, runtime_dir = manager.resolve_runtime_dir(project)
        if payload.action == "start":
            manager.start_service(cp_name, service, runtime_dir=runtime_dir)
        elif payload.action == "stop":
            manager.stop_service(
                cp_name,
                service,
                runtime_dir=runtime_dir,
                grace_period_s=payload.grace_period_s,
            )
        elif payload.action == "restart":
            manager.restart(
                cp_name,
                service,
                runtime_dir=runtime_dir,
                signal="SIGTERM",
                grace_period_s=payload.grace_period_s,
            )
        elif payload.action == "sigkill":
            manager.restart(
                cp_name,
                service,
                runtime_dir=runtime_dir,
                signal="SIGKILL",
                grace_period_s=payload.grace_period_s,
            )
        elif payload.action == "reload":
            caddyfile_text = render_caddyfile(
                project,
                lan_ip=detect_lan_ip() if project.lan_access else None,
            )
            manager.reload_caddy(
                cp_name,
                runtime_dir=runtime_dir,
                caddyfile_content=caddyfile_text,
            )

        states = manager.get_service_states(project, compose_project=cp_name)
        logs = manager.get_logs(cp_name, service, tail=200, runtime_dir=runtime_dir)
        return ServiceActionResponse(
            slug=valid_slug,
            action=payload.action,
            service=_find_matching_service_state(states, service),
            services=states,
            logs=logs,
        )

    try:
        return await run_in_threadpool(_run_action)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DockerError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.get("/{slug}/services/{service}/logs", response_model=ServiceLogsResponse)
async def get_service_logs(
    slug: str,
    service: str,
    request: Request,
    tail: Annotated[int, Query(ge=1, le=5000)] = 200,
) -> ServiceLogsResponse:
    """Return a redacted snapshot of recent container log lines for `service`."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    cp_name = manager.compose_project_name(valid_slug)

    def _read_logs() -> ServiceLogsResponse:
        _, runtime_dir = manager.resolve_runtime_dir(project)
        lines = manager.get_logs(cp_name, service, tail=tail, runtime_dir=runtime_dir)
        return ServiceLogsResponse(slug=valid_slug, service=service, lines=lines)

    try:
        return await run_in_threadpool(_read_logs)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/{slug}/services/{service}/logs/stream")
async def stream_service_logs(
    slug: str,
    service: str,
    request: Request,
    tail: Annotated[int, Query(ge=1, le=5000)] = 200,
) -> StreamingResponse:
    """Stream live container log lines formatted as Server-Sent Events (`text/event-stream`)."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    cp_name = manager.compose_project_name(valid_slug)

    try:
        # Validate service identifier eagerly before starting the SSE response stream.
        manager._resolve_compose_service(service, profiles=project.profiles)
        _, runtime_dir = manager.resolve_runtime_dir(project)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    async def _event_generator() -> AsyncIterator[str]:
        async for line in manager.stream_logs(
            cp_name,
            service,
            tail=tail,
            runtime_dir=runtime_dir,
        ):
            if await request.is_disconnected():
                break
            clean = line.replace("\r", "")
            for subline in clean.split("\n"):
                yield f"data: {subline}\n"
            yield "\n"

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@router.put(
    "/{slug}/services/{service}/resources",
    dependencies=[Depends(require_auth)],
)
async def update_service_resources(
    slug: str,
    service: str,
    request: Request,
    payload: Annotated[ResourceUpdateRequest, Body(...)],
) -> dict[str, Any]:
    """Update live container cgroup limits via paired `docker update` and persist to config."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)

    if project.mode == "attach":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Container cgroup resource updates are disabled in Attach Mode.",
        )

    cp_name = manager.compose_project_name(valid_slug)

    def _update_resources() -> dict[str, Any]:
        result = manager.update_container_resources(
            cp_name,
            service,
            cpus=payload.cpus,
            memory_mb=payload.memory_mb,
            swap_lock=payload.swap_lock,
            project_slug=valid_slug,
        )
        refreshed_project = store.get_project(valid_slug, mask_secrets=True)
        states = manager.get_service_states(refreshed_project, compose_project=cp_name)
        return {
            **result,
            "slug": valid_slug,
            "project": refreshed_project.model_dump(mode="json"),
            "services": [item.model_dump(mode="json") for item in states],
        }

    try:
        return await run_in_threadpool(_update_resources)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DockerError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
