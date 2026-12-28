"""FastAPI routes for Celery/RQ worker inspection and Mailpit REST/Chaos controls."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field, field_validator

from localprod.api.security import require_auth
from localprod.config.paths import validate_slug
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.docker.profiles import (
    DEFAULT_MAILPIT_WEB_URL,
    DEFAULT_REDIS_BROKER_URL,
    MailpitClient,
    MailpitError,
    WorkerInspector,
    _chaos_payload_is_enabled,
    resolve_mailpit_web_url,
    validate_chaos_code,
    validate_chaos_probability,
)
from localprod.models import LocalProdModel, ProjectConfig

router = APIRouter(prefix="/api/projects", tags=["profiles"])


class WorkerInspectResponse(LocalProdModel):
    """Structured response from inspecting active Celery or RQ worker tasks."""

    slug: str
    kind: Literal["celery", "rq", "unknown"]
    active_tasks: list[dict[str, Any]] = Field(default_factory=list)
    raw_summary: str
    recommendations: dict[str, Any] = Field(default_factory=dict)


class MailpitMessagesResponse(LocalProdModel):
    """Response payload listing Mailpit inbox messages for a project."""

    slug: str
    total: int = 0
    count: int = 0
    messages: list[dict[str, Any]] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)


class MailpitDeleteResponse(LocalProdModel):
    """Response payload returned after clearing all Mailpit inbox messages."""

    slug: str
    cleared: bool = True


class MailpitChaosRequest(LocalProdModel):
    """Request payload for dynamically toggling Mailpit SMTP Chaos via `PUT /api/v1/chaos`."""

    enabled: bool
    sender_code: int = 451
    sender_probability: int = 100
    recipient_code: int = 0
    recipient_probability: int = 0
    auth_code: int = 0
    auth_probability: int = 0

    @field_validator("sender_code", "recipient_code", "auth_code", mode="before")
    @classmethod
    def _validate_error_code(cls, value: Any) -> int:
        return validate_chaos_code(value, label="error_code")

    @field_validator(
        "sender_probability",
        "recipient_probability",
        "auth_probability",
        mode="before",
    )
    @classmethod
    def _validate_probability(cls, value: Any) -> int:
        return validate_chaos_probability(value, label="probability")


class MailpitChaosResponse(LocalProdModel):
    """Response payload containing Mailpit's dynamic SMTP Chaos state."""

    slug: str
    chaos_enabled: bool
    config: dict[str, Any] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)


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


def _get_worker_inspector(request: Request) -> WorkerInspector:
    """Resolve an injected `WorkerInspector` or construct one bound to `DockerManager._runner`."""
    inspector: WorkerInspector | None = getattr(request.app.state, "worker_inspector", None)
    if inspector is not None:
        return inspector
    manager = _get_docker_manager(request)
    return WorkerInspector(command_runner=manager._runner)


@contextmanager
def _mailpit_client_ctx(request: Request, compose_project: str) -> Iterator[MailpitClient]:
    """Yield an injected `MailpitClient` or a temporary client targeting the mapped web port."""
    injected: MailpitClient | None = getattr(request.app.state, "mailpit_client", None)
    if injected is not None:
        yield injected
        return
    manager = _get_docker_manager(request)
    resolved_url = (
        resolve_mailpit_web_url(compose_project, command_runner=manager._runner)
        or DEFAULT_MAILPIT_WEB_URL
    )
    with MailpitClient(base_url=resolved_url) as client:
        yield client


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


@router.get("/{slug}/worker/inspect", response_model=WorkerInspectResponse)
async def inspect_worker_active(
    slug: str,
    request: Request,
    kind: Annotated[Literal["auto", "celery", "rq"], Query()] = "auto",
    celery_app: Annotated[str | None, Query()] = None,
    redis_url: Annotated[str, Query()] = DEFAULT_REDIS_BROKER_URL,
) -> WorkerInspectResponse:
    """Inspect active Celery or RQ tasks in the project's running `worker` container."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    inspector = _get_worker_inspector(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    cp_name = manager.resolve_compose_project(valid_slug)

    try:
        result = await run_in_threadpool(
            inspector.inspect_active,
            cp_name,
            kind=kind,
            celery_app=celery_app,
            redis_url=redis_url,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    return WorkerInspectResponse(
        slug=valid_slug,
        kind=result["kind"],
        active_tasks=result["active_tasks"],
        raw_summary=result["raw_summary"],
        recommendations=result["recommendations"],
    )


@router.get("/{slug}/mailpit/messages", response_model=MailpitMessagesResponse)
async def list_mailpit_messages(
    slug: str,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> MailpitMessagesResponse:
    """Return messages captured by the project's Mailpit SMTP sink."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _fetch_messages() -> dict[str, Any]:
        with _mailpit_client_ctx(request, cp_name) as client:
            return client.list_messages(limit=limit)

    try:
        data = await run_in_threadpool(_fetch_messages)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except MailpitError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    raw_messages = data.get("messages")
    messages = list(raw_messages) if isinstance(raw_messages, list) else []
    total = int(data.get("total", len(messages)) or 0)
    count = int(data.get("count", len(messages)) or 0)
    return MailpitMessagesResponse(
        slug=valid_slug,
        total=total,
        count=count,
        messages=messages,
        raw=data,
    )


@router.delete(
    "/{slug}/mailpit/messages",
    response_model=MailpitDeleteResponse,
    dependencies=[Depends(require_auth)],
)
async def clear_mailpit_messages(slug: str, request: Request) -> MailpitDeleteResponse:
    """Clear all captured messages from the project's Mailpit inbox."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _clear_messages() -> None:
        with _mailpit_client_ctx(request, cp_name) as client:
            client.delete_all_messages()

    try:
        await run_in_threadpool(_clear_messages)
    except MailpitError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return MailpitDeleteResponse(slug=valid_slug, cleared=True)


@router.get("/{slug}/mailpit/chaos", response_model=MailpitChaosResponse)
async def get_mailpit_chaos(slug: str, request: Request) -> MailpitChaosResponse:
    """Return Mailpit's current dynamic SMTP Chaos configuration."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _get_chaos() -> dict[str, Any]:
        with _mailpit_client_ctx(request, cp_name) as client:
            return client.get_chaos()

    try:
        config = await run_in_threadpool(_get_chaos)
    except MailpitError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return MailpitChaosResponse(
        slug=valid_slug,
        chaos_enabled=_chaos_payload_is_enabled(config),
        config=config,
    )


@router.put(
    "/{slug}/mailpit/chaos",
    response_model=MailpitChaosResponse,
    dependencies=[Depends(require_auth)],
)
async def update_mailpit_chaos(
    slug: str,
    request: Request,
    payload: Annotated[MailpitChaosRequest, Body(...)],
) -> MailpitChaosResponse:
    """Dynamically toggle Mailpit SMTP Chaos via `PUT /api/v1/chaos` without container restart."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _set_chaos() -> dict[str, Any]:
        with _mailpit_client_ctx(request, cp_name) as client:
            return client.set_chaos(
                enabled=payload.enabled,
                sender_code=payload.sender_code,
                sender_probability=payload.sender_probability,
                recipient_code=payload.recipient_code,
                recipient_probability=payload.recipient_probability,
                auth_code=payload.auth_code,
                auth_probability=payload.auth_probability,
            )

    try:
        config = await run_in_threadpool(_set_chaos)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except MailpitError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    stamp = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    log_line = (
        f"{stamp} [WARN] PUT /api/v1/chaos -> SMTP fault injection ENABLED (no container restart)."
        if payload.enabled
        else f"{stamp} [INFO] PUT /api/v1/chaos -> SMTP fault injection DISABLED (0% errors)."
    )
    return MailpitChaosResponse(
        slug=valid_slug,
        chaos_enabled=_chaos_payload_is_enabled(config) if config else payload.enabled,
        config=config,
        logs=[log_line],
    )
