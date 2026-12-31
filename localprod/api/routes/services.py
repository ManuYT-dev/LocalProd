"""FastAPI routes for safe Postgres/media snapshots, restore, reset, and Toxiproxy throttling."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field

from localprod.api.routes.recorder import collect_project_secrets_for_scrubber
from localprod.api.security import require_auth
from localprod.config.caddy import render_caddyfile
from localprod.config.compose import write_runtime_configs
from localprod.config.paths import validate_slug
from localprod.config.store import ENV_SECRETS_FILENAME, ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.db_ops import DbAndMediaOps, validate_snapshot_name
from localprod.docker.pg_stats import collect_pg_stat_summary, reset_pg_stat_statements
from localprod.docker.ssl_ca import detect_lan_ip
from localprod.docker.toxiproxy import (
    DEFAULT_PROXY_LISTEN,
    DEFAULT_PROXY_NAME,
    THROTTLING_PROFILES,
    ToxiproxyClient,
    ToxiproxyError,
    resolve_toxiproxy_admin_url,
)
from localprod.models import LocalProdModel, PgStatSummary, ProjectConfig, ServiceState

router = APIRouter(prefix="/api/projects", tags=["services"])


class SnapshotMeta(LocalProdModel):
    """Metadata descriptor for a stored Postgres `.dump` or media `.media.tar` snapshot."""

    name: str
    kind: Literal["postgres", "media"]
    filename: str
    size_bytes: int = Field(ge=0)
    created_at: str


class SnapshotListResponse(LocalProdModel):
    """Response payload listing all snapshots saved for a project."""

    slug: str
    snapshots: list[SnapshotMeta]


class DbSnapshotRequest(LocalProdModel):
    """Request body for creating a Postgres (`pg_dump -Fc`) and optional `/media/` snapshot."""

    name: str | None = Field(
        default=None,
        description="Optional snapshot name; defaults to a UTC timestamp label when omitted.",
    )
    include_media: bool = Field(
        default=False,
        description="When true, also archives the app container's media directory.",
    )
    db_name: str | None = Field(
        default=None,
        description="Optional Postgres database override (defaults to project Compose DB name).",
    )
    db_user: str = Field(
        default="localprod",
        description="Postgres user inside the container.",
    )
    media_path: str = Field(
        default="/srv/media",
        description="Media directory path inside the app container.",
    )


class DbSnapshotResponse(LocalProdModel):
    """Response payload returned after creating a DB (and optional media) snapshot."""

    slug: str
    name: str
    dump_file: str
    media_file: str | None = None
    snapshots: list[SnapshotMeta]
    services: list[ServiceState] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)


class DbRestoreRequest(LocalProdModel):
    """Request body for restoring a Postgres snapshot (and optional `/media/` archive)."""

    name: str | None = Field(
        default=None,
        description="Snapshot name to restore; defaults to the newest Postgres snapshot if None.",
    )
    include_media: bool = Field(
        default=False,
        description="When true, also restores the matching `<name>.media.tar` archive.",
    )
    db_name: str | None = Field(default=None)
    db_user: str = Field(default="localprod")
    media_path: str = Field(default="/srv/media")


class DbRestoreResponse(LocalProdModel):
    """Response payload returned after `pg_terminate_backend` + `pg_restore`."""

    slug: str
    name: str
    restored: bool = True
    include_media: bool = False
    services: list[ServiceState] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)


class DbResetRequest(LocalProdModel):
    """Request body for destructive DB (and optional media) reset requiring confirmation."""

    confirmed: bool = Field(
        default=False,
        description="Must be explicitly true to execute destructive schema/media reset.",
    )
    include_media: bool = Field(default=False)
    db_name: str | None = Field(default=None)
    db_user: str = Field(default="localprod")
    media_path: str = Field(default="/srv/media")


class DbResetResponse(LocalProdModel):
    """Response payload returned after confirmed DB/media reset."""

    slug: str
    reset: bool = True
    include_media: bool = False
    services: list[ServiceState] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)


class PgStatsResponse(LocalProdModel):
    """Response payload returned by `GET /api/projects/{slug}/db/pg-stats`."""

    slug: str
    pg_stats: PgStatSummary


class PgStatsResetRequest(LocalProdModel):
    """Optional request body for resetting Postgres `pg_stat_statements` counters."""

    db_name: str | None = Field(default=None)
    db_user: str = Field(default="localprod")


class PgStatsResetResponse(LocalProdModel):
    """Response payload returned by `POST /api/projects/{slug}/db/pg-stats/reset`."""

    slug: str
    reset: bool = True
    pg_stats: PgStatSummary


class ProxyThrottlingRequest(LocalProdModel):
    """Request body for switching Toxiproxy network throttling (`off` / `4g` / `3g`)."""

    mode: Literal["off", "4g", "3g"]


class ProxyThrottlingResponse(LocalProdModel):
    """Response payload returned after updating throttling config, Toxiproxy, and Caddy."""

    slug: str
    throttling_mode: Literal["off", "4g", "3g"]
    profile: dict[str, Any]
    toxiproxy_applied: bool = False
    reloaded: bool = False
    caddyfile: str
    services: list[ServiceState] = Field(default_factory=list)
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


def _get_db_ops(request: Request) -> DbAndMediaOps:
    """Resolve the active `DbAndMediaOps` attached to FastAPI application state."""
    ops: DbAndMediaOps | None = getattr(request.app.state, "db_ops", None)
    if ops is None:
        store = _get_store(request)
        manager = _get_docker_manager(request)
        return DbAndMediaOps(
            localprod_home=store.localprod_home,
            command_runner=manager._runner,
        )
    return ops


def _get_optional_toxiproxy_client(request: Request) -> ToxiproxyClient | None:
    """Return an injected `ToxiproxyClient` from FastAPI state when present (e.g. unit tests)."""
    client: ToxiproxyClient | None = getattr(request.app.state, "toxiproxy_client", None)
    return client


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


def _default_snapshot_name() -> str:
    """Generate a deterministic UTC timestamp snapshot identifier."""
    return datetime.now(tz=UTC).strftime("snap-%Y%m%d-%H%M%S")


def _default_db_name(slug: str, override: str | None) -> str:
    """Resolve the Postgres database name for `slug` matching `compose.py`."""
    if override is not None and override.strip():
        return override.strip()
    return slug.replace("-", "_")


@router.get("/{slug}/db/snapshots", response_model=SnapshotListResponse)
async def list_db_snapshots(slug: str, request: Request) -> SnapshotListResponse:
    """List saved Postgres and media snapshots for `slug`."""
    store = _get_store(request)
    db_ops = _get_db_ops(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)

    items = [SnapshotMeta(**row) for row in db_ops.list_snapshots(valid_slug)]
    return SnapshotListResponse(slug=valid_slug, snapshots=items)


@router.post(
    "/{slug}/db/snapshot",
    response_model=DbSnapshotResponse,
    dependencies=[Depends(require_auth)],
)
async def create_db_snapshot(
    slug: str,
    request: Request,
    payload: Annotated[DbSnapshotRequest | None, Body()] = None,
) -> DbSnapshotResponse:
    """Create a safe `pg_dump -Fc` snapshot (plus optional `/media/` tar archive)."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    db_ops = _get_db_ops(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    req = payload if payload is not None else DbSnapshotRequest()

    snap_name = req.name if req.name is not None else _default_snapshot_name()
    db_name = _default_db_name(valid_slug, req.db_name)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _snapshot() -> DbSnapshotResponse:
        try:
            valid_name = validate_snapshot_name(snap_name)
            dump_path = db_ops.snapshot_postgres(
                cp_name,
                valid_name,
                db_name=db_name,
                db_user=req.db_user,
                slug=valid_slug,
            )
            media_file: str | None = None
            if req.include_media:
                media_path = db_ops.snapshot_media(
                    cp_name,
                    valid_name,
                    media_path=req.media_path,
                    slug=valid_slug,
                )
                media_file = media_path.name
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except DockerError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        snapshots = [SnapshotMeta(**row) for row in db_ops.list_snapshots(valid_slug)]
        services = manager.get_service_states(project, compose_project=cp_name)
        stamp = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        log_lines = [f"{stamp} [INFO] pg_dump -Fc snapshot saved cleanly ({dump_path.name})."]
        if media_file is not None:
            log_lines.append(f"{stamp} [INFO] Media archive saved cleanly ({media_file}).")

        return DbSnapshotResponse(
            slug=valid_slug,
            name=valid_name,
            dump_file=dump_path.name,
            media_file=media_file,
            snapshots=snapshots,
            services=services,
            logs=log_lines,
        )

    return await run_in_threadpool(_snapshot)


@router.post(
    "/{slug}/db/restore",
    response_model=DbRestoreResponse,
    dependencies=[Depends(require_auth)],
)
async def restore_db_snapshot(
    slug: str,
    request: Request,
    payload: Annotated[DbRestoreRequest | None, Body()] = None,
) -> DbRestoreResponse:
    """Run `pg_terminate_backend` + `pg_restore --clean --if-exists` (plus optional media)."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    db_ops = _get_db_ops(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    req = payload if payload is not None else DbRestoreRequest()

    target_name = req.name
    if target_name is None:
        pg_snaps = [
            item for item in db_ops.list_snapshots(valid_slug) if item.get("kind") == "postgres"
        ]
        if not pg_snaps:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No Postgres snapshots found for project {valid_slug!r}.",
            )
        target_name = str(pg_snaps[0]["name"])

    db_name = _default_db_name(valid_slug, req.db_name)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _restore() -> DbRestoreResponse:
        try:
            valid_name = validate_snapshot_name(target_name)
            db_ops.restore_postgres(
                cp_name,
                valid_name,
                db_name=db_name,
                db_user=req.db_user,
                slug=valid_slug,
            )
            if req.include_media:
                db_ops.restore_media(
                    cp_name,
                    valid_name,
                    media_path=req.media_path,
                    slug=valid_slug,
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except DockerError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        services = manager.get_service_states(project, compose_project=cp_name)
        stamp = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        log_lines = [
            f"{stamp} [INFO] pg_terminate_backend + pg_restore --clean --if-exists "
            f"completed ({valid_name}.dump)."
        ]
        if req.include_media:
            log_lines.append(f"{stamp} [INFO] Restored media archive ({valid_name}.media.tar).")

        return DbRestoreResponse(
            slug=valid_slug,
            name=valid_name,
            restored=True,
            include_media=req.include_media,
            services=services,
            logs=log_lines,
        )

    return await run_in_threadpool(_restore)


@router.post(
    "/{slug}/db/reset",
    response_model=DbResetResponse,
    dependencies=[Depends(require_auth)],
)
async def reset_db_and_media(
    slug: str,
    request: Request,
    payload: Annotated[DbResetRequest, Body(...)],
) -> DbResetResponse:
    """Wipe Postgres `public` schema (and optional `/media/`) strictly after confirmation."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    db_ops = _get_db_ops(request)
    valid_slug, project = _load_project_or_http_error(store, slug)

    if not payload.confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="DB reset requires explicit confirmation (confirmed=true).",
        )

    db_name = _default_db_name(valid_slug, payload.db_name)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _reset() -> DbResetResponse:
        try:
            db_ops.reset_postgres(
                cp_name,
                db_name=db_name,
                db_user=payload.db_user,
                confirmed=True,
            )
            if payload.include_media:
                db_ops.reset_media(
                    cp_name,
                    media_path=payload.media_path,
                    confirmed=True,
                )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except DockerError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        services = manager.get_service_states(project, compose_project=cp_name)
        stamp = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        log_lines = [
            f"{stamp} [WARN] Database reset executed; public schema recreated cleanly."
        ]
        if payload.include_media:
            log_lines.append(f"{stamp} [WARN] Media directory reset ({payload.media_path}).")

        return DbResetResponse(
            slug=valid_slug,
            reset=True,
            include_media=payload.include_media,
            services=services,
            logs=log_lines,
        )

    return await run_in_threadpool(_reset)


@router.get("/{slug}/db/pg-stats", response_model=PgStatsResponse)
async def get_db_pg_stats(
    slug: str,
    request: Request,
    db_name: str | None = None,
    db_user: str = "localprod",
    slow_query_ms: float = 50.0,
    n_plus_one_calls: int = 20,
    top_n: int = 25,
) -> PgStatsResponse:
    """Collect redacted Postgres `pg_stat_statements` slow-query and N+1 summary."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)

    resolved_db = _default_db_name(valid_slug, db_name)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _collect() -> PgStatsResponse:
        secret_keys, secret_values = collect_project_secrets_for_scrubber(store, valid_slug)
        try:
            summary = collect_pg_stat_summary(
                cp_name,
                db_name=resolved_db,
                db_user=db_user,
                secret_values=secret_values,
                secret_keys=secret_keys,
                slow_query_ms=slow_query_ms,
                n_plus_one_calls=n_plus_one_calls,
                top_n=top_n,
                command_runner=manager._runner,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except DockerError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        return PgStatsResponse(slug=valid_slug, pg_stats=summary)

    return await run_in_threadpool(_collect)


@router.post(
    "/{slug}/db/pg-stats/reset",
    response_model=PgStatsResetResponse,
    dependencies=[Depends(require_auth)],
)
async def reset_db_pg_stats(
    slug: str,
    request: Request,
    payload: Annotated[PgStatsResetRequest | None, Body()] = None,
) -> PgStatsResetResponse:
    """Reset Postgres `pg_stat_statements` counters inside the running DB container."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    req = payload if payload is not None else PgStatsResetRequest()

    resolved_db = _default_db_name(valid_slug, req.db_name)
    cp_name = manager.resolve_compose_project(valid_slug)

    def _reset_stats() -> PgStatsResetResponse:
        try:
            reset_pg_stat_statements(
                cp_name,
                db_name=resolved_db,
                db_user=req.db_user,
                command_runner=manager._runner,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except DockerError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        stamp = datetime.now(tz=UTC).isoformat().replace("+00:00", "Z")
        empty_summary = PgStatSummary(
            extension_enabled=True,
            slow_query_count=0,
            n_plus_one_count=0,
            queries=[],
            collected_at=stamp,
        )
        return PgStatsResetResponse(slug=valid_slug, reset=True, pg_stats=empty_summary)

    return await run_in_threadpool(_reset_stats)


@router.post(
    "/{slug}/proxy/throttling",
    response_model=ProxyThrottlingResponse,
    dependencies=[Depends(require_auth)],
)
async def set_proxy_throttling(
    slug: str,
    request: Request,
    payload: Annotated[ProxyThrottlingRequest, Body(...)],
) -> ProxyThrottlingResponse:
    """Persist `throttling_mode`, update Toxiproxy toxics, and hot-reload Caddy upstream."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)

    next_profiles = list(project.profiles)
    if payload.mode in ("4g", "3g") and "toxiproxy" not in next_profiles:
        next_profiles.append("toxiproxy")

    def _apply_throttling() -> ProxyThrottlingResponse:
        try:
            updated_project = store.save_project(
                project.model_copy(
                    update={
                        "throttling_mode": payload.mode,
                        "profiles": next_profiles,
                    }
                )
            )
            effective_lan_ip = detect_lan_ip() if updated_project.lan_access else None
            bind_host = "0.0.0.0" if updated_project.lan_access else "127.0.0.1"

            resolved_project_dir, resolved_runtime_dir = manager.resolve_runtime_dir(
                updated_project
            )
            secrets_candidate = resolved_runtime_dir.parent / ENV_SECRETS_FILENAME
            include_env_file = secrets_candidate.is_file()

            write_runtime_configs(
                updated_project,
                resolved_runtime_dir,
                project_dir=resolved_project_dir,
                lan_ip=effective_lan_ip,
                bind_host=bind_host,
                include_env_file=include_env_file,
                env_secrets_path=f"../{ENV_SECRETS_FILENAME}",
            )
            caddyfile_text = render_caddyfile(
                updated_project,
                lan_ip=effective_lan_ip,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        cp_name = manager.resolve_compose_project(valid_slug)
        upstream_target = (
            f"host.docker.internal:{updated_project.app_port}"
            if updated_project.mode == "attach"
            else f"app:{updated_project.app_port}"
        )

        toxiproxy_applied = False
        injected_client = _get_optional_toxiproxy_client(request)
        if injected_client is not None:
            try:
                injected_client.apply_profile(
                    payload.mode,
                    proxy_name=DEFAULT_PROXY_NAME,
                    listen=DEFAULT_PROXY_LISTEN,
                    upstream=upstream_target,
                )
                toxiproxy_applied = True
            except (ToxiproxyError, DockerError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)
                ) from exc
        else:
            admin_url = resolve_toxiproxy_admin_url(cp_name, command_runner=manager._runner)
            if admin_url is not None:
                try:
                    with ToxiproxyClient(base_url=admin_url) as client:
                        client.apply_profile(
                            payload.mode,
                            proxy_name=DEFAULT_PROXY_NAME,
                            listen=DEFAULT_PROXY_LISTEN,
                            upstream=upstream_target,
                        )
                    toxiproxy_applied = True
                except (ToxiproxyError, DockerError) as exc:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=str(exc),
                    ) from exc

        reloaded = False
        caddy_running = False
        try:
            manager.find_running_container_id(
                valid_slug,
                "caddy",
                profiles=updated_project.profiles,
                compose_project=cp_name,
            )
            caddy_running = True
        except DockerError:
            caddy_running = False

        if caddy_running and (payload.mode == "off" or toxiproxy_applied):
            try:
                manager.reload_caddy(
                    cp_name,
                    runtime_dir=resolved_runtime_dir,
                    caddyfile_content=caddyfile_text,
                )
                reloaded = True
            except DockerError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)
                ) from exc

        states = manager.get_service_states(updated_project, compose_project=cp_name)
        stamp = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        log_lines = [
            f"{stamp} [INFO] Toxiproxy network throttling profile set to '{payload.mode}'."
        ]
        if reloaded:
            log_lines.append(
                f"{stamp} [INFO] Caddyfile hot-reloaded cleanly for throttling mode "
                f"'{payload.mode}'."
            )

        return ProxyThrottlingResponse(
            slug=valid_slug,
            throttling_mode=payload.mode,
            profile=dict(THROTTLING_PROFILES[payload.mode]),
            toxiproxy_applied=toxiproxy_applied,
            reloaded=reloaded,
            caddyfile=caddyfile_text,
            services=states,
            logs=log_lines,
        )

    return await run_in_threadpool(_apply_throttling)
