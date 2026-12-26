"""FastAPI routes for transparent proxy recorder lifecycle and pre-disk scrubbed flow capture."""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field

from localprod.api.security import require_auth
from localprod.config.caddy import render_caddyfile
from localprod.config.compose import DEFAULT_PKI_VOLUME, write_runtime_configs
from localprod.config.paths import safe_join, validate_slug
from localprod.config.store import ENV_SECRETS_FILENAME, ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import detect_lan_ip
from localprod.models import FlowDefinition, LocalProdModel, ProjectConfig
from localprod.recorder.proxy import DEFAULT_RECORDER_UPSTREAM
from localprod.recorder.scrubber import (
    FlowScrubber,
    sanitize_upload_filename,
    write_scrubbed_flow,
)

router = APIRouter(prefix="/api/projects", tags=["recorder"])

_RECORDING_LOCK = threading.Lock()
_RECORDING_ACTIVE: dict[str, bool] = {}

_SIDECAR_FETCH_PY = (
    "import urllib.request; "
    "print(urllib.request.urlopen('http://127.0.0.1:8788/__localprod_recorder__/events',"
    "timeout=10).read().decode('utf-8'))"
)
_SIDECAR_RESET_PY = (
    "import urllib.request; "
    "req=urllib.request.Request("
    "'http://127.0.0.1:8788/__localprod_recorder__/reset',method='POST'); "
    "print(urllib.request.urlopen(req,timeout=5).read().decode('utf-8'))"
)
_SIDECAR_HEALTH_PY = (
    "import urllib.request; "
    "print(urllib.request.urlopen('http://127.0.0.1:8788/__localprod_recorder__/health',"
    "timeout=3).read().decode('utf-8'))"
)


class RecorderToggleRequest(LocalProdModel):
    """Request body for starting or stopping the transparent ASGI recorder sidecar."""

    active: bool
    flow_name: str = Field(default="Recorded Flow", min_length=1, max_length=120)
    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    pki_volume: str = DEFAULT_PKI_VOLUME


class RecorderToggleResponse(LocalProdModel):
    """Response payload returned by `POST /api/projects/{slug}/recorder`."""

    slug: str
    recording: bool
    flow: FlowDefinition | None = None
    review: dict[str, Any] | None = None
    flows: list[FlowDefinition] = Field(default_factory=list)
    extracted_uploads: list[str] = Field(default_factory=list)


class RecorderStatusResponse(LocalProdModel):
    """Response payload returned by `GET /api/projects/{slug}/recorder/status`."""

    slug: str
    recording: bool
    flow_count: int = Field(ge=0)


def _get_store(request: Request) -> ProjectStore:
    store: ProjectStore | None = getattr(request.app.state, "project_store", None)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ProjectStore is not initialized",
        )
    return store


def _get_docker_manager(request: Request) -> DockerManager:
    manager: DockerManager | None = getattr(request.app.state, "docker_manager", None)
    if manager is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="DockerManager is not initialized",
        )
    return manager


def _resolve_config_dir(store: ProjectStore, slug: str) -> Path:
    entry = store._get_registry_entry(slug)
    return Path(str(entry["config_dir"])).expanduser().resolve(strict=False)


def _load_project_or_http_error(store: ProjectStore, raw_slug: str) -> tuple[str, ProjectConfig]:
    try:
        valid_slug = validate_slug(raw_slug)
        project = store.get_project(valid_slug, mask_secrets=True)
        return valid_slug, project
    except (KeyError, FileNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


def list_saved_flows(store: ProjectStore, slug: str) -> list[FlowDefinition]:
    """Load all persisted scrubbed `FlowDefinition` JSON files for `slug`."""
    config_dir = _resolve_config_dir(store, slug)
    flows_dir = safe_join(config_dir, "flows")
    if not flows_dir.is_dir():
        return []
    flows: list[FlowDefinition] = []
    for path in sorted(flows_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            flows.append(FlowDefinition.model_validate(raw))
        except (OSError, ValueError, TypeError):
            continue
    return flows


def collect_project_secrets_for_scrubber(
    store: ProjectStore,
    slug: str,
) -> tuple[list[str], list[str]]:
    """Load secret keys and values strictly in memory for pre-disk redaction."""
    secret_keys = store.read_secret_keys(slug)
    secret_values: list[str] = []
    for key in secret_keys:
        try:
            val = store.reveal_secret(slug, key)
            if val:
                secret_values.append(val)
        except (KeyError, ValueError, OSError):
            continue
    return secret_keys, secret_values


def _extract_upload_files_from_container(
    manager: DockerManager,
    recorder_cid: str,
    config_dir: Path,
) -> list[str]:
    """Copy extracted upload binaries from `recorder:/recordings/files` safely into repo."""
    target_dir = safe_join(config_dir, "recordings", "files")
    copied: list[str] = []
    with tempfile.TemporaryDirectory(prefix="localprod-rec-files-") as tmp_root:
        tmp_dest = Path(tmp_root) / "files"
        res = manager._try_run(
            ["docker", "cp", f"{recorder_cid}:/recordings/files/.", str(tmp_dest)],
            timeout_s=30.0,
        )
        if res is None or not tmp_dest.is_dir():
            return []
        for entry in sorted(tmp_dest.iterdir()):
            if not entry.is_file():
                continue
            safe_name = sanitize_upload_filename(entry.name)
            target_dir.mkdir(parents=True, exist_ok=True)
            dest_file = safe_join(target_dir, safe_name)
            shutil.copy2(entry, dest_file)
            copied.append(safe_name)
    return copied


def _wait_recorder_healthy(
    manager: DockerManager,
    recorder_cid: str,
    timeout_s: float = 15.0,
) -> None:
    """Wait until the recorder sidecar answers its internal loopback health route."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = manager._try_run(
            ["docker", "exec", recorder_cid, "python", "-c", _SIDECAR_HEALTH_PY],
            timeout_s=5.0,
        )
        if res is not None and '"ok"' in (res.stdout or ""):
            return
        time.sleep(0.25)
    raise DockerError(f"Recorder sidecar container {recorder_cid!r} did not become healthy.")


def start_recording_session(
    manager: DockerManager,
    store: ProjectStore,
    project: ProjectConfig,
    *,
    runtime_dir: Path | None = None,
    compose_project: str | None = None,
    http_port: int = 80,
    https_port: int = 443,
    pki_volume: str = DEFAULT_PKI_VOLUME,
    bind_host: str | None = None,
    lan_ip: str | None = None,
) -> str:
    """Start the recorder sidecar, reset its in-memory buffer, and hot-reload Caddy to it."""
    cp_name = compose_project or manager.resolve_compose_project(project.slug)
    resolved_project_dir, resolved_runtime_dir = manager.resolve_runtime_dir(
        project, runtime_dir=runtime_dir
    )
    effective_profiles = list(project.profiles)
    if "recorder" not in effective_profiles:
        effective_profiles.append("recorder")
    rec_project = project.model_copy(update={"profiles": effective_profiles})

    secrets_candidate = resolved_runtime_dir.parent / ENV_SECRETS_FILENAME
    written = write_runtime_configs(
        rec_project,
        resolved_runtime_dir,
        project_dir=resolved_project_dir,
        http_port=http_port,
        https_port=https_port,
        lan_ip=lan_ip,
        upstream_override=DEFAULT_RECORDER_UPSTREAM,
        pki_volume=pki_volume,
        bind_host=bind_host,
        include_env_file=secrets_candidate.is_file(),
        env_secrets_path=f"../{ENV_SECRETS_FILENAME}",
        enable_global_pki=(pki_volume == DEFAULT_PKI_VOLUME),
    )

    compose_cmd = manager.resolve_compose_cmd()
    manager._run(
        [
            *compose_cmd,
            "-p",
            cp_name,
            "-f",
            str(written["compose"]),
            "up",
            "-d",
            "--no-deps",
            "recorder",
        ],
        timeout_s=120.0,
    )
    recorder_cid = manager.find_running_container_id(
        project.slug, "recorder", compose_project=cp_name
    )
    _wait_recorder_healthy(manager, recorder_cid)
    manager._try_run(
        ["docker", "exec", recorder_cid, "python", "-c", _SIDECAR_RESET_PY],
        timeout_s=5.0,
    )

    caddy_text = render_caddyfile(
        rec_project,
        upstream_override=DEFAULT_RECORDER_UPSTREAM,
        http_port=80,
        https_port=443,
        lan_ip=lan_ip,
        enable_global_pki=(pki_volume == DEFAULT_PKI_VOLUME),
    )
    manager.reload_caddy(
        cp_name,
        runtime_dir=resolved_runtime_dir,
        caddyfile_content=caddy_text,
    )
    with _RECORDING_LOCK:
        _RECORDING_ACTIVE[project.slug] = True
    return recorder_cid


def stop_recording_session(
    manager: DockerManager,
    store: ProjectStore,
    project: ProjectConfig,
    *,
    flow_name: str = "Recorded Flow",
    runtime_dir: Path | None = None,
    compose_project: str | None = None,
    http_port: int = 80,
    https_port: int = 443,
    pki_volume: str = DEFAULT_PKI_VOLUME,
    lan_ip: str | None = None,
    events_fetcher: Callable[[str], list[dict[str, Any]]] | None = None,
) -> tuple[FlowDefinition, dict[str, Any], list[str]]:
    """Drain in-memory sidecar events, scrub before disk write, reload Caddy, and stop sidecar."""
    cp_name = compose_project or manager.resolve_compose_project(project.slug)
    _, resolved_runtime_dir = manager.resolve_runtime_dir(project, runtime_dir=runtime_dir)
    config_dir = _resolve_config_dir(store, project.slug)

    raw_events: list[dict[str, Any]] = []
    extracted_uploads: list[str] = []
    recorder_cid: str | None = None

    if events_fetcher is not None:
        raw_events = events_fetcher(project.slug)
    else:
        try:
            recorder_cid = manager.find_running_container_id(
                project.slug, "recorder", compose_project=cp_name
            )
        except DockerError:
            recorder_cid = None

        if recorder_cid is not None:
            fetch_res = manager._try_run(
                ["docker", "exec", recorder_cid, "python", "-c", _SIDECAR_FETCH_PY],
                timeout_s=15.0,
            )
            if fetch_res is not None and fetch_res.stdout.strip():
                try:
                    parsed = json.loads(fetch_res.stdout)
                    if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
                        raw_events = parsed["events"]
                except ValueError:
                    raw_events = []
            extracted_uploads = _extract_upload_files_from_container(
                manager, recorder_cid, config_dir
            )

    # Restore Caddy back to normal upstream (app / attach / toxiproxy) before stopping recorder.
    normal_caddyfile = render_caddyfile(
        project,
        upstream_override=None,
        http_port=80,
        https_port=443,
        lan_ip=lan_ip,
        enable_global_pki=(pki_volume == DEFAULT_PKI_VOLUME),
    )
    try:
        manager.reload_caddy(
            cp_name,
            runtime_dir=resolved_runtime_dir,
            caddyfile_content=normal_caddyfile,
        )
    except DockerError:
        pass

    if recorder_cid is not None:
        manager._try_run(["docker", "stop", "-t", "5", recorder_cid], timeout_s=15.0)

    secret_keys, secret_values = collect_project_secrets_for_scrubber(store, project.slug)
    scrubber = FlowScrubber(secret_values=secret_values, secret_keys=secret_keys)
    flow, review = scrubber.scrub_raw_events(
        raw_events,
        name=flow_name,
        source="recorded",
    )
    flows_dir = safe_join(config_dir, "flows")
    write_scrubbed_flow(flows_dir, flow)

    with _RECORDING_LOCK:
        _RECORDING_ACTIVE[project.slug] = False
    return flow, review, extracted_uploads


@router.get("/{slug}/recorder/status", response_model=RecorderStatusResponse)
async def get_recorder_status(slug: str, request: Request) -> RecorderStatusResponse:
    """Return current recording state and number of saved scrubbed flows."""
    store = _get_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    with _RECORDING_LOCK:
        active = bool(_RECORDING_ACTIVE.get(valid_slug, False))
    flows = list_saved_flows(store, valid_slug)
    return RecorderStatusResponse(slug=valid_slug, recording=active, flow_count=len(flows))


@router.post(
    "/{slug}/recorder",
    response_model=RecorderToggleResponse,
    dependencies=[Depends(require_auth)],
)
async def toggle_recorder(
    slug: str,
    request: Request,
    payload: Annotated[RecorderToggleRequest, Body(...)],
) -> RecorderToggleResponse:
    """Toggle the transparent recorder sidecar and persist pre-disk scrubbed flows on stop."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    events_fetcher = getattr(request.app.state, "recorder_events_fetcher", None)
    controller = getattr(request.app.state, "recorder_runtime_controller", None)
    effective_lan_ip = detect_lan_ip() if project.lan_access else None

    if payload.active:
        def _start() -> None:
            if controller is not None:
                controller("start", valid_slug)
                with _RECORDING_LOCK:
                    _RECORDING_ACTIVE[valid_slug] = True
                return
            start_recording_session(
                manager,
                store,
                project,
                http_port=payload.http_port,
                https_port=payload.https_port,
                pki_volume=payload.pki_volume,
                lan_ip=effective_lan_ip,
            )

        try:
            await run_in_threadpool(_start)
        except (DockerError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

        return RecorderToggleResponse(
            slug=valid_slug,
            recording=True,
            flows=list_saved_flows(store, valid_slug),
        )

    def _stop() -> tuple[FlowDefinition, dict[str, Any], list[str]]:
        if controller is not None:
            controller("stop", valid_slug)
        return stop_recording_session(
            manager,
            store,
            project,
            flow_name=payload.flow_name,
            http_port=payload.http_port,
            https_port=payload.https_port,
            pki_volume=payload.pki_volume,
            lan_ip=effective_lan_ip,
            events_fetcher=events_fetcher,
        )

    try:
        flow, review, extracted = await run_in_threadpool(_stop)
    except (DockerError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return RecorderToggleResponse(
        slug=valid_slug,
        recording=False,
        flow=flow,
        review=review,
        flows=list_saved_flows(store, valid_slug),
        extracted_uploads=extracted,
    )


__all__ = [
    "collect_project_secrets_for_scrubber",
    "list_saved_flows",
    "router",
    "start_recording_session",
    "stop_recording_session",
]
