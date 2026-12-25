"""FastAPI routes for read-only Caddyfile/Compose previews and VM-aware RAM headroom."""

from __future__ import annotations

from typing import Annotated

import psutil
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status

from localprod.api.security import require_auth
from localprod.config.caddy import render_caddyfile
from localprod.config.compose import render_compose_yaml
from localprod.config.paths import validate_slug
from localprod.config.presets import HeadroomAssessment, compute_headroom
from localprod.config.store import ProjectStore
from localprod.docker.ssl_ca import detect_lan_ip
from localprod.models import LocalProdModel

router = APIRouter(prefix="/api", tags=["config"])


class CaddyfilePreviewResponse(LocalProdModel):
    """Strictly read-only generated Caddyfile preview response."""

    slug: str
    caddyfile: str
    read_only: bool = True


class ComposePreviewResponse(LocalProdModel):
    """Read-only generated Docker Compose v2 preview paired with VM-aware headroom."""

    slug: str
    compose_yaml: str
    headroom: HeadroomAssessment
    read_only: bool = True


class HeadroomRequest(LocalProdModel):
    """Request payload for computing VM-aware RAM headroom."""

    memory_mb: int | None = None
    host_ram_mb: int
    docker_vm_ram_mb: int | None = None


def _get_store(request: Request) -> ProjectStore:
    """Resolve the active `ProjectStore` attached to FastAPI application state."""
    store: ProjectStore | None = getattr(request.app.state, "project_store", None)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ProjectStore is not initialized",
        )
    return store


def _detect_host_ram_mb() -> int:
    """Return total host physical RAM in MiB."""
    try:
        return max(0, int(psutil.virtual_memory().total) // (1024 * 1024))
    except Exception:
        return 0


@router.get("/projects/{slug}/caddyfile", response_model=CaddyfilePreviewResponse)
async def get_project_caddyfile(
    slug: str,
    request: Request,
    lan_ip: Annotated[str | None, Query()] = None,
) -> CaddyfilePreviewResponse:
    """Return a strictly read-only generated Caddyfile preview for `slug`."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        project = store.get_project(valid_slug, mask_secrets=True)
        effective_lan_ip = (
            lan_ip
            if lan_ip is not None
            else (detect_lan_ip() if project.lan_access else None)
        )
        rendered = render_caddyfile(project, lan_ip=effective_lan_ip)
        return CaddyfilePreviewResponse(
            slug=valid_slug,
            caddyfile=rendered,
            read_only=True,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/projects/{slug}/compose", response_model=ComposePreviewResponse)
async def get_project_compose(
    slug: str,
    request: Request,
    host_ram_mb: Annotated[int | None, Query(ge=0)] = None,
    docker_vm_ram_mb: Annotated[int | None, Query(ge=0)] = None,
) -> ComposePreviewResponse:
    """Return a read-only generated `docker-compose.yml` preview and headroom assessment."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        project = store.get_project(valid_slug, mask_secrets=True)
        rendered = render_compose_yaml(project)
        resolved_host_ram = host_ram_mb if host_ram_mb is not None else _detect_host_ram_mb()
        requested_mem = (
            None
            if project.mode == "attach" or project.resources.preset == "unlimited"
            else project.resources.memory_mb
        )
        headroom = compute_headroom(
            memory_mb=requested_mem,
            host_ram_mb=resolved_host_ram,
            docker_vm_ram_mb=docker_vm_ram_mb,
        )
        return ComposePreviewResponse(
            slug=valid_slug,
            compose_yaml=rendered,
            headroom=headroom,
            read_only=True,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/headroom",
    response_model=HeadroomAssessment,
    dependencies=[Depends(require_auth)],
)
async def evaluate_headroom(
    payload: HeadroomRequest = Body(...),  # noqa: B008
) -> HeadroomAssessment:
    """Compute VM-aware RAM headroom for a requested memory cap against host/Docker VM RAM."""
    try:
        return compute_headroom(
            memory_mb=payload.memory_mb,
            host_ram_mb=payload.host_ram_mb,
            docker_vm_ram_mb=payload.docker_vm_ram_mb,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
