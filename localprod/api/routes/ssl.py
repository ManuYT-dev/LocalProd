"""FastAPI routes for LocalProd Caddy Root CA export, OS trust helpers, LAN access, and QR."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from pydantic import Field

from localprod.api.security import require_auth
from localprod.config.caddy import render_caddyfile
from localprod.config.compose import DEFAULT_PKI_VOLUME, write_runtime_configs
from localprod.config.paths import validate_slug
from localprod.config.store import ENV_SECRETS_FILENAME, ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import (
    build_sslip_url,
    build_trust_helpers,
    check_linux_attach_loopback,
    detect_lan_ip,
    extract_root_ca,
    render_qr_svg,
)
from localprod.models import LocalProdModel, ProjectConfig, ServiceState

router = APIRouter(prefix="/api/projects", tags=["ssl"])


class SslHelpersResponse(LocalProdModel):
    """OS trust, hosts, curl, framework snippets, and optional Linux Attach Mode check."""

    slug: str
    domain: str
    mode: str
    lan_access: bool
    lan_ip: str | None = None
    https_port: int = 443
    helpers: dict[str, str]
    attach_loopback: dict[str, Any] | None = None


class SslQrResponse(LocalProdModel):
    """Offline inline `segno` SVG QR payload and air-gapped local DNS fallback tip."""

    slug: str
    lan_access: bool
    lan_ip: str | None = None
    url: str
    qr_svg: str
    offline_dns_tip: str


class LanAccessRequest(LocalProdModel):
    """Request body for toggling opt-in LAN Access (`0.0.0.0` + `sslip.io` vs `127.0.0.1`)."""

    enabled: bool = Field(description="True to bind 0.0.0.0 + sslip.io; False for 127.0.0.1 safe.")
    lan_ip: str | None = Field(
        default=None,
        description="Optional explicit IPv4 override for sslip.io rendering.",
    )
    https_port: int = Field(
        default=443,
        ge=1,
        le=65535,
        description="HTTPS port reflected in QR URL and helper snippets.",
    )


class LanAccessResponse(SslQrResponse):
    """Response returned after persisting `lan_access`, re-rendering Caddyfile, and reloading."""

    bind_host: str
    caddyfile: str
    reloaded: bool = False
    services: list[ServiceState] = Field(default_factory=list)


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


def _build_qr_payload(
    project: ProjectConfig,
    *,
    lan_ip: str | None,
    https_port: int,
) -> dict[str, Any]:
    """Compute the LAN/offline URL, `segno` inline SVG QR code, and air-gapped DNS tip."""
    resolved_ip = lan_ip.strip() if (lan_ip is not None and lan_ip.strip()) else detect_lan_ip()
    if resolved_ip is not None:
        target_url = build_sslip_url(project.slug, resolved_ip, https_port=https_port)
    else:
        port_suffix = "" if https_port == 443 else f":{https_port}"
        target_url = f"https://{project.domain}{port_suffix}"

    helpers = build_trust_helpers(
        project.domain,
        https_port=https_port,
        lan_ip=resolved_ip,
        slug=project.slug,
    )
    return {
        "slug": project.slug,
        "lan_access": project.lan_access,
        "lan_ip": resolved_ip,
        "url": target_url,
        "qr_svg": render_qr_svg(target_url),
        "offline_dns_tip": helpers["offline_dns_tip"],
    }


@router.get("/{slug}/ssl/root-ca")
async def download_root_ca(slug: str, request: Request) -> Response:
    """Export Caddy's local Root CA PEM certificate as `localprod-root.crt`."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    compose_project = manager.resolve_compose_project(valid_slug)

    try:
        pem_bytes = await run_in_threadpool(
            extract_root_ca,
            compose_project,
            pki_volume=DEFAULT_PKI_VOLUME,
            runner=manager._runner,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DockerError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return Response(
        content=pem_bytes,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="localprod-root.crt"'},
    )


@router.get("/{slug}/ssl/helpers", response_model=SslHelpersResponse)
async def get_ssl_helpers(
    slug: str,
    request: Request,
    https_port: Annotated[int, Query(ge=1, le=65535)] = 443,
    cert_path: Annotated[str, Query()] = "root.crt",
    lan_ip: Annotated[str | None, Query()] = None,
) -> SslHelpersResponse:
    """Return copy-paste OS CA trust, hosts, framework snippets, and Attach loopback probe."""
    store = _get_store(request)
    valid_slug, project = _load_project_or_http_error(store, slug)

    def _build_helpers() -> tuple[str | None, dict[str, str], dict[str, Any] | None]:
        resolved_ip = lan_ip.strip() if (lan_ip is not None and lan_ip.strip()) else detect_lan_ip()
        helpers = build_trust_helpers(
            project.domain,
            cert_path=cert_path,
            https_port=https_port,
            lan_ip=resolved_ip,
            slug=valid_slug,
        )
        attach_check = (
            check_linux_attach_loopback(project.app_port) if project.mode == "attach" else None
        )
        return resolved_ip, helpers, attach_check

    try:
        resolved_ip, helpers, attach_check = await run_in_threadpool(_build_helpers)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return SslHelpersResponse(
        slug=valid_slug,
        domain=project.domain,
        mode=project.mode,
        lan_access=project.lan_access,
        lan_ip=resolved_ip,
        https_port=https_port,
        helpers=helpers,
        attach_loopback=attach_check,
    )


@router.get("/{slug}/ssl/qr", response_model=SslQrResponse)
async def get_ssl_qr(
    slug: str,
    request: Request,
    https_port: Annotated[int, Query(ge=1, le=65535)] = 443,
    lan_ip: Annotated[str | None, Query()] = None,
) -> SslQrResponse:
    """Return the offline inline `segno` QR SVG and air-gapped local DNS fallback tip."""
    store = _get_store(request)
    _, project = _load_project_or_http_error(store, slug)

    try:
        qr_payload = _build_qr_payload(project, lan_ip=lan_ip, https_port=https_port)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return SslQrResponse(**qr_payload)


@router.post(
    "/{slug}/ssl/lan-access",
    response_model=LanAccessResponse,
    dependencies=[Depends(require_auth)],
)
async def set_project_lan_access(
    slug: str,
    request: Request,
    payload: Annotated[LanAccessRequest, Body(...)],
) -> LanAccessResponse:
    """Toggle `project.lan_access`, re-render Caddyfile/Compose, reload Caddy if running, and QR."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)

    def _apply_lan() -> LanAccessResponse:
        try:
            updated_project = store.save_project(
                project.model_copy(update={"lan_access": payload.enabled})
            )
            qr_payload = _build_qr_payload(
                updated_project,
                lan_ip=payload.lan_ip,
                https_port=payload.https_port,
            )
            effective_lan_ip = qr_payload["lan_ip"] if updated_project.lan_access else None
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

        if caddy_running:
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
        return LanAccessResponse(
            **qr_payload,
            bind_host=bind_host,
            caddyfile=caddyfile_text,
            reloaded=reloaded,
            services=states,
        )

    return await run_in_threadpool(_apply_lan)
