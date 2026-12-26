"""FastAPI routes for running Stage 1 smoke tests and healthcheck audits."""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from pydantic import Field

from localprod.api.security import require_auth
from localprod.audit.smoke import run_smoke_test, summarize_smoke_checks
from localprod.config.compose import DEFAULT_PKI_VOLUME
from localprod.config.paths import validate_slug
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.profiles import (
    DEFAULT_MAILPIT_WEB_URL,
    MailpitClient,
    resolve_mailpit_web_url,
)
from localprod.docker.ssl_ca import extract_root_ca
from localprod.models import LocalProdModel, ProjectConfig, SmokeCheckItem

router = APIRouter(prefix="/api/projects", tags=["smoke"])


class SmokeRunRequest(LocalProdModel):
    """Optional parameters for triggering a Stage 1 smoke test against a project."""

    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    run_playwright_check: bool = False
    static_path: str = "/static/app.txt"
    upload_path: str = "/upload"
    media_check_name: str | None = None


class SmokeSummary(LocalProdModel):
    """Aggregate pass/warn/fail/pending counts and total duration for a smoke run."""

    passed: int = 0
    warned: int = 0
    failed: int = 0
    pending: int = 0
    total_duration_ms: float = 0.0


class SmokeRunResponse(LocalProdModel):
    """Response payload returned by `POST /api/projects/{slug}/smoke`."""

    slug: str
    checks: list[SmokeCheckItem]
    summary: SmokeSummary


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


@contextmanager
def _temp_root_ca_file(
    manager: DockerManager,
    compose_project: str,
) -> Iterator[Path | None]:
    """Extract Caddy's `root.crt` into a closed temp file and remove it cleanly on exit."""
    temp_path: Path | None = None
    try:
        try:
            pem_bytes = extract_root_ca(
                compose_project,
                pki_volume=DEFAULT_PKI_VOLUME,
                runner=manager._runner,
            )
        except DockerError:
            yield None
            return

        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".crt",
            prefix="localprod-smoke-ca-",
            delete=False,
        ) as handle:
            handle.write(pem_bytes)
            temp_path = Path(handle.name)
        yield temp_path
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


@contextmanager
def _optional_mailpit_client(
    request: Request,
    project: ProjectConfig,
    manager: DockerManager,
    compose_project: str,
) -> Iterator[MailpitClient | None]:
    """Yield an injected or live `MailpitClient` when Mailpit is enabled for the project."""
    injected: MailpitClient | None = getattr(request.app.state, "mailpit_client", None)
    if injected is not None:
        yield injected
        return
    if "mailpit" not in project.profiles:
        yield None
        return
    resolved_url = (
        resolve_mailpit_web_url(compose_project, command_runner=manager._runner)
        or DEFAULT_MAILPIT_WEB_URL
    )
    with MailpitClient(base_url=resolved_url) as client:
        yield client


@router.post(
    "/{slug}/smoke",
    response_model=SmokeRunResponse,
    dependencies=[Depends(require_auth)],
)
async def run_project_smoke_test(
    slug: str,
    request: Request,
    payload: Annotated[SmokeRunRequest | None, Body()] = None,
) -> SmokeRunResponse:
    """Extract Caddy `root.crt` into a temp file, run Stage 1 smoke checks, and return summary."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    opts = payload if payload is not None else SmokeRunRequest()
    compose_project = manager.resolve_compose_project(valid_slug)
    client_factory = getattr(request.app.state, "smoke_client_factory", None)

    try:
        with (
            _temp_root_ca_file(manager, compose_project) as ca_cert_path,
            _optional_mailpit_client(request, project, manager, compose_project) as mailpit_client,
        ):
            checks = run_smoke_test(
                project,
                http_port=opts.http_port,
                https_port=opts.https_port,
                ca_cert_path=ca_cert_path,
                client_factory=client_factory,
                mailpit_client=mailpit_client,
                run_playwright_check=opts.run_playwright_check,
                upload_path=opts.upload_path,
                static_path=opts.static_path,
                media_check_name=opts.media_check_name,
            )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    summary = SmokeSummary(**summarize_smoke_checks(checks))
    return SmokeRunResponse(slug=valid_slug, checks=checks, summary=summary)
