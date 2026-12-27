"""FastAPI routes for running Stage 1 smoke tests and healthcheck audits."""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field

from localprod.api.security import require_auth
from localprod.audit.security import run_security_audit, run_shutdown_probe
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


class SecurityAuditRequest(LocalProdModel):
    """Optional parameters for triggering the Stage 1 expanded security audit."""

    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    static_path: str = "/static/app.txt"


class ShutdownProbeRequest(LocalProdModel):
    """Parameters for triggering a mid-flight `SIGTERM` or `SIGKILL` shutdown probe."""

    signal: Literal["SIGTERM", "SIGKILL"] = "SIGTERM"
    https_port: int = Field(default=443, ge=1, le=65535)
    concurrency: int = Field(default=4, ge=1, le=32)
    request_delay_ms: int = Field(default=400, ge=0, le=5000)
    grace_period_s: int = Field(default=10, ge=1, le=120)


class ShutdownProbeResponse(LocalProdModel):
    """Response payload returned by `POST /api/projects/{slug}/audit/shutdown-probe`."""

    slug: str
    signal: Literal["SIGTERM", "SIGKILL"]
    total_requests: int = Field(ge=1)
    completed_200: int = Field(ge=0)
    dropped_or_error: int = Field(ge=0)
    duration_ms: float = Field(ge=0.0)
    drained_cleanly: bool
    grace_period_s: int = Field(ge=1)
    summary: str
    exec_form_cmd_tip: str = ""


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


def _record_smoke_history(
    request: Request,
    slug: str,
    label: str,
    summary: SmokeSummary,
) -> None:
    """Persist a Stage 1 smoke or security audit snapshot when `HistoryStore` is configured."""
    history_store = getattr(request.app.state, "history_store", None)
    if history_store is None:
        return
    history_store.save_entry(
        slug,
        kind="smoke",
        label=label,
        summary=(
            f"{summary.passed} passed, {summary.warned} warnings, "
            f"{summary.failed} failed."
        ),
        metrics={
            "passed": summary.passed,
            "warnings": summary.warned,
            "failed": summary.failed,
        },
    )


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
    _record_smoke_history(request, valid_slug, "Stage 1 Smoke Test", summary)
    return SmokeRunResponse(slug=valid_slug, checks=checks, summary=summary)


@router.post(
    "/{slug}/audit/security",
    response_model=SmokeRunResponse,
    dependencies=[Depends(require_auth)],
)
async def run_project_security_audit(
    slug: str,
    request: Request,
    payload: Annotated[SecurityAuditRequest | None, Body()] = None,
) -> SmokeRunResponse:
    """Extract Caddy `root.crt`, run the expanded security audit, and return a summary."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    opts = payload if payload is not None else SecurityAuditRequest()
    compose_project = manager.resolve_compose_project(valid_slug)
    client_factory = getattr(
        request.app.state,
        "security_audit_client_factory",
        getattr(request.app.state, "smoke_client_factory", None),
    )
    inspect_runner = getattr(request.app.state, "security_audit_inspect_runner", manager._runner)
    port_checker = getattr(request.app.state, "security_audit_port_checker", None)

    def _execute() -> list[SmokeCheckItem]:
        with _temp_root_ca_file(manager, compose_project) as ca_cert_path:
            return run_security_audit(
                project,
                http_port=opts.http_port,
                https_port=opts.https_port,
                ca_cert_path=ca_cert_path,
                compose_project=compose_project,
                client_factory=client_factory,
                inspect_runner=inspect_runner,
                port_checker=port_checker,
                static_path=opts.static_path,
            )

    try:
        checks = await run_in_threadpool(_execute)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    summary = SmokeSummary(**summarize_smoke_checks(checks))
    _record_smoke_history(request, valid_slug, "Stage 1 Security Audit", summary)
    return SmokeRunResponse(slug=valid_slug, checks=checks, summary=summary)


@router.post(
    "/{slug}/audit/shutdown-probe",
    response_model=ShutdownProbeResponse,
    dependencies=[Depends(require_auth)],
)
async def run_project_shutdown_probe(
    slug: str,
    request: Request,
    payload: Annotated[ShutdownProbeRequest | None, Body()] = None,
) -> ShutdownProbeResponse:
    """Run a mid-flight `SIGTERM` or `SIGKILL` graceful drain probe against the app container."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    opts = payload if payload is not None else ShutdownProbeRequest()
    compose_project = manager.resolve_compose_project(valid_slug)
    client_factory = getattr(
        request.app.state,
        "shutdown_probe_client_factory",
        getattr(request.app.state, "smoke_client_factory", None),
    )
    restart_fn = getattr(request.app.state, "shutdown_probe_restart_fn", None)

    def _execute() -> dict[str, object]:
        with _temp_root_ca_file(manager, compose_project) as ca_cert_path:
            return run_shutdown_probe(
                project,
                signal=opts.signal,
                https_port=opts.https_port,
                ca_cert_path=ca_cert_path,
                compose_project=compose_project,
                concurrency=opts.concurrency,
                request_delay_ms=opts.request_delay_ms,
                grace_period_s=opts.grace_period_s,
                client_factory=client_factory,
                restart_fn=restart_fn,
                command_runner=manager._runner,
            )

    try:
        report = await run_in_threadpool(_execute)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    return ShutdownProbeResponse(slug=valid_slug, **report)
