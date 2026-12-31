"""LocalProd FastAPI backend core with Host/Token/CSRF auth, WS tickets, and pre-checks."""

from __future__ import annotations

import html
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Final, Literal

from fastapi import Body, Depends, FastAPI, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from localprod import __version__
from localprod.api.prechecks import run_prechecks
from localprod.api.routes.config import router as config_router
from localprod.api.routes.demos import router as demos_router
from localprod.api.routes.detect import router as detect_router
from localprod.api.routes.docker import router as docker_router
from localprod.api.routes.flows import router as flows_router
from localprod.api.routes.history import router as history_router
from localprod.api.routes.load import router as load_router
from localprod.api.routes.profiler import router as profiler_router
from localprod.api.routes.profiles import router as profiles_router
from localprod.api.routes.projects import router as projects_router
from localprod.api.routes.recorder import router as recorder_router
from localprod.api.routes.services import router as services_router
from localprod.api.routes.shell import router as shell_router
from localprod.api.routes.smoke import router as smoke_router
from localprod.api.routes.ssl import router as ssl_router
from localprod.api.security import (
    CSRF_COOKIE_NAME,
    LOCALPROD_HOME_ENV,
    HostAllowlistMiddleware,
    SessionAuth,
    WsTicketStore,
    require_auth,
)
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.docker.db_ops import DbAndMediaOps
from localprod.docker.profiles import MailpitClient, WorkerInspector
from localprod.docker.pty_exec import DockerPtyExecClient
from localprod.docker.toxiproxy import ToxiproxyClient
from localprod.history.store import HistoryStore
from localprod.load.manager import LoadTestManager
from localprod.models import LocalProdModel, PrecheckResult
from localprod.profiler.manager import ProfilerManager

DEFAULT_HOST: Final[str] = "127.0.0.1"
DEFAULT_PORT: Final[int] = 8787
CONTENT_SECURITY_POLICY: Final[str] = (
    "default-src 'self'; script-src 'self' 'unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:"
)
REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent.parent
WEBUI_DIR: Final[Path] = REPO_ROOT / "webui"


class WsTicketRequest(LocalProdModel):
    """Request body for minting a single-use WebSocket authentication ticket."""

    scope: Literal["shell", "logs"] = "shell"


class WsTicketResponse(LocalProdModel):
    """Response payload for a freshly minted WebSocket authentication ticket."""

    ticket: str
    expires_in_s: int
    scope: str


class SecurityHeadersMiddleware:
    """Pure ASGI middleware attaching strict offline CSP and nosniff headers."""

    def __init__(self, app: ASGIApp, csp_policy: str = CONTENT_SECURITY_POLICY) -> None:
        self.app = app
        self.csp_header = csp_policy.encode("latin-1")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Attach security headers to all HTTP responses."""
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.append((b"content-security-policy", self.csp_header))
                headers.append((b"x-content-type-options", b"nosniff"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _inject_auth_meta_tags(
    raw_html: str,
    auth: SessionAuth,
    *,
    active_slug: str = "",
    active_domain: str = "",
) -> str:
    """Inject per-launch token, CSRF, and active-project `<meta>` tags into `index.html`."""
    token_escaped = html.escape(auth.token, quote=True)
    csrf_escaped = html.escape(auth.csrf_token, quote=True)
    slug_escaped = html.escape(active_slug, quote=True)
    domain_escaped = html.escape(active_domain, quote=True)
    meta_block = (
        f'    <meta name="localprod-token" content="{token_escaped}" />\n'
        f'    <meta name="localprod-csrf" content="{csrf_escaped}" />\n'
        f'    <meta name="localprod-active-slug" content="{slug_escaped}" />\n'
        f'    <meta name="localprod-active-domain" content="{domain_escaped}" />\n'
    )
    head_close = "</head>"
    if head_close in raw_html:
        return raw_html.replace(head_close, f"{meta_block}  {head_close}", 1)
    return f"{meta_block}{raw_html}"


def create_app(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    webui_dir: Path | None = None,
    localprod_home: Path | None = None,
    session_auth: SessionAuth | None = None,
    ws_ticket_store: WsTicketStore | None = None,
    project_store: ProjectStore | None = None,
    docker_manager: DockerManager | None = None,
    pty_exec_client: DockerPtyExecClient | None = None,
    db_ops: DbAndMediaOps | None = None,
    toxiproxy_client: ToxiproxyClient | None = None,
    worker_inspector: WorkerInspector | None = None,
    mailpit_client: MailpitClient | None = None,
    load_manager: LoadTestManager | None = None,
    profiler_manager: ProfilerManager | None = None,
    history_store: HistoryStore | None = None,
    examples_root: Path | None = None,
    persist_token: bool = False,
) -> FastAPI:
    """Create and configure the LocalProd FastAPI application."""
    _ = host
    resolved_webui = (webui_dir or WEBUI_DIR).resolve()
    hosts = (
        frozenset(h.strip().lower() for h in allowed_hosts)
        if allowed_hosts is not None
        else frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})
    )
    allowed_origins = frozenset(f"http://{item}" for item in hosts)

    auth = (
        session_auth
        if session_auth is not None
        else SessionAuth(
            port=port,
            localprod_home=localprod_home,
            allowed_origins=allowed_origins,
        )
    )
    should_persist = (
        persist_token
        or localprod_home is not None
        or bool(os.environ.get(LOCALPROD_HOME_ENV, "").strip())
    )
    if should_persist:
        auth.persist()

    ticket_store = ws_ticket_store if ws_ticket_store is not None else WsTicketStore()
    store = (
        project_store
        if project_store is not None
        else ProjectStore(localprod_home=auth.localprod_home)
    )
    manager = (
        docker_manager
        if docker_manager is not None
        else DockerManager(localprod_home=auth.localprod_home, project_store=store)
    )
    pty_client = pty_exec_client if pty_exec_client is not None else DockerPtyExecClient()
    active_db_ops = (
        db_ops
        if db_ops is not None
        else DbAndMediaOps(localprod_home=auth.localprod_home, command_runner=manager._runner)
    )
    active_load_manager = load_manager if load_manager is not None else LoadTestManager()
    active_profiler_manager = (
        profiler_manager if profiler_manager is not None else ProfilerManager()
    )
    active_history_store = (
        history_store if history_store is not None else HistoryStore(project_store=store)
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if persist_token:
            await run_in_threadpool(active_load_manager.prewarm)
        try:
            yield
        finally:
            if persist_token:
                await run_in_threadpool(active_load_manager.shutdown)

    fastapi_app = FastAPI(
        title="LocalProd",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    fastapi_app.state.session_auth = auth
    fastapi_app.state.ws_ticket_store = ticket_store
    fastapi_app.state.project_store = store
    fastapi_app.state.docker_manager = manager
    fastapi_app.state.pty_exec_client = pty_client
    fastapi_app.state.db_ops = active_db_ops
    fastapi_app.state.toxiproxy_client = toxiproxy_client
    fastapi_app.state.worker_inspector = worker_inspector
    fastapi_app.state.mailpit_client = mailpit_client
    fastapi_app.state.load_manager = active_load_manager
    fastapi_app.state.profiler_manager = active_profiler_manager
    fastapi_app.state.history_store = active_history_store
    fastapi_app.state.examples_root = (
        examples_root or (REPO_ROOT / "examples")
    ).resolve(strict=False)
    fastapi_app.state.allowed_origins = auth.allowed_origins

    static_dir = resolved_webui / "static"
    vendor_dir = resolved_webui / "vendor"
    fastapi_app.mount(
        "/static",
        StaticFiles(directory=str(static_dir), check_dir=False),
        name="static",
    )
    fastapi_app.mount(
        "/vendor",
        StaticFiles(directory=str(vendor_dir), check_dir=False),
        name="vendor",
    )

    @fastapi_app.get("/", include_in_schema=False)
    async def index() -> HTMLResponse:
        """Serve the offline Mission Control UI shell with per-launch auth metadata."""
        raw_html = (resolved_webui / "index.html").read_text(encoding="utf-8")
        active_slug = ""
        active_domain = ""
        try:
            resolved_slug = store.get_active_project_slug()
            if resolved_slug:
                project = store.get_project(resolved_slug, mask_secrets=True)
                active_slug = resolved_slug
                active_domain = project.domain
        except Exception:
            active_slug = ""
            active_domain = ""
        rendered_html = _inject_auth_meta_tags(
            raw_html,
            auth,
            active_slug=active_slug,
            active_domain=active_domain,
        )
        response = HTMLResponse(content=rendered_html)
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=auth.csrf_token,
            httponly=True,
            samesite="strict",
            path="/",
            secure=False,
        )
        return response

    @fastapi_app.get("/api/health")
    async def health() -> dict[str, str]:
        """Return service health and application version."""
        return {"status": "ok", "version": __version__}

    @fastapi_app.get("/api/prechecks", response_model=PrecheckResult)
    async def prechecks(
        app_port: Annotated[int, Query(ge=1, le=65535)] = 8000,
    ) -> PrecheckResult:
        """Run Docker, Compose v2, RAM headroom, port conflict, and rootless Linux pre-checks."""
        return await run_in_threadpool(run_prechecks, app_port=app_port)

    @fastapi_app.post(
        "/api/auth/ws-ticket",
        response_model=WsTicketResponse,
        dependencies=[Depends(require_auth)],
    )
    async def issue_ws_ticket(
        payload: Annotated[WsTicketRequest | None, Body()] = None,
    ) -> WsTicketResponse:
        """Issue a single-use 30-second WebSocket authentication ticket."""
        scope = payload.scope if payload is not None else "shell"
        issued = ticket_store.issue(scope=scope)
        return WsTicketResponse(**issued)

    fastapi_app.include_router(projects_router)
    fastapi_app.include_router(demos_router)
    fastapi_app.include_router(detect_router)
    fastapi_app.include_router(config_router)
    fastapi_app.include_router(docker_router)
    fastapi_app.include_router(flows_router)
    fastapi_app.include_router(history_router)
    fastapi_app.include_router(load_router)
    fastapi_app.include_router(profiler_router)
    fastapi_app.include_router(profiles_router)
    fastapi_app.include_router(recorder_router)
    fastapi_app.include_router(services_router)
    fastapi_app.include_router(shell_router)
    fastapi_app.include_router(smoke_router)
    fastapi_app.include_router(ssl_router)
    fastapi_app.add_middleware(SecurityHeadersMiddleware, csp_policy=CONTENT_SECURITY_POLICY)
    fastapi_app.add_middleware(HostAllowlistMiddleware, allowed_hosts=hosts)
    return fastapi_app


__all__ = [
    "CONTENT_SECURITY_POLICY",
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DbAndMediaOps",
    "DockerManager",
    "DockerPtyExecClient",
    "HistoryStore",
    "HostAllowlistMiddleware",
    "LoadTestManager",
    "MailpitClient",
    "ProfilerManager",
    "ProjectStore",
    "REPO_ROOT",
    "SecurityHeadersMiddleware",
    "SessionAuth",
    "ToxiproxyClient",
    "WEBUI_DIR",
    "WorkerInspector",
    "WsTicketStore",
    "app",
    "create_app",
    "require_auth",
]

app = create_app()
