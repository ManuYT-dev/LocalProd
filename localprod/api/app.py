"""Minimal FastAPI static server with Host allowlist and strict CSP."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Final

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from localprod import __version__

DEFAULT_HOST: Final[str] = "127.0.0.1"
DEFAULT_PORT: Final[int] = 8787
CONTENT_SECURITY_POLICY: Final[str] = (
    "default-src 'self'; script-src 'self' 'unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:"
)
REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent.parent
WEBUI_DIR: Final[Path] = REPO_ROOT / "webui"


class HostAllowlistMiddleware:
    """Pure ASGI middleware rejecting requests whose Host header is not allowlisted."""

    def __init__(self, app: ASGIApp, allowed_hosts: frozenset[str]) -> None:
        self.app = app
        self.allowed_hosts = frozenset(h.strip().lower() for h in allowed_hosts)

    def _extract_host(self, scope: Scope) -> str:
        """Extract and normalize the HTTP/WebSocket Host header value."""
        for raw_key, raw_value in scope.get("headers", []):
            if raw_key.lower() == b"host":
                return raw_value.decode("latin-1").strip().lower()
        return ""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Enforce the Host allowlist on both HTTP and WebSocket connections."""
        scope_type = scope.get("type")
        if scope_type not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        host_value = self._extract_host(scope)
        if host_value not in self.allowed_hosts:
            if scope_type == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return

            body = json.dumps({"detail": "Forbidden host header"}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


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


def create_app(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    webui_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the LocalProd FastAPI application."""
    _ = host
    resolved_webui = (webui_dir or WEBUI_DIR).resolve()
    hosts = (
        frozenset(allowed_hosts)
        if allowed_hosts is not None
        else frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})
    )

    fastapi_app = FastAPI(
        title="LocalProd",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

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
    async def index() -> FileResponse:
        """Serve the offline Mission Control UI shell."""
        return FileResponse(resolved_webui / "index.html", media_type="text/html")

    @fastapi_app.get("/api/health")
    async def health() -> dict[str, str]:
        """Return service health and application version."""
        return {"status": "ok", "version": __version__}

    fastapi_app.add_middleware(SecurityHeadersMiddleware, csp_policy=CONTENT_SECURITY_POLICY)
    fastapi_app.add_middleware(HostAllowlistMiddleware, allowed_hosts=hosts)
    return fastapi_app


app = create_app()
