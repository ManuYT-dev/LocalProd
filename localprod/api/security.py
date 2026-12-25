"""Hardened local self-security primitives for LocalProd's loopback Web UI and WebSockets."""

from __future__ import annotations

import getpass
import hmac
import json
import logging
import os
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from fastapi import HTTPException, Request, status
from starlette.types import ASGIApp, Receive, Scope, Send

logger = logging.getLogger(__name__)

TOKEN_HEADER_NAME: Final[str] = "X-LocalProd-Token"
CSRF_HEADER_NAME: Final[str] = "X-LocalProd-CSRF"
CSRF_COOKIE_NAME: Final[str] = "localprod_csrf"
DEFAULT_WS_TICKET_TTL_S: Final[float] = 30.0
LOCALPROD_HOME_ENV: Final[str] = "LOCALPROD_HOME"
SESSION_TOKEN_FILENAME: Final[str] = "session.token"


def resolve_localprod_home(localprod_home: Path | None = None) -> Path:
    """Resolve the LocalProd state directory, honoring `LOCALPROD_HOME` when set."""
    if localprod_home is not None:
        return localprod_home.expanduser().resolve()
    env_home = os.environ.get(LOCALPROD_HOME_ENV, "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".localprod").resolve()


def _current_windows_user() -> str:
    """Return the best-effort current Windows user principal for `icacls` grants."""
    username = os.environ.get("USERNAME", "").strip()
    if not username:
        try:
            username = getpass.getuser()
        except Exception:
            username = ""
    return username


def write_owner_only_file(path: Path, content: str) -> None:
    """Write UTF-8 LF text to `path` and restrict permissions to the current owner.

    On POSIX systems, enforces mode `0o600`. On Windows, writes the file and attempts
    to restrict NTFS ACLs via `icacls`; mapped SMB/NAS shares that reject NTFS ACL updates
    log a warning rather than crashing.
    """
    target = path.expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)

    if sys.platform != "win32":
        fd = os.open(
            str(target),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.chmod(target, 0o600)
        return

    with target.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)

    user = _current_windows_user()
    if not user:
        logger.warning("Skipping Windows ACL restriction for %s: current user unknown.", target)
        return

    try:
        result = subprocess.run(
            [
                "icacls",
                str(target),
                "/inheritance:r",
                "/grant:r",
                f"{user}:(R,W)",
            ],
            capture_output=True,
            text=True,
            shell=False,
            timeout=5.0,
            check=False,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            logger.warning(
                "Could not restrict Windows ACLs on %s (exit %s, likely SMB/NAS volume): %s",
                target,
                result.returncode,
                detail,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("Could not invoke icacls for %s: %s", target, exc)


class HostAllowlistMiddleware:
    """Pure ASGI middleware rejecting HTTP/WebSocket requests with non-allowlisted Host headers."""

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


class SessionAuth:
    """Per-launch token, CSRF, and Origin authentication manager for LocalProd."""

    def __init__(
        self,
        *,
        port: int = 8787,
        localprod_home: Path | None = None,
        allowed_origins: set[str] | frozenset[str] | None = None,
        token: str | None = None,
        csrf_token: str | None = None,
    ) -> None:
        self.token: str = token if token is not None else secrets.token_urlsafe(32)
        self.csrf_token: str = csrf_token if csrf_token is not None else secrets.token_urlsafe(24)
        self.localprod_home: Path = resolve_localprod_home(localprod_home)
        self.token_path: Path = self.localprod_home / SESSION_TOKEN_FILENAME
        raw_origins = (
            allowed_origins
            if allowed_origins is not None
            else {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        )
        self.allowed_origins: frozenset[str] = frozenset(
            origin.strip().lower() for origin in raw_origins
        )

    def persist(self) -> Path:
        """Persist the launch session token to an owner-only file under `localprod_home`."""
        write_owner_only_file(self.token_path, f"{self.token}\n")
        return self.token_path

    def verify_token(self, provided_token: str | None) -> bool:
        """Verify `X-LocalProd-Token` using constant-time comparison."""
        if not provided_token:
            return False
        return hmac.compare_digest(provided_token, self.token)

    def verify_csrf(self, header_csrf: str | None, cookie_csrf: str | None) -> bool:
        """Verify `X-LocalProd-CSRF` against session CSRF token and optional cookie."""
        if not header_csrf:
            return False
        if not hmac.compare_digest(header_csrf, self.csrf_token):
            return False
        if cookie_csrf is not None and not hmac.compare_digest(header_csrf, cookie_csrf):
            return False
        return True

    def verify_origin(self, origin: str | None) -> bool:
        """Verify the HTTP `Origin` header against loopback allowlist whenever present."""
        if not origin:
            return True
        return origin.strip().lower() in self.allowed_origins

    def validate_mutating_request(self, request: Request) -> None:
        """Validate Origin, X-LocalProd-Token, and CSRF headers for mutating HTTP requests."""
        origin = request.headers.get("origin")
        if not self.verify_origin(origin):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: origin is not allowlisted",
            )

        provided_token = request.headers.get(TOKEN_HEADER_NAME)
        if not self.verify_token(provided_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: invalid or missing X-LocalProd-Token",
            )

        header_csrf = request.headers.get(CSRF_HEADER_NAME)
        cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME)
        if not self.verify_csrf(header_csrf, cookie_csrf):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: invalid or missing CSRF token",
            )


class WsTicketStore:
    """Thread-safe in-memory store for single-use, short-lived WebSocket auth tickets."""

    def __init__(
        self,
        *,
        ttl_s: float = DEFAULT_WS_TICKET_TTL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_s: float = float(ttl_s)
        self._clock: Callable[[], float] = clock
        self._lock = threading.Lock()
        self._tickets: dict[str, tuple[str, float]] = {}

    def _prune_expired_locked(self, now: float) -> None:
        """Remove expired tickets while holding `self._lock`."""
        expired = [key for key, (_, expires_at) in self._tickets.items() if now >= expires_at]
        for key in expired:
            del self._tickets[key]

    def issue(self, scope: str = "shell") -> dict[str, Any]:
        """Issue a single-use WebSocket ticket bound to `scope` with configured TTL."""
        normalized_scope = scope.strip() or "shell"
        ticket = secrets.token_urlsafe(24)
        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)
            self._tickets[ticket] = (normalized_scope, now + self._ttl_s)
        return {
            "ticket": ticket,
            "expires_in_s": int(self._ttl_s),
            "scope": normalized_scope,
        }

    def consume(self, ticket: str | None, scope: str | None = None) -> bool:
        """Atomically consume a valid, unexpired ticket (rejecting reuse or wrong scope)."""
        if not ticket:
            return False
        with self._lock:
            now = self._clock()
            self._prune_expired_locked(now)
            entry = self._tickets.get(ticket)
            if entry is None:
                return False
            ticket_scope, expires_at = entry
            if now >= expires_at:
                self._tickets.pop(ticket, None)
                return False
            if scope is not None and ticket_scope != scope:
                return False
            del self._tickets[ticket]
            return True

    @staticmethod
    def validate_ws_origin(
        origin: str | None,
        allowed_origins: set[str] | frozenset[str],
    ) -> bool:
        """Validate WebSocket `Origin` strictly against the configured loopback origin allowlist."""
        if not origin:
            return False
        normalized_allowed = {item.strip().lower() for item in allowed_origins}
        return origin.strip().lower() in normalized_allowed


def require_auth(request: Request) -> SessionAuth:
    """FastAPI dependency enforcing token, CSRF, and Origin checks on mutating endpoints."""
    session_auth: SessionAuth | None = getattr(request.app.state, "session_auth", None)
    if session_auth is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: session authentication is not initialized",
        )
    session_auth.validate_mutating_request(request)
    return session_auth
