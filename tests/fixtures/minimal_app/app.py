"""Minimal stdlib HTTP test target supporting graceful SIGTERM draining and parity probes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import FrameType
from typing import Any, Final
from urllib.parse import parse_qs, unquote, urlsplit

SAFE_FILENAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
MAX_UPLOAD_BYTES: Final[int] = 128 * 1024 * 1024
STREAM_CHUNK_BYTES: Final[int] = 64 * 1024
DEFAULT_STATIC_TEXT: Final[bytes] = b"localprod-minimal-static-asset\n"


def is_debug_enabled() -> bool:
    """Return True when the `DEBUG` environment variable is explicitly truthy."""
    return os.environ.get("DEBUG", "").strip().lower() in {"1", "true", "yes", "on"}


def is_safe_filename(name: str) -> bool:
    """Return True only for single-segment safe filenames free of path traversal."""
    if not name or ".." in name or "/" in name or "\\" in name or "\x00" in name:
        return False
    return SAFE_FILENAME_PATTERN.fullmatch(name) is not None


class GracefulHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP server tracking active requests for clean SIGTERM draining."""

    daemon_threads = False
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        static_dir: Path,
        media_dir: Path,
        shared_media_dir: Path | None = None,
    ) -> None:
        super().__init__(server_address, handler_cls)
        self.static_dir: Path = static_dir
        self.media_dir: Path = media_dir
        self.shared_media_dir: Path | None = shared_media_dir
        self.draining = threading.Event()
        self._cond = threading.Condition()
        self._inflight: int = 0

    def begin_request(self) -> None:
        """Increment the in-flight request counter."""
        with self._cond:
            self._inflight += 1

    def end_request(self) -> None:
        """Decrement the in-flight request counter and notify drain waiters."""
        with self._cond:
            self._inflight = max(0, self._inflight - 1)
            if self._inflight == 0:
                self._cond.notify_all()

    def wait_for_inflight(self, timeout_s: float = 9.0) -> int:
        """Wait until all active requests finish or `timeout_s` elapses."""
        deadline = time.monotonic() + timeout_s
        with self._cond:
            while self._inflight > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(timeout=remaining)
            return self._inflight


class MinimalAppHandler(BaseHTTPRequestHandler):
    """HTTP handler implementing LocalProd Smoke, Audit, Recorder, and Profiler test routes."""

    server_version = "LocalProdMinimal/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def app_server(self) -> GracefulHTTPServer:
        """Typed accessor for the owning `GracefulHTTPServer`."""
        assert isinstance(self.server, GracefulHTTPServer)
        return self.server

    def log_message(self, fmt: str, *args: Any) -> None:
        """Emit compact single-line access logs flushed immediately for `docker logs`."""
        msg = fmt % args if args else fmt
        print(f"[minimal_app] {self.address_string()} {msg}", flush=True)

    def _forwarded_proto(self) -> str:
        """Return normalized `X-Forwarded-Proto` header (defaults to `http`)."""
        raw = self.headers.get("X-Forwarded-Proto", "http")
        return raw.split(",", 1)[0].strip().lower() or "http"

    def _send_bytes(
        self,
        status_code: int,
        body: bytes,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        """Write a complete HTTP response with explicit `Content-Length`."""
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra_headers:
            for key, val in extra_headers.items():
                self.send_header(key, val)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(
        self,
        status_code: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        """Serialize `payload` as UTF-8 JSON and send the HTTP response."""
        encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        self._send_bytes(status_code, encoded, extra_headers=extra_headers)

    def _parse_clamped_int(
        self,
        query_params: dict[str, list[str]],
        key: str,
        *,
        default: int,
        minimum: int,
        maximum: int,
    ) -> int | None:
        """Parse and clamp an integer query parameter, returning `None` if malformed."""
        raw_values = query_params.get(key)
        if not raw_values:
            return default
        try:
            parsed = int(raw_values[0])
        except ValueError:
            return None
        return max(minimum, min(maximum, parsed))

    def do_GET(self) -> None:
        """Dispatch GET routes while tracking in-flight request draining."""
        self.app_server.begin_request()
        try:
            self._handle_get()
        finally:
            self.app_server.end_request()

    def do_POST(self) -> None:
        """Dispatch POST routes while tracking in-flight request draining."""
        self.app_server.begin_request()
        try:
            self._handle_post()
        finally:
            self.app_server.end_request()

    def _handle_get(self) -> None:
        """Route GET requests across health, static, media, slow, cookie, and burn endpoints."""
        split = urlsplit(self.path)
        route_path = split.path
        params = parse_qs(split.query, keep_blank_values=True)
        proto = self._forwarded_proto()
        debug_active = is_debug_enabled()

        if route_path == "/":
            payload: dict[str, Any] = {
                "service": "localprod-minimal-app",
                "status": "draining" if self.app_server.draining.is_set() else "ok",
                "x_forwarded_proto": proto,
                "host": self.headers.get("Host", ""),
                "debug": debug_active,
            }
            if debug_active:
                payload["debug_banner"] = "DEBUG=True (development diagnostics enabled)"
            self._send_json(200, payload)
            return

        if route_path in {"/health", "/healthz"}:
            self._send_json(200, {"status": "ok"})
            return

        if route_path == "/static/app.txt":
            static_file = self.app_server.static_dir / "app.txt"
            data = static_file.read_bytes() if static_file.is_file() else DEFAULT_STATIC_TEXT
            self._send_bytes(
                200,
                data,
                content_type="text/plain; charset=utf-8",
                extra_headers={"Cache-Control": "public, max-age=3600"},
            )
            return

        if route_path.startswith("/media/"):
            raw_name = unquote(route_path.removeprefix("/media/"))
            if not is_safe_filename(raw_name):
                self._send_json(400, {"error": "invalid_filename"})
                return
            candidate = self.app_server.media_dir / raw_name
            if not candidate.is_file() and self.app_server.shared_media_dir is not None:
                shared_candidate = self.app_server.shared_media_dir / raw_name
                if shared_candidate.is_file():
                    candidate = shared_candidate
            if not candidate.is_file():
                self._send_json(404, {"error": "not_found", "filename": raw_name})
                return
            self._send_bytes(
                200,
                candidate.read_bytes(),
                content_type="application/octet-stream",
            )
            return

        if route_path == "/slow":
            ms = self._parse_clamped_int(params, "ms", default=200, minimum=0, maximum=5000)
            if ms is None:
                self._send_json(400, {"error": "invalid_ms"})
                return
            if ms > 0:
                time.sleep(ms / 1000.0)
            self._send_json(200, {"status": "ok", "slept_ms": ms})
            return

        if route_path == "/headers":
            headers_map = {key.lower(): val for key, val in self.headers.items()}
            self._send_json(
                200,
                {
                    "headers": headers_map,
                    "x_forwarded_proto": proto,
                },
            )
            return

        if route_path == "/set-cookie":
            cookie_parts = ["session=localprod-demo", "Path=/", "HttpOnly", "SameSite=Lax"]
            is_https = proto == "https"
            if is_https:
                cookie_parts.append("Secure")
            self._send_json(
                200,
                {"cookie_set": True, "secure": is_https},
                extra_headers={"Set-Cookie": "; ".join(cookie_parts)},
            )
            return

        if route_path == "/500":
            if debug_active:
                trace_text = (
                    "Traceback (most recent call last):\n"
                    '  File "/app/app.py", line 250, in _handle_get\n'
                    "    raise RuntimeError('Simulated debug failure')\n"
                    "RuntimeError: Simulated debug failure (DEBUG=True)\n"
                )
                self._send_json(500, {"error": "internal_server_error", "traceback": trace_text})
            else:
                self._send_json(500, {"error": "internal_server_error"})
            return

        if route_path == "/cpu-burn":
            ms = self._parse_clamped_int(params, "ms", default=100, minimum=0, maximum=2000)
            if ms is None:
                self._send_json(400, {"error": "invalid_ms"})
                return
            deadline = time.perf_counter() + (ms / 1000.0)
            digest = b"localprod"
            iterations = 0
            while time.perf_counter() < deadline:
                digest = hashlib.sha256(digest).digest()
                iterations += 1
            self._send_json(
                200,
                {"status": "ok", "burned_ms": ms, "iterations": iterations},
            )
            return

        if route_path == "/echo-secret":
            self._send_json(
                200,
                {
                    "has_authorization": bool(self.headers.get("Authorization")),
                    "authorization_echo": self.headers.get("Authorization", ""),
                    "cookie_echo": self.headers.get("Cookie", ""),
                    "secret_header_echo": self.headers.get("X-Api-Secret", ""),
                    "query": {k: v[0] if v else "" for k, v in params.items()},
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": route_path})

    def _drain_body(self, remaining: int) -> None:
        """Read and discard up to `remaining` bytes so TCP clients receive clean HTTP replies."""
        left = max(0, min(remaining, STREAM_CHUNK_BYTES * 4))
        while left > 0:
            chunk = self.rfile.read(min(STREAM_CHUNK_BYTES, left))
            if not chunk:
                break
            left -= len(chunk)

    def _handle_post(self) -> None:
        """Handle streaming uploads to `/upload` with strict filename traversal protection."""
        split = urlsplit(self.path)
        if split.path != "/upload":
            self._send_json(404, {"error": "not_found", "path": split.path})
            return

        params = parse_qs(split.query, keep_blank_values=True)
        raw_length = self.headers.get("Content-Length", "0").strip()
        try:
            content_length = int(raw_length)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return

        if content_length < 0 or content_length > MAX_UPLOAD_BYTES:
            self._send_json(413, {"error": "payload_too_large", "max_bytes": MAX_UPLOAD_BYTES})
            return

        raw_name = (
            params.get("name", [None])[0]
            or self.headers.get("X-Upload-Filename")
            or "upload.bin"
        )
        filename = unquote(str(raw_name)).strip()
        if not is_safe_filename(filename):
            self._drain_body(content_length)
            self._send_json(400, {"error": "invalid_filename"})
            return

        target_path = self.app_server.media_dir / filename
        shared_target: Path | None = None
        if (
            self.app_server.shared_media_dir is not None
            and self.app_server.shared_media_dir.is_dir()
            and os.access(self.app_server.shared_media_dir, os.W_OK)
        ):
            shared_target = self.app_server.shared_media_dir / filename

        remaining = content_length
        written = 0
        shared_handle = shared_target.open("wb") if shared_target is not None else None
        try:
            with target_path.open("wb") as handle:
                while remaining > 0:
                    chunk = self.rfile.read(min(STREAM_CHUNK_BYTES, remaining))
                    if not chunk:
                        break
                    handle.write(chunk)
                    if shared_handle is not None:
                        shared_handle.write(chunk)
                    written += len(chunk)
                    remaining -= len(chunk)
        finally:
            if shared_handle is not None:
                shared_handle.close()

        self._send_json(
            201,
            {
                "status": "uploaded",
                "filename": filename,
                "bytes": written,
            },
        )


def _ensure_directories() -> tuple[Path, Path, Path | None]:
    """Ensure `/app/static` and `/app/media` (or local fallbacks) exist and seed `app.txt`."""
    base_dir = Path(os.environ.get("MINIMAL_APP_ROOT", "/app"))
    if not base_dir.exists():
        base_dir = Path(__file__).resolve().parent

    static_dir = base_dir / "static"
    media_dir = base_dir / "media"
    static_dir.mkdir(parents=True, exist_ok=True)
    media_dir.mkdir(parents=True, exist_ok=True)

    static_asset = static_dir / "app.txt"
    if not static_asset.is_file():
        static_asset.write_bytes(DEFAULT_STATIC_TEXT)

    srv_static = Path("/srv/static")
    if srv_static.is_dir() and os.access(srv_static, os.W_OK):
        srv_asset = srv_static / "app.txt"
        if not srv_asset.is_file():
            srv_asset.write_bytes(DEFAULT_STATIC_TEXT)

    srv_media = Path("/srv/media")
    shared_media = srv_media if srv_media.is_dir() else None
    return static_dir, media_dir, shared_media


def main() -> int:
    """Start the HTTP server on `0.0.0.0:${PORT:-8000}` and drain cleanly on `SIGTERM`."""
    port = int(os.environ.get("PORT", "8000"))
    static_dir, media_dir, shared_media = _ensure_directories()

    server = GracefulHTTPServer(
        ("0.0.0.0", port),
        MinimalAppHandler,
        static_dir=static_dir,
        media_dir=media_dir,
        shared_media_dir=shared_media,
    )

    def _handle_shutdown_signal(signum: int, _frame: FrameType | None) -> None:
        if server.draining.is_set():
            return
        sig_name = signal.Signals(signum).name
        print(f"[minimal_app] received {sig_name}; draining active requests...", flush=True)
        server.draining.set()
        threading.Thread(target=server.shutdown, name="sigterm-shutdown", daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_shutdown_signal)
    signal.signal(signal.SIGINT, _handle_shutdown_signal)

    print(f"[minimal_app] listening on 0.0.0.0:{port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        leftover = server.wait_for_inflight(timeout_s=9.0)
        server.server_close()
        print(f"[minimal_app] shutdown complete (leftover_inflight={leftover})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
