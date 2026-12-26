"""In-process streaming ASGI proxy recorder supporting 50MB+ spools, WS, and SSE pass-through."""

from __future__ import annotations

import asyncio
import re
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from localprod.config.paths import safe_join
from localprod.models import FlowDefinition
from localprod.recorder.scrubber import (
    FlowScrubber,
    is_static_noise_path,
    sanitize_upload_filename,
)

DEFAULT_RECORDER_PORT: Final[int] = 8788
DEFAULT_RECORDER_UPSTREAM: Final[str] = f"recorder:{DEFAULT_RECORDER_PORT}"
SPOOL_MAX_BYTES: Final[int] = 1024 * 1024  # 1 MiB RAM threshold before spilling to temp file
STREAM_CHUNK_BYTES: Final[int] = 64 * 1024
MAX_CAPTURED_EVENTS: Final[int] = 500
MAX_SNIPPET_BYTES: Final[int] = 8 * 1024
_CONTENT_DISP_FILE_RE: Final[re.Pattern[str]] = re.compile(r'filename="([^"]+)"', re.IGNORECASE)

WsRelayFn = Callable[[Scope, Receive, Send, str], Awaitable[None]]


class RecorderProxyApp:
    """Transparent ASGI proxy capturing HTTP traffic in memory with streaming uploads."""

    def __init__(
        self,
        upstream_url: str,
        *,
        recordings_dir: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        ws_relay: WsRelayFn | None = None,
        spool_max_bytes: int = SPOOL_MAX_BYTES,
        downstream_ws_app: ASGIApp | None = None,
    ) -> None:
        self.upstream_url: str = upstream_url.rstrip("/")
        self.recordings_dir: Path | None = (
            Path(recordings_dir).expanduser().resolve(strict=False)
            if recordings_dir is not None
            else None
        )
        self._transport: httpx.AsyncBaseTransport | None = transport
        self._ws_relay: WsRelayFn | None = ws_relay
        self._downstream_ws_app: ASGIApp | None = downstream_ws_app
        self.spool_max_bytes: int = int(spool_max_bytes)
        self.events: list[dict[str, Any]] = []
        self.last_request_rolled_over: bool = False
        self._upload_counter: int = 0

    def reset(self) -> None:
        """Clear in-memory captured events."""
        self.events.clear()
        self._upload_counter = 0

    def drain_scrubbed_flow(
        self,
        scrubber: FlowScrubber,
        *,
        flow_id: str | None = None,
        name: str = "Recorded Flow",
    ) -> tuple[FlowDefinition, dict[str, Any]]:
        """Drain in-memory events and scrub strictly in memory before returning."""
        snapshot = list(self.events)
        self.events.clear()
        return scrubber.scrub_raw_events(snapshot, flow_id=flow_id, name=name, source="recorded")

    def _record_event(self, event: dict[str, Any]) -> None:
        """Store an in-memory event while enforcing bounded ring capacity."""
        self.events.append(event)
        if len(self.events) > MAX_CAPTURED_EVENTS:
            del self.events[:-MAX_CAPTURED_EVENTS]

    def _extract_upload_if_applicable(
        self,
        path_with_query: str,
        headers: list[tuple[str, str]],
        spool: tempfile.SpooledTemporaryFile[bytes],
        body_len: int,
    ) -> str | None:
        """Extract binary uploads into `recordings_dir/files/<safe_name>` when configured."""
        if body_len <= 0 or self.recordings_dir is None:
            return None

        ct_low = ""
        x_filename = ""
        for name, val in headers:
            low = name.lower()
            if low == "content-type":
                ct_low = val.lower()
            elif low == "x-upload-filename":
                x_filename = val

        split = urlsplit(path_with_query)
        params = parse_qs(split.query, keep_blank_values=True)
        is_upload = "multipart/form-data" in ct_low or split.path.startswith("/upload")
        if not is_upload:
            return None

        raw_name = params.get("name", [None])[0] or x_filename or None
        if not raw_name and "multipart/form-data" in ct_low:
            spool.seek(0)
            head = spool.read(min(body_len, 4096)).decode("latin-1", errors="ignore")
            match = _CONTENT_DISP_FILE_RE.search(head)
            if match:
                raw_name = match.group(1)

        self._upload_counter += 1
        safe_name = sanitize_upload_filename(
            unquote(str(raw_name)) if raw_name else None,
            fallback=f"upload-{self._upload_counter}.bin",
        )
        files_dir = safe_join(self.recordings_dir, "files")
        files_dir.mkdir(parents=True, exist_ok=True)
        target = safe_join(files_dir, safe_name)

        spool.seek(0)
        with target.open("wb") as handle:
            while True:
                chunk = spool.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                handle.write(chunk)
        spool.seek(0)
        return safe_name

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Dispatch HTTP, SSE, and WebSocket scopes transparently."""
        scope_type = scope.get("type")
        if scope_type == "websocket":
            if self._ws_relay is not None:
                await self._ws_relay(scope, receive, send, self.upstream_url)
                return
            if self._downstream_ws_app is not None:
                await self._downstream_ws_app(scope, receive, send)
                return
            await send({"type": "websocket.close", "code": 1000})
            return

        if scope_type != "http":
            return

        method = str(scope.get("method") or "GET").upper()
        raw_path = str(scope.get("path") or "/")
        raw_query = scope.get("query_string") or b""
        query_str = raw_query.decode("latin-1") if isinstance(raw_query, bytes) else str(raw_query)
        path_with_query = f"{raw_path}?{query_str}" if query_str else raw_path
        target_url = f"{self.upstream_url}{path_with_query}"

        raw_headers = scope.get("headers") or []
        req_headers: list[tuple[str, str]] = [
            (k.decode("latin-1"), v.decode("latin-1"))
            for k, v in raw_headers
            if k.lower() not in {b"host", b"content-length"}
        ]
        all_req_headers: list[tuple[str, str]] = [
            (k.decode("latin-1"), v.decode("latin-1")) for k, v in raw_headers
        ]

        spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(
            max_size=self.spool_max_bytes
        )
        body_len = 0
        try:
            more_body = True
            while more_body:
                message: Message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if chunk:
                    spool.write(chunk)
                    body_len += len(chunk)
                more_body = bool(message.get("more_body", False))

            self.last_request_rolled_over = bool(getattr(spool, "_rolled", False))
            upload_fixture = self._extract_upload_if_applicable(
                path_with_query, all_req_headers, spool, body_len
            )

            req_snippet = ""
            if upload_fixture is None and body_len > 0:
                spool.seek(0)
                req_snippet = spool.read(min(body_len, MAX_SNIPPET_BYTES)).decode(
                    "utf-8", errors="replace"
                )
            spool.seek(0)

            async def _stream_request_body() -> Any:
                while True:
                    piece = spool.read(STREAM_CHUNK_BYTES)
                    if not piece:
                        break
                    yield piece
                    await asyncio.sleep(0)

            client_kwargs: dict[str, Any] = {"follow_redirects": False, "timeout": 60.0}
            if self._transport is not None:
                client_kwargs["transport"] = self._transport

            content_arg: Any = _stream_request_body() if body_len > 0 else b""
            async with httpx.AsyncClient(**client_kwargs) as client:
                async with client.stream(
                    method,
                    target_url,
                    headers=req_headers,
                    content=content_arg,
                ) as upstream_resp:
                    resp_headers: list[tuple[str, str]] = [
                        (k, v)
                        for k, v in upstream_resp.headers.items()
                        if k.lower() not in {"transfer-encoding", "content-encoding"}
                    ]
                    raw_out_headers = [
                        (k.encode("latin-1"), v.encode("latin-1")) for k, v in resp_headers
                    ]
                    await send(
                        {
                            "type": "http.response.start",
                            "status": upstream_resp.status_code,
                            "headers": raw_out_headers,
                        }
                    )

                    resp_ct = upstream_resp.headers.get("content-type", "").lower()
                    is_sse = "text/event-stream" in resp_ct
                    resp_buf = bytearray()

                    async for out_chunk in upstream_resp.aiter_bytes(STREAM_CHUNK_BYTES):
                        if not out_chunk:
                            continue
                        if not is_sse and len(resp_buf) < MAX_SNIPPET_BYTES:
                            need = MAX_SNIPPET_BYTES - len(resp_buf)
                            resp_buf.extend(out_chunk[:need])
                        await send(
                            {
                                "type": "http.response.body",
                                "body": out_chunk,
                                "more_body": True,
                            }
                        )

                    await send(
                        {
                            "type": "http.response.body",
                            "body": b"",
                            "more_body": False,
                        }
                    )

                    if not is_static_noise_path(path_with_query):
                        self._record_event(
                            {
                                "method": method,
                                "path": path_with_query,
                                "status_code": upstream_resp.status_code,
                                "request_headers": all_req_headers,
                                "response_headers": list(upstream_resp.headers.items()),
                                "request_body": req_snippet,
                                "response_body": resp_buf.decode("utf-8", errors="replace"),
                                "upload_fixture": upload_fixture,
                                "timestamp_ms": int(time.time() * 1000),
                            }
                        )
        finally:
            try:
                spool.close()
            except OSError:
                pass


def create_recorder_app(
    upstream_url: str,
    *,
    recordings_dir: Path | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    ws_relay: WsRelayFn | None = None,
    spool_max_bytes: int = SPOOL_MAX_BYTES,
    downstream_ws_app: ASGIApp | None = None,
) -> RecorderProxyApp:
    """Construct a `RecorderProxyApp` ASGI instance."""
    return RecorderProxyApp(
        upstream_url,
        recordings_dir=recordings_dir,
        transport=transport,
        ws_relay=ws_relay,
        spool_max_bytes=spool_max_bytes,
        downstream_ws_app=downstream_ws_app,
    )


__all__ = [
    "DEFAULT_RECORDER_PORT",
    "DEFAULT_RECORDER_UPSTREAM",
    "MAX_CAPTURED_EVENTS",
    "MAX_SNIPPET_BYTES",
    "RecorderProxyApp",
    "SPOOL_MAX_BYTES",
    "STREAM_CHUNK_BYTES",
    "create_recorder_app",
]
