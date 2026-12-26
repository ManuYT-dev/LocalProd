"""Self-contained stdlib asyncio streaming HTTP/WS/SSE recorder sidecar script."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from localprod.config.paths import safe_join

RECORDER_SIDECAR_FILENAME: Final[str] = "recorder_sidecar.py"

RECORDER_SIDECAR_SCRIPT: Final[str] = '''"""LocalProd transparent HTTP/WS/SSE recorder sidecar.

Events remain strictly in memory until drained and scrubbed by FlowScrubber on the host.
No raw unredacted request/response JSON is ever written to disk.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

STREAM_CHUNK = 64 * 1024
SPOOL_MAX_BYTES = 1024 * 1024
MAX_EVENTS = 500
MAX_SNIPPET_BYTES = 8 * 1024
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
CONTENT_DISP_FILE_RE = re.compile(r'filename="([^"]+)"', re.IGNORECASE)

STATIC_EXTS = {
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
    ".mp4",
    ".webm",
    ".ts",
    ".m4s",
}


def sanitize_name(raw_name: str | None, fallback: str = "upload.bin") -> str:
    candidate = str(raw_name or "").replace("\\\\", "/").rsplit("/", 1)[-1].strip()
    candidate = candidate.replace("\\x00", "")
    cleaned = SAFE_NAME_RE.sub("_", candidate).strip("._-")
    if not cleaned or ".." in cleaned:
        return fallback
    return cleaned[:120] or fallback


def is_static_noise(raw_path: str) -> bool:
    p = urlsplit(raw_path or "/").path.lower()
    return any(p.endswith(ext) for ext in STATIC_EXTS)


def parse_upstream(spec: str) -> tuple[str, int]:
    host, _, raw_port = spec.rpartition(":")
    if not host or not raw_port:
        return "app", 8000
    return host.strip("[]"), int(raw_port)


class RecorderState:
    def __init__(self, upstream_host: str, upstream_port: int, files_dir: Path) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.files_dir = files_dir
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.events: list[dict[str, object]] = []
        self.upload_counter = 0

    def add_event(self, event: dict[str, object]) -> None:
        self.events.append(event)
        if len(self.events) > MAX_EVENTS:
            del self.events[:-MAX_EVENTS]

    def drain_events(self) -> list[dict[str, object]]:
        out = list(self.events)
        self.events.clear()
        return out


async def _read_headers(
    reader: asyncio.StreamReader,
) -> tuple[str, list[tuple[str, str]]] | None:
    try:
        raw_head = await reader.readuntil(b"\\r\\n\\r\\n")
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError):
        return None
    text = raw_head.decode("latin-1", errors="replace")
    lines = text.split("\\r\\n")
    start_line = lines[0].strip() if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return start_line, headers


def _header_get(headers: list[tuple[str, str]], name: str) -> str:
    low = name.lower()
    for k, v in headers:
        if k.lower() == low:
            return v
    return ""


async def _relay_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(STREAM_CHUNK)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, OSError):
        pass


async def _read_request_body_to_spool(
    reader: asyncio.StreamReader,
    headers: list[tuple[str, str]],
) -> tuple[tempfile.SpooledTemporaryFile[bytes], int]:
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(
        max_size=SPOOL_MAX_BYTES
    )
    total = 0
    te = _header_get(headers, "transfer-encoding").lower()
    if "chunked" in te:
        while True:
            size_line = await reader.readline()
            if not size_line:
                break
            size_token = size_line.split(b";", 1)[0].strip()
            try:
                chunk_len = int(size_token, 16)
            except ValueError:
                break
            if chunk_len == 0:
                while True:
                    trailer = await reader.readline()
                    if not trailer or trailer in (b"\\r\\n", b"\\n"):
                        break
                break
            remaining = chunk_len
            while remaining > 0:
                data = await reader.readexactly(min(STREAM_CHUNK, remaining))
                spool.write(data)
                total += len(data)
                remaining -= len(data)
            await reader.readexactly(2)
        spool.seek(0)
        return spool, total

    raw_len = _header_get(headers, "content-length")
    try:
        content_len = int(raw_len) if raw_len else 0
    except ValueError:
        content_len = 0
    remaining = max(0, content_len)
    while remaining > 0:
        data = await reader.read(min(STREAM_CHUNK, remaining))
        if not data:
            break
        spool.write(data)
        total += len(data)
        remaining -= len(data)
    spool.seek(0)
    return spool, total


def _extract_upload_file(
    state: RecorderState,
    path: str,
    headers: list[tuple[str, str]],
    spool: tempfile.SpooledTemporaryFile[bytes],
    body_len: int,
) -> str | None:
    if body_len <= 0:
        return None
    ct = _header_get(headers, "content-type").lower()
    split = urlsplit(path)
    params = parse_qs(split.query, keep_blank_values=True)
    is_upload_route = "multipart/form-data" in ct or split.path.startswith("/upload")
    if not is_upload_route:
        return None

    raw_name = params.get("name", [None])[0] or _header_get(headers, "x-upload-filename")
    if not raw_name and "multipart/form-data" in ct:
        spool.seek(0)
        preview = spool.read(min(body_len, 4096)).decode("latin-1", errors="ignore")
        match = CONTENT_DISP_FILE_RE.search(preview)
        if match:
            raw_name = match.group(1)

    state.upload_counter += 1
    safe_name = sanitize_name(
        unquote(str(raw_name)) if raw_name else None,
        fallback=f"upload-{state.upload_counter}.bin",
    )
    target = state.files_dir / safe_name
    spool.seek(0)
    with target.open("wb") as out_handle:
        while True:
            chunk = spool.read(STREAM_CHUNK)
            if not chunk:
                break
            out_handle.write(chunk)
    spool.seek(0)
    return safe_name


async def _send_json_response(
    writer: asyncio.StreamWriter,
    status_code: int,
    payload: object,
) -> None:
    body = (json.dumps(payload) + "\\n").encode("utf-8")
    reason = "OK" if status_code == 200 else "Forbidden"
    head = (
        f"HTTP/1.1 {status_code} {reason}\\r\\n"
        "Content-Type: application/json\\r\\n"
        f"Content-Length: {len(body)}\\r\\n"
        "Connection: close\\r\\n\\r\\n"
    ).encode("ascii")
    writer.write(head + body)
    await writer.drain()


async def handle_client(
    state: RecorderState,
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    up_writer: asyncio.StreamWriter | None = None
    spool: tempfile.SpooledTemporaryFile[bytes] | None = None
    try:
        parsed_req = await _read_headers(client_reader)
        if parsed_req is None:
            return
        start_line, req_headers = parsed_req
        parts = start_line.split(" ", 2)
        if len(parts) < 2:
            return
        method, raw_path = parts[0], parts[1]
        version = parts[2] if len(parts) > 2 else "HTTP/1.1"

        # Restrict internal control routes strictly to loopback inside the container.
        if raw_path.startswith("/__localprod_recorder__/"):
            peer = client_writer.get_extra_info("peername")
            peer_ip = peer[0] if isinstance(peer, tuple) and peer else ""
            if peer_ip not in {"127.0.0.1", "::1"}:
                await _send_json_response(client_writer, 403, {"error": "forbidden"})
                return
            if raw_path.startswith("/__localprod_recorder__/events"):
                await _send_json_response(client_writer, 200, {"events": state.drain_events()})
                return
            if raw_path.startswith("/__localprod_recorder__/reset"):
                state.events.clear()
                state.upload_counter = 0
                await _send_json_response(client_writer, 200, {"reset": True})
                return
            if raw_path.startswith("/__localprod_recorder__/health"):
                await _send_json_response(client_writer, 200, {"status": "ok"})
                return

        up_reader, up_writer = await asyncio.open_connection(
            state.upstream_host, state.upstream_port
        )

        is_ws = _header_get(req_headers, "upgrade").lower() == "websocket"
        if is_ws:
            out_lines = [f"{method} {raw_path} {version}"]
            for k, v in req_headers:
                out_lines.append(f"{k}: {v}")
            up_writer.write(("\\r\\n".join(out_lines) + "\\r\\n\\r\\n").encode("latin-1"))
            await up_writer.drain()

            resp_parsed = await _read_headers(up_reader)
            if resp_parsed is None:
                return
            r_line, r_headers = resp_parsed
            r_out = [r_line] + [f"{k}: {v}" for k, v in r_headers]
            client_writer.write(("\\r\\n".join(r_out) + "\\r\\n\\r\\n").encode("latin-1"))
            await client_writer.drain()
            await asyncio.gather(
                _relay_raw(client_reader, up_writer),
                _relay_raw(up_reader, client_writer),
                return_exceptions=True,
            )
            return

        if "100-continue" in _header_get(req_headers, "expect").lower():
            client_writer.write(b"HTTP/1.1 100 Continue\\r\\n\\r\\n")
            await client_writer.drain()

        spool, body_len = await _read_request_body_to_spool(client_reader, req_headers)
        upload_fixture = _extract_upload_file(state, raw_path, req_headers, spool, body_len)

        req_snippet = ""
        if upload_fixture is None and body_len > 0:
            spool.seek(0)
            req_snippet = spool.read(min(body_len, MAX_SNIPPET_BYTES)).decode(
                "utf-8", errors="replace"
            )
            spool.seek(0)

        out_headers: list[tuple[str, str]] = []
        for k, v in req_headers:
            if k.lower() in {"connection", "content-length", "transfer-encoding", "expect"}:
                continue
            out_headers.append((k, v))
        if body_len > 0:
            out_headers.append(("Content-Length", str(body_len)))
        out_headers.append(("Connection", "close"))

        head_bytes = (
            f"{method} {raw_path} {version}\\r\\n"
            + "\\r\\n".join(f"{k}: {v}" for k, v in out_headers)
            + "\\r\\n\\r\\n"
        ).encode("latin-1")
        up_writer.write(head_bytes)
        await up_writer.drain()

        if body_len > 0:
            spool.seek(0)
            while True:
                chunk = spool.read(STREAM_CHUNK)
                if not chunk:
                    break
                up_writer.write(chunk)
                await up_writer.drain()

        resp_parsed = await _read_headers(up_reader)
        if resp_parsed is None:
            return
        resp_line, resp_headers = resp_parsed
        resp_parts = resp_line.split(" ", 2)
        try:
            status_code = int(resp_parts[1]) if len(resp_parts) >= 2 else 502
        except ValueError:
            status_code = 502

        resp_out = [resp_line]
        for k, v in resp_headers:
            if k.lower() == "connection":
                continue
            resp_out.append(f"{k}: {v}")
        resp_out.append("Connection: close")
        client_writer.write(("\\r\\n".join(resp_out) + "\\r\\n\\r\\n").encode("latin-1"))
        await client_writer.drain()

        resp_ct = _header_get(resp_headers, "content-type").lower()
        is_sse = "text/event-stream" in resp_ct
        resp_snippet_buf = bytearray()

        while True:
            chunk = await up_reader.read(STREAM_CHUNK)
            if not chunk:
                break
            client_writer.write(chunk)
            await client_writer.drain()
            if not is_sse and len(resp_snippet_buf) < MAX_SNIPPET_BYTES:
                need = MAX_SNIPPET_BYTES - len(resp_snippet_buf)
                resp_snippet_buf.extend(chunk[:need])

        if not is_static_noise(raw_path):
            state.add_event(
                {
                    "method": method,
                    "path": raw_path,
                    "status_code": status_code,
                    "request_headers": req_headers,
                    "response_headers": resp_headers,
                    "request_body": req_snippet,
                    "response_body": resp_snippet_buf.decode("utf-8", errors="replace"),
                    "upload_fixture": upload_fixture,
                    "timestamp_ms": int(time.time() * 1000),
                }
            )
    except Exception:
        pass
    finally:
        if spool is not None:
            try:
                spool.close()
            except OSError:
                pass
        if up_writer is not None:
            try:
                up_writer.close()
            except OSError:
                pass
        try:
            client_writer.close()
        except OSError:
            pass


async def _run_server() -> int:
    upstream_host, upstream_port = parse_upstream(os.environ.get("LOCALPROD_UPSTREAM", "app:8000"))
    listen_port = int(os.environ.get("LOCALPROD_RECORDER_PORT", "8788"))
    files_dir = Path(os.environ.get("LOCALPROD_RECORDINGS_DIR", "/recordings/files"))
    state = RecorderState(upstream_host, upstream_port, files_dir)

    server = await asyncio.start_server(
        lambda r, w: handle_client(state, r, w),
        host="0.0.0.0",
        port=listen_port,
        limit=1024 * 1024,
    )
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    print(
        f"[recorder] listening on 0.0.0.0:{listen_port} -> {upstream_host}:{upstream_port}",
        flush=True,
    )
    async with server:
        await stop_event.wait()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_run_server()))
'''


def write_recorder_sidecar_script(runtime_dir: Path) -> Path:
    """Write `recorder_sidecar.py` into `runtime_dir` with UTF-8 LF line endings."""
    resolved_dir = Path(runtime_dir).expanduser().resolve(strict=False)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    script_path = safe_join(resolved_dir, RECORDER_SIDECAR_FILENAME)
    normalized = RECORDER_SIDECAR_SCRIPT.replace("\r\n", "\n")
    with script_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(normalized)
    return script_path


__all__ = [
    "RECORDER_SIDECAR_FILENAME",
    "RECORDER_SIDECAR_SCRIPT",
    "write_recorder_sidecar_script",
]
