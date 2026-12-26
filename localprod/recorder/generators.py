"""Memory-safe synthetic upload generators for 2MB JPEG, 5MB PDF, and 50MB cap probes."""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final


def _normalize_target_domain(domain: str) -> str:
    """Normalize and reject malformed or header-injectable target hostnames."""
    if not isinstance(domain, str):
        raise ValueError(f"Invalid target domain: {domain!r}")
    clean = domain.strip().lower()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00", " ", "\t", "/", "\\", ":")):
        raise ValueError(f"Invalid target domain: {domain!r}")
    try:
        clean.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Target domain must be ASCII hostname: {domain!r}") from exc
    return clean


def _validate_port(port: int, name: str) -> int:
    """Validate a TCP port number in `[1, 65535]`."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid {name}: {port!r} (expected 1..65535)")
    return port

SYNTHETIC_UPLOAD_SPECS: Final[dict[str, dict[str, Any]]] = {
    "2MB JPEG synthetic": {
        "id": "2MB JPEG synthetic",
        "alias": "2mb-jpeg",
        "filename": "synthetic-2mb.jpg",
        "content_type": "image/jpeg",
        "size_bytes": 2 * 1024 * 1024,
    },
    "5MB PDF synthetic": {
        "id": "5MB PDF synthetic",
        "alias": "5mb-pdf",
        "filename": "synthetic-5mb.pdf",
        "content_type": "application/pdf",
        "size_bytes": 5 * 1024 * 1024,
    },
    "50MB oversized synthetic": {
        "id": "50MB oversized synthetic",
        "alias": "50mb-oversized",
        "filename": "synthetic-50mb.bin",
        "content_type": "application/octet-stream",
        "size_bytes": 50 * 1024 * 1024,
    },
}

_FIXTURE_FRAMING: Final[dict[str, tuple[bytes, bytes, bytes]]] = {
    "2MB JPEG synthetic": (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00",
        b"\xff\xd9",
        b"\x00",
    ),
    "5MB PDF synthetic": (
        b"%PDF-1.4\n% LocalProd synthetic upload fixture\n",
        b"\n%%EOF\n",
        b"0",
    ),
    "50MB oversized synthetic": (
        b"",
        b"",
        b"L",
    ),
}

_ALIAS_MAP: Final[dict[str, str]] = {
    "2mb jpeg synthetic": "2MB JPEG synthetic",
    "2mb-jpeg": "2MB JPEG synthetic",
    "2mb_jpeg": "2MB JPEG synthetic",
    "2mb": "2MB JPEG synthetic",
    "synthetic-2mb.jpg": "2MB JPEG synthetic",
    "5mb pdf synthetic": "5MB PDF synthetic",
    "5mb-pdf": "5MB PDF synthetic",
    "5mb_pdf": "5MB PDF synthetic",
    "5mb": "5MB PDF synthetic",
    "synthetic-5mb.pdf": "5MB PDF synthetic",
    "50mb oversized synthetic": "50MB oversized synthetic",
    "50mb-oversized": "50MB oversized synthetic",
    "50mb_oversized": "50MB oversized synthetic",
    "50mb": "50MB oversized synthetic",
    "synthetic-50mb.bin": "50MB oversized synthetic",
}


def get_upload_spec(fixture_label: str) -> dict[str, Any]:
    """Resolve an exact fixture label or short alias to a copy of its metadata dict."""
    if not isinstance(fixture_label, str) or not fixture_label.strip():
        raise ValueError("Upload fixture label must be a non-empty string.")
    normalized = fixture_label.strip().lower()
    canonical = _ALIAS_MAP.get(normalized)
    if canonical is None:
        valid = ", ".join(SYNTHETIC_UPLOAD_SPECS.keys())
        raise ValueError(f"Unknown synthetic upload fixture {fixture_label!r}. Expected: {valid}")
    return dict(SYNTHETIC_UPLOAD_SPECS[canonical])


def _yield_in_chunks(data: bytes, chunk_size: int) -> Iterator[bytes]:
    """Yield `data` in slices no larger than `chunk_size`."""
    for offset in range(0, len(data), chunk_size):
        yield data[offset : offset + chunk_size]


def iter_synthetic_upload(
    fixture_label: str,
    *,
    chunk_size: int = 64 * 1024,
) -> Iterator[bytes]:
    """Stream exact-size synthetic bytes for `fixture_label` without buffering the whole file."""
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        raise ValueError(f"Invalid chunk_size: {chunk_size!r} (expected positive integer)")

    spec = get_upload_spec(fixture_label)
    canonical_id: str = spec["id"]
    total_size = int(spec["size_bytes"])
    header, footer, fill_byte = _FIXTURE_FRAMING[canonical_id]
    middle_remaining = total_size - len(header) - len(footer)
    if middle_remaining < 0:
        raise ValueError(f"Fixture framing exceeds size_bytes for {canonical_id!r}.")

    if header:
        yield from _yield_in_chunks(header, chunk_size)

    if middle_remaining > 0:
        block = fill_byte * min(chunk_size, middle_remaining)
        while middle_remaining > 0:
            if middle_remaining >= len(block):
                yield block
                middle_remaining -= len(block)
            else:
                yield block[:middle_remaining]
                middle_remaining = 0

    if footer:
        yield from _yield_in_chunks(footer, chunk_size)


def build_synthetic_upload_bytes(fixture_label: str) -> bytes:
    """Materialize a synthetic fixture into bytes (prefer `iter_synthetic_upload` for 50MB)."""
    return b"".join(iter_synthetic_upload(fixture_label))


async def stream_upload_probe_https(
    domain: str,
    *,
    https_port: int = 443,
    upload_path: str = "/upload",
    fixture_label: str = "50MB oversized synthetic",
    ca_cert_path: Path | str | None = None,
    connect_ip: str = "127.0.0.1",
    timeout_s: float = 30.0,
    use_tls: bool = True,
) -> int:
    """Stream a synthetic upload over HTTP/1.1 while listening concurrently for early `413`."""
    clean_domain = _normalize_target_domain(domain)
    valid_port = _validate_port(https_port, "https_port")
    safe_path = upload_path.strip() if isinstance(upload_path, str) else "/upload"
    if not safe_path.startswith("/") or any(ch in safe_path for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid upload path: {upload_path!r}")
    spec = get_upload_spec(fixture_label)

    ssl_ctx: ssl.SSLContext | None = None
    if use_tls:
        ca_file = str(Path(ca_cert_path)) if ca_cert_path is not None else None
        ssl_ctx = ssl.create_default_context(cafile=ca_file)
        ssl_ctx.set_alpn_protocols(["http/1.1"])

    connect_coro = asyncio.open_connection(
        connect_ip.strip() or "127.0.0.1",
        valid_port,
        ssl=ssl_ctx,
        server_hostname=clean_domain if use_tls else None,
    )
    reader, writer = await asyncio.wait_for(connect_coro, timeout=timeout_s)
    stop_event = asyncio.Event()

    async def _send_body() -> None:
        try:
            for chunk in iter_synthetic_upload(str(spec["id"]), chunk_size=64 * 1024):
                if stop_event.is_set():
                    break
                writer.write(chunk)
                await writer.drain()
                await asyncio.sleep(0)
        except (ConnectionError, OSError, ssl.SSLError, asyncio.CancelledError):
            return

    writer_task: asyncio.Task[None] | None = None
    try:
        # Send Host without non-standard port so Caddy matches its `{domain}` site block.
        head = (
            f"POST {safe_path} HTTP/1.1\r\n"
            f"Host: {clean_domain}\r\n"
            f"Content-Type: {spec['content_type']}\r\n"
            f"Content-Length: {spec['size_bytes']}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head)
        await writer.drain()

        writer_task = asyncio.create_task(_send_body())
        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout_s)
        stop_event.set()
        if not status_line:
            raise ConnectionError("Server closed connection before sending an HTTP status line.")
        parts = status_line.decode("latin-1", errors="replace").strip().split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise ValueError(f"Malformed HTTP status line: {status_line!r}")
        return int(parts[1])
    finally:
        stop_event.set()
        if writer_task is not None and not writer_task.done():
            writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await writer_task
        with contextlib.suppress(ConnectionError, OSError, ssl.SSLError):
            writer.close()


__all__ = [
    "SYNTHETIC_UPLOAD_SPECS",
    "build_synthetic_upload_bytes",
    "get_upload_spec",
    "iter_synthetic_upload",
    "stream_upload_probe_https",
]
