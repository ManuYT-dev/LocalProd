"""Cross-platform Docker Engine API raw PTY exec client (Windows named pipe & POSIX Unix socket)."""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, Final, Protocol
from urllib.parse import quote

DEFAULT_WINDOWS_PIPE: Final[str] = r"\\.\pipe\docker_engine"
DEFAULT_UNIX_SOCKET: Final[str] = "/var/run/docker.sock"
DEFAULT_EXEC_CMD: Final[tuple[str, ...]] = ("/bin/sh",)
MIN_PTY_DIM: Final[int] = 1
MAX_PTY_DIM: Final[int] = 500
MAX_HEADER_BYTES: Final[int] = 65_536

DOCKER_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")


class PtyExecError(RuntimeError):
    """Typed error raised when Docker Engine PTY exec setup, streaming, or resize fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code: int | None = status_code


class RawTransport(Protocol):
    """Minimal full-duplex byte stream interface over a Docker Engine socket or named pipe."""

    def read(self, n: int = 4096) -> bytes:
        """Read up to `n` bytes, returning `b''` on clean EOF or stream closure."""
        ...

    def write(self, data: bytes) -> None:
        """Write all bytes in `data` to the underlying Docker Engine connection."""
        ...

    def close(self) -> None:
        """Close the underlying handle/socket idempotently without leaking resources."""
        ...


TransportFactory = Callable[[], RawTransport]


def clamp_pty_dimensions(cols: int, rows: int) -> tuple[int, int]:
    """Clamp requested PTY `(cols, rows)` into safe positive bounds (`1..500`)."""
    if isinstance(cols, bool) or isinstance(rows, bool):
        raise ValueError("PTY cols and rows must be integers, not booleans.")
    try:
        parsed_cols = int(cols)
        parsed_rows = int(rows)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid PTY dimensions: cols={cols!r}, rows={rows!r}") from exc
    clamped_cols = max(MIN_PTY_DIM, min(MAX_PTY_DIM, parsed_cols))
    clamped_rows = max(MIN_PTY_DIM, min(MAX_PTY_DIM, parsed_rows))
    return clamped_cols, clamped_rows


def _validate_docker_id(identifier: str, *, label: str) -> str:
    """Validate a Docker container or exec ID against URL path injection."""
    if not isinstance(identifier, str) or not DOCKER_ID_PATTERN.fullmatch(identifier):
        raise ValueError(f"Invalid Docker {label}: {identifier!r}")
    return identifier


def resolve_docker_endpoint(
    docker_host: str | None = None,
    *,
    platform_name: str | None = None,
) -> tuple[str, str]:
    """Resolve `(scheme, path)` for Docker Engine raw socket access (`npipe` or `unix`)."""
    active_platform = platform_name if platform_name is not None else sys.platform
    raw = (docker_host if docker_host is not None else os.environ.get("DOCKER_HOST", "")).strip()

    if not raw:
        if active_platform == "win32":
            return ("npipe", DEFAULT_WINDOWS_PIPE)
        return ("unix", DEFAULT_UNIX_SOCKET)

    lowered = raw.lower()
    if lowered.startswith("npipe://"):
        # Normalize `npipe:////./pipe/docker_engine` or `npipe://./pipe/docker_engine`.
        remainder = raw[len("npipe://") :].replace("/", "\\")
        if remainder.startswith("\\\\"):
            pipe_path = remainder
        elif remainder.startswith("\\.\\"):
            pipe_path = "\\" + remainder
        elif remainder.startswith(".\\"):
            pipe_path = "\\\\" + remainder
        else:
            pipe_path = DEFAULT_WINDOWS_PIPE
        return ("npipe", pipe_path)

    if raw.startswith(r"\\.\pipe\\") or raw.startswith(r"\\.\pipe"):
        return ("npipe", raw)

    if lowered.startswith("unix://"):
        sock_path = raw[len("unix://") :]
        return ("unix", sock_path or DEFAULT_UNIX_SOCKET)

    if raw.startswith("/"):
        return ("unix", raw)

    raise PtyExecError(
        f"Unsupported DOCKER_HOST scheme for raw PTY exec: {raw!r}. "
        "Expected Windows named pipe (npipe://) or POSIX Unix socket (unix://)."
    )


class _UnixSocketTransport:
    """POSIX Unix-domain socket transport talking directly to `/var/run/docker.sock`."""

    def __init__(self, socket_path: str, *, timeout_s: float = 15.0) -> None:
        if sys.platform == "win32" or not hasattr(socket, "AF_UNIX"):
            raise PtyExecError("Unix domain sockets are unavailable on this platform.")
        self._socket_path: str = socket_path
        self._lock = threading.Lock()
        self._closed: bool = False
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout_s)
            sock.connect(socket_path)
            # Clear read timeout once connected so idle interactive shells remain open.
            sock.settimeout(None)
        except OSError as exc:
            sock.close()
            raise PtyExecError(
                f"Failed to connect to Docker Unix socket {socket_path!r}: {exc}"
            ) from exc
        self._sock: socket.socket | None = sock

    def read(self, n: int = 4096) -> bytes:
        """Read up to `n` bytes from the Unix socket, returning `b''` on EOF or close."""
        sock = self._sock
        if sock is None or self._closed:
            return b""
        try:
            return sock.recv(max(1, int(n)))
        except OSError:
            if self._closed:
                return b""
            return b""

    def write(self, data: bytes) -> None:
        """Write all bytes in `data` to the Unix socket."""
        if not data:
            return
        with self._lock:
            sock = self._sock
            if sock is None or self._closed:
                raise PtyExecError("Docker PTY stream is closed.")
            try:
                sock.sendall(data)
            except OSError as exc:
                raise PtyExecError(f"Failed writing to Docker Unix socket: {exc}") from exc

    def close(self) -> None:
        """Shutdown and close the Unix socket idempotently."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            sock = self._sock
            self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


class _WindowsNamedPipeTransport:
    """Overlapped full-duplex Windows named pipe transport (`\\\\.\\pipe\\docker_engine`)."""

    def __init__(self, pipe_path: str = DEFAULT_WINDOWS_PIPE, *, timeout_s: float = 15.0) -> None:
        if sys.platform != "win32":
            raise PtyExecError("Windows named pipe transport is only available on Windows.")

        try:
            import pywintypes
            import win32event
            import win32file
            import win32pipe
            import winerror
        except ImportError as exc:
            raise PtyExecError(
                "pywin32 is required for Windows Docker named pipe PTY exec."
            ) from exc

        self._pywintypes: Any = pywintypes
        self._win32event: Any = win32event
        self._win32file: Any = win32file
        self._win32pipe: Any = win32pipe
        self._winerror: Any = winerror
        self._pipe_path: str = pipe_path
        self._state_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._active_ops: int = 0
        self._closed: bool = False
        self._handles_closed: bool = False
        self._handle: Any = None
        self._close_event: Any = None

        deadline = time.monotonic() + max(1.0, float(timeout_s))
        handle: Any = None
        while True:
            try:
                handle = win32file.CreateFile(
                    pipe_path,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    win32file.FILE_FLAG_OVERLAPPED,
                    None,
                )
                break
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_PIPE_BUSY and time.monotonic() < deadline:
                    wait_ms = max(100, int((deadline - time.monotonic()) * 1000))
                    try:
                        win32pipe.WaitNamedPipe(pipe_path, min(wait_ms, 2000))
                    except pywintypes.error:
                        time.sleep(0.05)
                    continue
                raise PtyExecError(
                    f"Failed to connect to Docker named pipe {pipe_path!r}: {exc}"
                ) from exc

        try:
            close_event = win32event.CreateEvent(None, True, False, None)
        except pywintypes.error as exc:
            win32file.CloseHandle(handle)
            raise PtyExecError(f"Failed to allocate Win32 event handle: {exc}") from exc

        self._handle = handle
        self._close_event = close_event

    def _enter_op(self) -> Any | None:
        """Acquire an active I/O reference so `close()` never frees the handle mid-operation."""
        with self._state_lock:
            if self._closed or self._handles_closed or self._handle is None:
                return None
            self._active_ops += 1
            return self._handle

    def _exit_op(self) -> None:
        """Release an active I/O reference and close Win32 handles once drained."""
        handles_to_close: list[Any] = []
        with self._state_lock:
            self._active_ops = max(0, self._active_ops - 1)
            if self._closed and self._active_ops == 0 and not self._handles_closed:
                self._handles_closed = True
                if self._handle is not None:
                    handles_to_close.append(self._handle)
                    self._handle = None
                if self._close_event is not None:
                    handles_to_close.append(self._close_event)
                    self._close_event = None
        for handle in handles_to_close:
            try:
                self._win32file.CloseHandle(handle)
            except self._pywintypes.error:
                pass

    def _is_eof_winerror(self, code: int) -> bool:
        """Return True for expected Win32 named-pipe EOF or cancellation error codes."""
        return code in {
            self._winerror.ERROR_BROKEN_PIPE,
            self._winerror.ERROR_PIPE_NOT_CONNECTED,
            self._winerror.ERROR_NO_DATA,
            self._winerror.ERROR_OPERATION_ABORTED,
            self._winerror.ERROR_INVALID_HANDLE,
        }

    def read(self, n: int = 4096) -> bytes:
        """Perform an overlapped read from the named pipe, waking immediately on `close()`."""
        handle = self._enter_op()
        if handle is None:
            return b""

        read_event = self._win32event.CreateEvent(None, True, False, None)
        try:
            ov = self._pywintypes.OVERLAPPED()
            ov.hEvent = read_event
            buf = self._win32file.AllocateReadBuffer(max(1, int(n)))
            try:
                hr, result_buf = self._win32file.ReadFile(handle, buf, ov)
            except self._pywintypes.error as exc:
                if self._is_eof_winerror(exc.winerror):
                    return b""
                raise PtyExecError(f"Docker named pipe read failed: {exc}") from exc

            if hr == self._winerror.ERROR_IO_PENDING:
                wait_res = self._win32event.WaitForMultipleObjects(
                    [read_event, self._close_event],
                    False,
                    self._win32event.INFINITE,
                )
                if wait_res == self._win32event.WAIT_OBJECT_0 + 1:
                    # Cancel this thread's pending ReadFile and wait for kernel completion
                    # before freeing `buf` and `read_event`.
                    try:
                        self._win32file.CancelIo(handle)
                    except self._pywintypes.error:
                        pass
                    try:
                        self._win32file.GetOverlappedResult(handle, ov, True)
                    except self._pywintypes.error:
                        pass
                    return b""

                try:
                    nbytes = self._win32file.GetOverlappedResult(handle, ov, True)
                except self._pywintypes.error as exc:
                    if self._is_eof_winerror(exc.winerror):
                        return b""
                    raise PtyExecError(f"Docker named pipe overlapped read failed: {exc}") from exc
                return bytes(result_buf[:nbytes])

            if hr == 0 or hr == self._winerror.ERROR_MORE_DATA:
                try:
                    nbytes = self._win32file.GetOverlappedResult(handle, ov, True)
                    return bytes(result_buf[:nbytes])
                except self._pywintypes.error:
                    return bytes(result_buf)

            return b""
        finally:
            try:
                self._win32file.CloseHandle(read_event)
            except self._pywintypes.error:
                pass
            self._exit_op()

    def write(self, data: bytes) -> None:
        """Perform a serialized overlapped write to the named pipe concurrently with `read()`."""
        if not data:
            return

        with self._write_lock:
            handle = self._enter_op()
            if handle is None:
                raise PtyExecError("Docker PTY stream is closed.")

            write_event = self._win32event.CreateEvent(None, True, False, None)
            try:
                view = memoryview(data)
                while len(view) > 0:
                    self._win32event.ResetEvent(write_event)
                    ov = self._pywintypes.OVERLAPPED()
                    ov.hEvent = write_event
                    chunk_bytes = bytes(view)
                    try:
                        hr, written = self._win32file.WriteFile(handle, chunk_bytes, ov)
                    except self._pywintypes.error as exc:
                        raise PtyExecError(f"Docker named pipe write failed: {exc}") from exc

                    if hr == self._winerror.ERROR_IO_PENDING:
                        wait_res = self._win32event.WaitForMultipleObjects(
                            [write_event, self._close_event],
                            False,
                            self._win32event.INFINITE,
                        )
                        if wait_res == self._win32event.WAIT_OBJECT_0 + 1:
                            try:
                                self._win32file.CancelIo(handle)
                            except self._pywintypes.error:
                                pass
                            try:
                                self._win32file.GetOverlappedResult(handle, ov, True)
                            except self._pywintypes.error:
                                pass
                            raise PtyExecError("Docker PTY stream closed during write.")
                        try:
                            written = self._win32file.GetOverlappedResult(handle, ov, True)
                        except self._pywintypes.error as exc:
                            raise PtyExecError(
                                f"Docker named pipe overlapped write failed: {exc}"
                            ) from exc

                    if written <= 0:
                        raise PtyExecError("Short write to Docker named pipe.")
                    view = view[written:]
            finally:
                try:
                    self._win32file.CloseHandle(write_event)
                except self._pywintypes.error:
                    pass
                self._exit_op()

    def close(self) -> None:
        """Signal close event and deterministically release Win32 handles without leaks."""
        handles_to_close: list[Any] = []
        with self._state_lock:
            self._closed = True
            if self._close_event is not None and not self._handles_closed:
                try:
                    self._win32event.SetEvent(self._close_event)
                except self._pywintypes.error:
                    pass
            if self._active_ops == 0 and not self._handles_closed:
                self._handles_closed = True
                if self._handle is not None:
                    handles_to_close.append(self._handle)
                    self._handle = None
                if self._close_event is not None:
                    handles_to_close.append(self._close_event)
                    self._close_event = None
        for handle in handles_to_close:
            try:
                self._win32file.CloseHandle(handle)
            except self._pywintypes.error:
                pass


class RawExecStream:
    """Upgraded bidirectional raw PTY stream preserving buffered bytes after HTTP 101 headers."""

    def __init__(
        self,
        *,
        transport: RawTransport,
        exec_id: str,
        initial_buffer: bytes = b"",
    ) -> None:
        self._transport: RawTransport = transport
        self.exec_id: str = exec_id
        self._buffer: bytearray = bytearray(initial_buffer)
        self._buf_lock = threading.Lock()
        self._closed: bool = False

    def read(self, n: int = 4096) -> bytes:
        """Read buffered trailing PTY bytes first, then stream live bytes from the transport."""
        size = max(1, int(n))
        with self._buf_lock:
            if self._buffer:
                out = bytes(self._buffer[:size])
                del self._buffer[:size]
                return out
        if self._closed:
            return b""
        return self._transport.read(size)

    def write(self, data: bytes) -> None:
        """Write raw terminal input bytes into the upgraded container PTY stream."""
        if self._closed:
            raise PtyExecError("PTY exec stream is closed.")
        if data:
            self._transport.write(data)

    def close(self) -> None:
        """Close the upgraded raw PTY stream idempotently."""
        if self._closed:
            return
        self._closed = True
        self._transport.close()

    def __enter__(self) -> RawExecStream:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        _ = (exc_type, exc, tb)
        self.close()


def _read_http_head(transport: RawTransport) -> tuple[int, str, dict[str, str], bytes]:
    """Read an HTTP/1.1 response header block and return `(status, reason, headers, trailing)`."""
    buf = bytearray()
    delimiter = b"\r\n\r\n"

    while True:
        idx = buf.find(delimiter)
        if idx != -1:
            raw_head = bytes(buf[:idx])
            trailing = bytes(buf[idx + len(delimiter) :])
            break
        if len(buf) >= MAX_HEADER_BYTES:
            raise PtyExecError("Docker Engine HTTP response headers exceeded 64 KiB limit.")
        chunk = transport.read(4096)
        if not chunk:
            raise PtyExecError("Unexpected EOF while reading Docker Engine HTTP response headers.")
        buf.extend(chunk)

    lines = raw_head.decode("iso-8859-1", errors="replace").split("\r\n")
    if not lines or not lines[0].upper().startswith("HTTP/"):
        raise PtyExecError("Malformed HTTP status line from Docker Engine.")

    status_parts = lines[0].split(" ", 2)
    if len(status_parts) < 2:
        raise PtyExecError(f"Malformed HTTP status line from Docker Engine: {lines[0]!r}")
    try:
        status_code = int(status_parts[1])
    except ValueError as exc:
        raise PtyExecError(f"Invalid HTTP status code from Docker Engine: {lines[0]!r}") from exc
    reason = status_parts[2] if len(status_parts) > 2 else ""

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        norm_key = key.strip().lower()
        norm_val = value.strip()
        if norm_key in headers:
            headers[norm_key] = f"{headers[norm_key]}, {norm_val}"
        else:
            headers[norm_key] = norm_val

    return status_code, reason, headers, trailing


def _decode_chunked_body(transport: RawTransport, initial_bytes: bytes) -> bytes:
    """Decode an HTTP/1.1 `Transfer-Encoding: chunked` body from `transport` cleanly."""
    buf = bytearray(initial_bytes)
    output = bytearray()

    def _ensure_bytes(min_len: int) -> None:
        while len(buf) < min_len:
            chunk = transport.read(4096)
            if not chunk:
                raise PtyExecError("Unexpected EOF while decoding chunked Docker response body.")
            buf.extend(chunk)

    def _read_crlf_line() -> bytes:
        while True:
            idx = buf.find(b"\r\n")
            if idx != -1:
                line = bytes(buf[:idx])
                del buf[: idx + 2]
                return line
            chunk = transport.read(4096)
            if not chunk:
                raise PtyExecError("Unexpected EOF while reading chunk size line.")
            buf.extend(chunk)

    while True:
        size_line = _read_crlf_line()
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError as exc:
            raise PtyExecError(f"Invalid HTTP chunk size {size_token!r}") from exc
        if chunk_size < 0:
            raise PtyExecError(f"Negative HTTP chunk size {chunk_size}")
        if chunk_size == 0:
            # Consume optional trailer headers up to the terminating empty line.
            while True:
                if buf.startswith(b"\r\n"):
                    del buf[:2]
                    break
                trailer_end = buf.find(b"\r\n\r\n")
                if trailer_end != -1:
                    del buf[: trailer_end + 4]
                    break
                more = transport.read(4096)
                if not more:
                    break
                buf.extend(more)
            break

        _ensure_bytes(chunk_size + 2)
        output.extend(buf[:chunk_size])
        del buf[:chunk_size]
        if buf[:2] != b"\r\n":
            raise PtyExecError("Missing CRLF terminator after HTTP chunk payload.")
        del buf[:2]

    return bytes(output)


def _read_http_body(
    transport: RawTransport,
    status_code: int,
    headers: dict[str, str],
    trailing: bytes,
) -> bytes:
    """Read a complete non-upgraded HTTP response body (Content-Length, chunked, or EOF)."""
    if status_code in {101, 204, 304} or (100 <= status_code < 200):
        return b""

    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        return _decode_chunked_body(transport, trailing)

    if "content-length" in headers:
        try:
            expected_len = int(headers["content-length"])
        except ValueError as exc:
            raise PtyExecError(
                f"Invalid Content-Length header from Docker Engine: {headers['content-length']!r}"
            ) from exc
        if expected_len <= 0:
            return b""
        buf = bytearray(trailing)
        while len(buf) < expected_len:
            chunk = transport.read(min(4096, expected_len - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf[:expected_len])

    buf = bytearray(trailing)
    while True:
        chunk = transport.read(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _extract_docker_error_detail(body: bytes, fallback: str) -> str:
    """Extract a concise error message from a Docker Engine JSON or text error payload."""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        return fallback
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
            return parsed["message"].strip() or fallback
    except json.JSONDecodeError:
        pass
    return text[:300]


class DockerPtyExecClient:
    """Raw HTTP/1.1 Docker Engine client for interactive container PTY exec sessions."""

    def __init__(
        self,
        transport_factory: TransportFactory | None = None,
        *,
        docker_host: str | None = None,
        platform_name: str | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self._transport_factory: TransportFactory | None = transport_factory
        self._docker_host: str | None = docker_host
        self._platform_name: str = platform_name if platform_name is not None else sys.platform
        self._timeout_s: float = float(timeout_s)

    def _open_transport(self) -> RawTransport:
        """Open a new raw transport connection to the Docker Engine API."""
        if self._transport_factory is not None:
            return self._transport_factory()

        scheme, endpoint = resolve_docker_endpoint(
            self._docker_host,
            platform_name=self._platform_name,
        )
        if scheme == "npipe":
            return _WindowsNamedPipeTransport(endpoint, timeout_s=self._timeout_s)
        return _UnixSocketTransport(endpoint, timeout_s=self._timeout_s)

    def _build_http_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> bytes:
        """Construct an HTTP/1.1 request frame targeting `Host: localhost`."""
        req_headers: list[tuple[str, str]] = [("Host", "localhost")]
        if headers:
            for key, value in headers.items():
                req_headers.append((key, value))
        req_headers.append(("Content-Length", str(len(body))))

        lines = [f"{method} {path} HTTP/1.1"]
        for key, value in req_headers:
            lines.append(f"{key}: {value}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        return head + body

    def create_exec(
        self,
        container_id: str,
        cmd: list[str] | None = None,
        env: list[str] | None = None,
        user: str | None = None,
    ) -> str:
        """Create an interactive TTY exec instance via `POST /containers/{id}/exec`."""
        valid_cid = _validate_docker_id(container_id, label="container ID")
        exec_cmd = [str(part) for part in cmd] if cmd else list(DEFAULT_EXEC_CMD)
        if not exec_cmd:
            exec_cmd = list(DEFAULT_EXEC_CMD)

        payload_dict: dict[str, Any] = {
            "AttachStdin": True,
            "AttachStdout": True,
            "AttachStderr": True,
            "Tty": True,
            "Cmd": exec_cmd,
        }
        if env:
            payload_dict["Env"] = [str(item) for item in env]
        if user:
            payload_dict["User"] = str(user)

        body_bytes = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        path = f"/containers/{quote(valid_cid, safe='')}/exec"
        request_bytes = self._build_http_request(
            "POST",
            path,
            body=body_bytes,
            headers={
                "Content-Type": "application/json",
                "Connection": "close",
            },
        )

        transport = self._open_transport()
        try:
            transport.write(request_bytes)
            status_code, reason, resp_headers, trailing = _read_http_head(transport)
            resp_body = _read_http_body(transport, status_code, resp_headers, trailing)
        finally:
            transport.close()

        if status_code not in {200, 201}:
            detail = _extract_docker_error_detail(
                resp_body,
                f"Docker create_exec failed with HTTP {status_code} {reason}".strip(),
            )
            raise PtyExecError(detail, status_code=status_code)

        try:
            parsed = json.loads(resp_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PtyExecError("Docker create_exec returned invalid JSON.") from exc

        exec_id = parsed.get("Id") if isinstance(parsed, dict) else None
        if not isinstance(exec_id, str) or not exec_id.strip():
            raise PtyExecError("Docker create_exec response missing exec Id.")
        return _validate_docker_id(exec_id.strip(), label="exec ID")

    def start_exec_stream(self, exec_id: str) -> RawExecStream:
        """Start an exec instance with `Upgrade: tcp` and return the upgraded `RawExecStream`."""
        valid_exec_id = _validate_docker_id(exec_id, label="exec ID")
        body_bytes = json.dumps({"Detach": False, "Tty": True}, separators=(",", ":")).encode(
            "utf-8"
        )
        path = f"/exec/{quote(valid_exec_id, safe='')}/start"
        request_bytes = self._build_http_request(
            "POST",
            path,
            body=body_bytes,
            headers={
                "Content-Type": "application/json",
                "Connection": "Upgrade",
                "Upgrade": "tcp",
            },
        )

        transport = self._open_transport()
        try:
            transport.write(request_bytes)
            status_code, reason, resp_headers, trailing = _read_http_head(transport)
            if status_code not in {101, 200}:
                err_body = _read_http_body(transport, status_code, resp_headers, trailing)
                detail = _extract_docker_error_detail(
                    err_body,
                    f"Docker start_exec failed with HTTP {status_code} {reason}".strip(),
                )
                raise PtyExecError(detail, status_code=status_code)
            return RawExecStream(
                transport=transport,
                exec_id=valid_exec_id,
                initial_buffer=trailing,
            )
        except Exception:
            transport.close()
            raise

    def resize_exec(self, exec_id: str, cols: int, rows: int) -> tuple[int, int]:
        """Resize a running exec TTY via `POST /exec/{id}/resize?h={rows}&w={cols}`."""
        valid_exec_id = _validate_docker_id(exec_id, label="exec ID")
        clamped_cols, clamped_rows = clamp_pty_dimensions(cols, rows)
        path = f"/exec/{quote(valid_exec_id, safe='')}/resize?h={clamped_rows}&w={clamped_cols}"
        request_bytes = self._build_http_request(
            "POST",
            path,
            body=b"",
            headers={"Connection": "close"},
        )

        transport = self._open_transport()
        try:
            transport.write(request_bytes)
            status_code, reason, resp_headers, trailing = _read_http_head(transport)
            resp_body = _read_http_body(transport, status_code, resp_headers, trailing)
        finally:
            transport.close()

        if status_code not in {200, 201, 204}:
            detail = _extract_docker_error_detail(
                resp_body,
                f"Docker resize_exec failed with HTTP {status_code} {reason}".strip(),
            )
            raise PtyExecError(detail, status_code=status_code)

        return clamped_cols, clamped_rows
