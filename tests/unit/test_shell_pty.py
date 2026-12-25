"""Unit tests for Commit 13: cross-platform Docker PTY exec client and WS shell auth."""

from __future__ import annotations

import json
import queue
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from localprod.api.app import create_app
from localprod.api.security import (
    CSRF_HEADER_NAME,
    TOKEN_HEADER_NAME,
    SessionAuth,
    WsTicketStore,
)
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.pty_exec import (
    DockerPtyExecClient,
    PtyExecError,
    RawExecStream,
    clamp_pty_dimensions,
    resolve_docker_endpoint,
)
from localprod.models import ProjectConfig

pytestmark = pytest.mark.unit


class _ScriptedTransport:
    """In-memory raw transport recording outgoing bytes and feeding scripted response chunks."""

    def __init__(self, response_chunks: list[bytes]) -> None:
        self._chunks: list[bytes] = list(response_chunks)
        self.written: bytearray = bytearray()
        self.closed: bool = False
        self.close_count: int = 0

    def read(self, n: int = 4096) -> bytes:
        if self.closed or not self._chunks:
            return b""
        head = self._chunks.pop(0)
        if len(head) <= n:
            return head
        self._chunks.insert(0, head[n:])
        return head[:n]

    def write(self, data: bytes) -> None:
        if self.closed:
            raise PtyExecError("Closed scripted transport")
        self.written.extend(data)

    def close(self) -> None:
        self.closed = True
        self.close_count += 1


class _InteractiveFakeTransport:
    """Full-duplex in-memory transport echoing written PTY input back to readers."""

    def __init__(self, initial_output: bytes = b"") -> None:
        self._rx: queue.Queue[bytes | None] = queue.Queue()
        self.written: bytearray = bytearray()
        self.closed: bool = False
        self.close_event = threading.Event()
        if initial_output:
            self._rx.put(initial_output)

    def read(self, n: int = 4096) -> bytes:
        _ = n
        if self.closed:
            return b""
        item = self._rx.get()
        if item is None:
            return b""
        return item

    def write(self, data: bytes) -> None:
        if self.closed:
            raise PtyExecError("Closed interactive transport")
        self.written.extend(data)
        self._rx.put(b"ECHO:" + data)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.close_event.set()
        self._rx.put(None)


class _FakePtyExecClient(DockerPtyExecClient):
    """In-memory `DockerPtyExecClient` double recording exec/resize calls and stream I/O."""

    def __init__(self, *, initial_banner: bytes = b"$ ") -> None:
        super().__init__()
        self.initial_banner: bytes = initial_banner
        self.created: list[dict[str, Any]] = []
        self.resized: list[tuple[str, int, int]] = []
        self.transports: list[_InteractiveFakeTransport] = []
        self.fail_on_create: bool = False

    def create_exec(
        self,
        container_id: str,
        cmd: list[str] | None = None,
        env: list[str] | None = None,
        user: str | None = None,
    ) -> str:
        if self.fail_on_create:
            raise PtyExecError("simulated daemon exec failure", status_code=500)
        self.created.append(
            {
                "container_id": container_id,
                "cmd": cmd,
                "env": env,
                "user": user,
            }
        )
        return "exec1234567890abcdef"

    def start_exec_stream(self, exec_id: str) -> RawExecStream:
        transport = _InteractiveFakeTransport()
        self.transports.append(transport)
        return RawExecStream(
            transport=transport,
            exec_id=exec_id,
            initial_buffer=self.initial_banner,
        )

    def resize_exec(self, exec_id: str, cols: int, rows: int) -> tuple[int, int]:
        clamped = clamp_pty_dimensions(cols, rows)
        self.resized.append((exec_id, clamped[0], clamped[1]))
        return clamped


class _StubDockerManager(DockerManager):
    """Stubbed `DockerManager` returning a deterministic container ID without spawning CLI."""

    def __init__(
        self,
        *,
        localprod_home: Path,
        project_store: ProjectStore,
        container_id: str | None = "abcdef1234567890",
    ) -> None:
        super().__init__(localprod_home=localprod_home, project_store=project_store)
        self.container_id: str | None = container_id
        self.lookups: list[tuple[str, str]] = []

    def find_running_container_id(
        self,
        slug: str,
        service: str,
        *,
        profiles: Any = None,
        compose_project: str | None = None,
    ) -> str:
        _ = (profiles, compose_project)
        self.lookups.append((slug, service))
        self._resolve_compose_service(service)
        if self.container_id is None:
            raise DockerError("No running container")
        return self.container_id


def test_pty_exec_no_posix_only_imports_on_windows() -> None:
    """Importing `localprod.docker.pty_exec` must never load POSIX-only `pty`/`fcntl`/`termios`."""
    import localprod.docker.pty_exec as pty_exec_mod

    assert hasattr(pty_exec_mod, "DockerPtyExecClient")
    if sys.platform == "win32":
        for forbidden in ("pty", "fcntl", "termios"):
            assert forbidden not in sys.modules


def test_resolve_docker_endpoint_cross_platform() -> None:
    """Endpoint resolver maps Windows named pipes and POSIX Unix sockets cleanly."""
    assert resolve_docker_endpoint("", platform_name="win32") == (
        "npipe",
        r"\\.\pipe\docker_engine",
    )
    assert resolve_docker_endpoint(
        "npipe:////./pipe/docker_engine",
        platform_name="win32",
    ) == ("npipe", r"\\.\pipe\docker_engine")
    assert resolve_docker_endpoint("", platform_name="linux") == (
        "unix",
        "/var/run/docker.sock",
    )
    assert resolve_docker_endpoint(
        "unix:///run/user/1000/docker.sock",
        platform_name="linux",
    ) == ("unix", "/run/user/1000/docker.sock")
    with pytest.raises(PtyExecError):
        resolve_docker_endpoint("tcp://127.0.0.1:2375", platform_name="linux")


def test_pty_exec_create_chunked_and_content_length_and_handle_close() -> None:
    """`create_exec` formats HTTP/1.1 JSON, parses chunked & Content-Length, and closes handles."""
    chunked_payload = json.dumps({"Id": "a1b2c3d4e5f6a1b2c3d4"}).encode("utf-8")
    part1, part2 = chunked_payload[:10], chunked_payload[10:]
    chunked_resp = (
        b"HTTP/1.1 201 Created\r\n"
        b"Content-Type: application/json\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        + f"{len(part1):x}\r\n".encode("ascii")
        + part1
        + b"\r\n"
        + f"{len(part2):x}\r\n".encode("ascii")
        + part2
        + b"\r\n0\r\n\r\n"
    )

    transports: list[_ScriptedTransport] = []

    def factory_chunked() -> _ScriptedTransport:
        tr = _ScriptedTransport([chunked_resp[:25], chunked_resp[25:]])
        transports.append(tr)
        return tr

    client = DockerPtyExecClient(transport_factory=factory_chunked)
    exec_id = client.create_exec(
        "deadbeef1234",
        cmd=["/bin/sh"],
        env=["TERM=xterm-256color"],
    )
    assert exec_id == "a1b2c3d4e5f6a1b2c3d4"
    assert len(transports) == 1
    assert transports[0].closed is True

    raw_req = transports[0].written.decode("utf-8")
    head, body = raw_req.split("\r\n\r\n", 1)
    assert head.startswith("POST /containers/deadbeef1234/exec HTTP/1.1\r\n")
    assert "Host: localhost" in head
    parsed_body = json.loads(body)
    assert parsed_body == {
        "AttachStdin": True,
        "AttachStdout": True,
        "AttachStderr": True,
        "Tty": True,
        "Cmd": ["/bin/sh"],
        "Env": ["TERM=xterm-256color"],
    }

    # Content-Length response path.
    cl_body = json.dumps({"Id": "feedface99887766"}).encode("utf-8")
    cl_resp = (
        b"HTTP/1.1 201 Created\r\n"
        + f"Content-Length: {len(cl_body)}\r\n".encode("ascii")
        + b"\r\n"
        + cl_body
    )
    cl_transport = _ScriptedTransport([cl_resp])
    cl_client = DockerPtyExecClient(transport_factory=lambda: cl_transport)
    assert cl_client.create_exec("deadbeef1234") == "feedface99887766"
    assert cl_transport.closed is True

    # Invalid container ID rejected before opening transport.
    with pytest.raises(ValueError):
        cl_client.create_exec("../bad/id")


def test_pty_exec_start_preserves_trailing_bytes_after_101_upgrade() -> None:
    """`start_exec_stream` preserves trailing PTY bytes immediately following `\\r\\n\\r\\n`."""
    upgrade_packet = (
        b"HTTP/1.1 101 UPGRADED\r\n"
        b"Content-Type: application/vnd.docker.raw-stream\r\n"
        b"Connection: Upgrade\r\n"
        b"Upgrade: tcp\r\n"
        b"\r\n"
        b"sh-5.2$ "
    )
    tr = _ScriptedTransport([upgrade_packet, b"hello-from-pty\r\n"])
    client = DockerPtyExecClient(transport_factory=lambda: tr)

    stream = client.start_exec_stream("a1b2c3d4e5f6")
    assert tr.closed is False

    raw_req = tr.written.decode("utf-8")
    head, body = raw_req.split("\r\n\r\n", 1)
    assert head.startswith("POST /exec/a1b2c3d4e5f6/start HTTP/1.1\r\n")
    assert "Connection: Upgrade" in head
    assert "Upgrade: tcp" in head
    assert json.loads(body) == {"Detach": False, "Tty": True}

    # Trailing bytes buffered during header read are delivered first without loss.
    assert stream.read(4) == b"sh-5"
    assert stream.read(16) == b".2$ "
    assert stream.read(64) == b"hello-from-pty\r\n"

    stream.write(b"pwd\n")
    assert tr.written.endswith(b"pwd\n")

    stream.close()
    stream.close()  # Idempotent close.
    assert tr.closed is True
    assert tr.close_count == 1


def test_pty_exec_resize_clamps_dimensions_and_closes_handle() -> None:
    """`resize_exec` clamps cols/rows to `1..500`, sends query params, and closes transport."""
    seen: list[_ScriptedTransport] = []

    def factory() -> _ScriptedTransport:
        tr = _ScriptedTransport([b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"])
        seen.append(tr)
        return tr

    client = DockerPtyExecClient(transport_factory=factory)

    assert client.resize_exec("a1b2c3d4e5f6", 0, -10) == (1, 1)
    assert seen[0].closed is True
    assert b"POST /exec/a1b2c3d4e5f6/resize?h=1&w=1 HTTP/1.1\r\n" in seen[0].written

    assert client.resize_exec("a1b2c3d4e5f6", 9999, 750) == (500, 500)
    assert seen[1].closed is True
    assert b"POST /exec/a1b2c3d4e5f6/resize?h=500&w=500 HTTP/1.1\r\n" in seen[1].written

    assert client.resize_exec("a1b2c3d4e5f6", 120, 36) == (120, 36)
    assert b"POST /exec/a1b2c3d4e5f6/resize?h=36&w=120 HTTP/1.1\r\n" in seen[2].written

    with pytest.raises(ValueError):
        clamp_pty_dimensions(True, 24)  # type: ignore[arg-type]


def _setup_shell_test_app(
    tmp_path: Path,
    *,
    mode: str = "managed",
    container_id: str | None = "abcdef1234567890",
    clock_now: list[float] | None = None,
) -> tuple[TestClient, SessionAuth, _FakePtyExecClient, _StubDockerManager, str]:
    """Create an isolated FastAPI app wired with a project, fake DockerManager, and fake PTY."""
    home_dir = tmp_path / "home"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    store = ProjectStore(localprod_home=home_dir)
    slug = "demo-shell"
    project = ProjectConfig(
        slug=slug,
        name="Demo Shell",
        domain="demo.internal",
        mode=mode,  # type: ignore[arg-type]
        path=str(repo_dir) if mode == "managed" else None,
        framework="python",
        app_port=8000,
    )
    store.save_project(project)

    now_ref = clock_now if clock_now is not None else [1000.0]
    ticket_store = WsTicketStore(ttl_s=30.0, clock=lambda: now_ref[0])
    docker_mgr = _StubDockerManager(
        localprod_home=home_dir,
        project_store=store,
        container_id=container_id,
    )
    pty_client = _FakePtyExecClient(initial_banner=b"welcome-pty$ ")
    app = create_app(
        host="127.0.0.1",
        port=8787,
        localprod_home=home_dir,
        ws_ticket_store=ticket_store,
        project_store=store,
        docker_manager=docker_mgr,
        pty_exec_client=pty_client,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8787")
    assert client.get("/").status_code == 200
    return client, app.state.session_auth, pty_client, docker_mgr, slug


def _mint_ticket(client: TestClient, auth: SessionAuth, scope: str = "shell") -> str:
    """Mint a WebSocket auth ticket via the real hardened `POST /api/auth/ws-ticket` endpoint."""
    resp = client.post(
        "/api/auth/ws-ticket",
        json={"scope": scope},
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
            "Origin": "http://127.0.0.1:8787",
        },
    )
    assert resp.status_code == 200
    return str(resp.json()["ticket"])


def test_ws_shell_rejects_spoofed_host_origin_and_invalid_reused_expired_tickets(
    tmp_path: Path,
) -> None:
    """`/ws/shell/{slug}/{service}` closes with 1008 on bad Host, Origin, or invalid ticket."""
    now = [500.0]
    client, auth, pty_client, _, slug = _setup_shell_test_app(tmp_path, clock_now=now)
    valid_ticket = _mint_ticket(client, auth, scope="shell")

    # 1. Spoofed Host header -> 1008 (HostAllowlistMiddleware).
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={valid_ticket}",
            headers={"host": "evil.com:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008

    # 2. Missing Origin header -> 1008 (Origin validation).
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={valid_ticket}",
            headers={"host": "127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "origin" in (exc_info.value.reason or "").lower()

    # 3. Spoofed Origin header -> 1008 (and valid_ticket remains unconsumed!).
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={valid_ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://evil.example"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "origin" in (exc_info.value.reason or "").lower()

    # 4. Missing ticket -> 1008.
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "ticket" in (exc_info.value.reason or "").lower()

    # 5. Wrong ticket -> 1008.
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket=not-a-real-ticket",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "ticket" in (exc_info.value.reason or "").lower()

    # 6. Wrong scope (`logs` ticket used for `shell`) -> 1008.
    logs_ticket = _mint_ticket(client, auth, scope="logs")
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={logs_ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "ticket" in (exc_info.value.reason or "").lower()

    # 7. Expired ticket (>30s) -> 1008.
    expiring_ticket = _mint_ticket(client, auth, scope="shell")
    now[0] += 31.0
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={expiring_ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "ticket" in (exc_info.value.reason or "").lower()

    # Zero PTY sessions were created across all rejected handshakes.
    assert pty_client.created == []

    # 8. Fresh valid ticket works ONCE, then replay is rejected with 1008.
    single_use_ticket = _mint_ticket(client, auth, scope="shell")
    with client.websocket_connect(
        f"/ws/shell/{slug}/app?ticket={single_use_ticket}",
        headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
    ) as ws:
        assert ws.receive_text() == "welcome-pty$ "

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={single_use_ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "ticket" in (exc_info.value.reason or "").lower()


def test_ws_shell_bidirectional_io_resize_and_clean_teardown(tmp_path: Path) -> None:
    """Valid ticket + Origin exchanges PTY bytes, processes resize frames, and closes transport."""
    client, auth, pty_client, docker_mgr, slug = _setup_shell_test_app(tmp_path)
    ticket = _mint_ticket(client, auth, scope="shell")

    with client.websocket_connect(
        f"/ws/shell/{slug}/app?ticket={ticket}",
        headers={"host": "localhost:8787", "origin": "http://localhost:8787"},
    ) as ws:
        assert ws.receive_text() == "welcome-pty$ "

        ws.send_text(json.dumps({"type": "resize", "cols": 110, "rows": 32}))
        ws.send_text("echo hi\n")
        assert ws.receive_text() == "ECHO:echo hi\n"

        ws.send_text(json.dumps({"type": "input", "data": "pwd\n"}))
        assert ws.receive_text() == "ECHO:pwd\n"

    assert docker_mgr.lookups == [(slug, "app")]
    assert len(pty_client.created) == 1
    assert pty_client.created[0]["container_id"] == "abcdef1234567890"
    assert pty_client.resized == [("exec1234567890abcdef", 110, 32)]
    assert len(pty_client.transports) == 1
    assert pty_client.transports[0].closed is True


def test_ws_shell_rejects_attach_mode_app_and_stopped_container(tmp_path: Path) -> None:
    """Attach Mode `app` closes with 1008; stopped/missing container closes with 1011."""
    attach_client, attach_auth, _, _, slug = _setup_shell_test_app(
        tmp_path / "attach",
        mode="attach",
    )
    attach_ticket = _mint_ticket(attach_client, attach_auth, scope="shell")
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with attach_client.websocket_connect(
            f"/ws/shell/{slug}/app?ticket={attach_ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1008
    assert "attach" in (exc_info.value.reason or "").lower()

    stopped_client, stopped_auth, _, _, slug2 = _setup_shell_test_app(
        tmp_path / "stopped",
        mode="managed",
        container_id=None,
    )
    stopped_ticket = _mint_ticket(stopped_client, stopped_auth, scope="shell")
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with stopped_client.websocket_connect(
            f"/ws/shell/{slug2}/app?ticket={stopped_ticket}",
            headers={"host": "127.0.0.1:8787", "origin": "http://127.0.0.1:8787"},
        ):
            pass
    assert exc_info.value.code == 1011
    assert "not running" in (exc_info.value.reason or "").lower()


def test_frontend_terminal_and_app_js_wire_ws_ticket_and_resize(tmp_path: Path) -> None:
    """`terminal.js` and `app.js` wire single-use shell tickets, `/ws/shell/`, and resize frames."""
    client, _, _, _, _ = _setup_shell_test_app(tmp_path)

    term_js = client.get("/static/terminal.js").text
    assert "_sendResize(" in term_js
    assert '"resize"' in term_js
    assert "onResize" in term_js
    assert "websocketUrl" in term_js

    app_js = client.get("/static/app.js").text
    assert 'requestWsTicket("shell")' in app_js
    assert "/ws/shell/" in app_js
    assert "encodeURIComponent(issued.ticket)" in app_js
