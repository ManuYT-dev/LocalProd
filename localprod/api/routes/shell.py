"""Authenticated WebSocket PTY shell endpoint (`/ws/shell/{slug}/{service}`)."""

from __future__ import annotations

import asyncio
import codecs
import json
import logging
from typing import Final

from fastapi import APIRouter, WebSocket
from starlette.websockets import WebSocketDisconnect, WebSocketState

from localprod.api.security import WsTicketStore
from localprod.config.paths import validate_slug
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.pty_exec import (
    DEFAULT_EXEC_CMD,
    DockerPtyExecClient,
    PtyExecError,
    RawExecStream,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["shell"])

WS_CLOSE_POLICY_VIOLATION: Final[int] = 1008
WS_CLOSE_INTERNAL_ERROR: Final[int] = 1011
WS_CLOSE_NORMAL: Final[int] = 1000
PTY_READ_CHUNK_SIZE: Final[int] = 4096


async def _safe_close_ws(websocket: WebSocket, code: int, reason: str = "") -> None:
    """Close `websocket` safely whether still in CONNECTING or CONNECTED state."""
    if websocket.application_state == WebSocketState.DISCONNECTED:
        return
    try:
        if reason:
            await websocket.close(code=code, reason=reason[:120])
        else:
            await websocket.close(code=code)
    except (RuntimeError, WebSocketDisconnect):
        pass


@router.websocket("/ws/shell/{slug}/{service}")
async def container_shell_ws(websocket: WebSocket, slug: str, service: str) -> None:
    """Stream an interactive container PTY over an Origin- and ticket-authenticated WebSocket."""
    # 1. Strict Origin validation BEFORE accept() (CSWSH protection).
    allowed_origins: frozenset[str] = getattr(
        websocket.app.state,
        "allowed_origins",
        frozenset(),
    )
    origin = websocket.headers.get("origin")
    if not WsTicketStore.validate_ws_origin(origin, allowed_origins):
        await _safe_close_ws(websocket, WS_CLOSE_POLICY_VIOLATION, "Forbidden WebSocket origin")
        return

    # 2. Single-use, 30-second TTL ticket check BEFORE accept().
    ticket_store: WsTicketStore | None = getattr(websocket.app.state, "ws_ticket_store", None)
    ticket = websocket.query_params.get("ticket")
    if ticket_store is None or not ticket_store.consume(ticket, scope="shell"):
        await _safe_close_ws(
            websocket,
            WS_CLOSE_POLICY_VIOLATION,
            "Invalid, expired, or reused WebSocket ticket",
        )
        return

    # 3. Resolve project store, Docker manager, and PTY exec client.
    project_store: ProjectStore | None = getattr(websocket.app.state, "project_store", None)
    docker_manager: DockerManager | None = getattr(websocket.app.state, "docker_manager", None)
    pty_client: DockerPtyExecClient | None = getattr(websocket.app.state, "pty_exec_client", None)
    if project_store is None or docker_manager is None or pty_client is None:
        await _safe_close_ws(websocket, WS_CLOSE_INTERNAL_ERROR, "Shell subsystem not initialized")
        return

    try:
        valid_slug = validate_slug(slug)
        project = project_store.get_project(valid_slug, mask_secrets=True)
    except (ValueError, KeyError, FileNotFoundError):
        await _safe_close_ws(websocket, WS_CLOSE_POLICY_VIOLATION, "Unknown project")
        return

    norm_service = service.strip().lower()
    if project.mode == "attach" and norm_service == "app":
        await _safe_close_ws(
            websocket,
            WS_CLOSE_POLICY_VIOLATION,
            "Shell is disabled for Attach Mode app service",
        )
        return

    try:
        container_id = await asyncio.to_thread(
            docker_manager.find_running_container_id,
            valid_slug,
            service,
            profiles=project.profiles,
        )
    except ValueError:
        await _safe_close_ws(websocket, WS_CLOSE_POLICY_VIOLATION, "Unsupported service")
        return
    except DockerError:
        await _safe_close_ws(
            websocket,
            WS_CLOSE_INTERNAL_ERROR,
            "Target container is not running",
        )
        return

    # 4. Create and upgrade raw Docker Engine PTY exec stream.
    try:
        exec_id = await asyncio.to_thread(
            pty_client.create_exec,
            container_id,
            list(DEFAULT_EXEC_CMD),
            ["TERM=xterm-256color"],
        )
        raw_stream: RawExecStream = await asyncio.to_thread(
            pty_client.start_exec_stream,
            exec_id,
        )
    except (PtyExecError, ValueError):
        logger.warning(
            "Failed to open PTY exec session for project=%s service=%s",
            valid_slug,
            norm_service,
        )
        await _safe_close_ws(
            websocket,
            WS_CLOSE_INTERNAL_ERROR,
            "Unable to start container shell",
        )
        return

    # 5. Accept authenticated WebSocket and pump PTY <-> WebSocket bidirectionally.
    try:
        await websocket.accept()
    except Exception:
        raw_stream.close()
        return

    async def _pty_to_ws() -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        while True:
            try:
                chunk = await asyncio.to_thread(raw_stream.read, PTY_READ_CHUNK_SIZE)
            except PtyExecError:
                break
            if not chunk:
                tail = decoder.decode(b"", final=True)
                if tail:
                    try:
                        await websocket.send_text(tail)
                    except (RuntimeError, WebSocketDisconnect):
                        pass
                break
            decoded = decoder.decode(chunk, final=False)
            if decoded:
                try:
                    await websocket.send_text(decoded)
                except (RuntimeError, WebSocketDisconnect):
                    break

    async def _ws_to_pty() -> None:
        while True:
            try:
                message = await websocket.receive()
            except WebSocketDisconnect:
                break

            msg_type = message.get("type")
            if msg_type == "websocket.disconnect":
                break

            raw_text = message.get("text")
            if raw_text is not None:
                if raw_text.startswith("{"):
                    try:
                        parsed = json.loads(raw_text)
                    except json.JSONDecodeError:
                        parsed = None
                    if isinstance(parsed, dict):
                        ctrl_type = parsed.get("type")
                        if ctrl_type == "resize":
                            cols = parsed.get("cols")
                            rows = parsed.get("rows")
                            if cols is not None and rows is not None:
                                try:
                                    await asyncio.to_thread(
                                        pty_client.resize_exec,
                                        exec_id,
                                        cols,
                                        rows,
                                    )
                                except (PtyExecError, ValueError, TypeError):
                                    pass
                            continue
                        if ctrl_type == "input" and isinstance(parsed.get("data"), str):
                            payload = parsed["data"].encode("utf-8")
                            if payload:
                                try:
                                    await asyncio.to_thread(raw_stream.write, payload)
                                except PtyExecError:
                                    break
                            continue

                payload = raw_text.encode("utf-8")
                if payload:
                    try:
                        await asyncio.to_thread(raw_stream.write, payload)
                    except PtyExecError:
                        break
                continue

            raw_bytes = message.get("bytes")
            if raw_bytes:
                try:
                    await asyncio.to_thread(raw_stream.write, raw_bytes)
                except PtyExecError:
                    break

    reader_task = asyncio.create_task(_pty_to_ws(), name=f"pty-read-{valid_slug}-{norm_service}")
    writer_task = asyncio.create_task(_ws_to_pty(), name=f"pty-write-{valid_slug}-{norm_service}")
    try:
        _, pending = await asyncio.wait(
            {reader_task, writer_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        # Close the raw pipe/socket first so any blocked thread read/write exits immediately.
        raw_stream.close()
        for task in pending:
            task.cancel()
        await asyncio.gather(reader_task, writer_task, return_exceptions=True)
    finally:
        raw_stream.close()
        for task in (reader_task, writer_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(reader_task, writer_task, return_exceptions=True)
        await _safe_close_ws(websocket, WS_CLOSE_NORMAL)
