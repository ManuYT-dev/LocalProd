"""Unit tests for Commit 19 pre-disk FlowScrubber, streaming ASGI recorder proxy, and API."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

import httpx
import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.compose import build_compose_dict, write_runtime_configs
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.models import EnvVarItem, ProjectConfig
from localprod.recorder.proxy import create_recorder_app
from localprod.recorder.scrubber import (
    CSRF_PLACEHOLDER,
    REDACTED,
    FlowScrubber,
    is_static_noise_path,
    sanitize_upload_filename,
    write_scrubbed_flow,
)

pytestmark = pytest.mark.unit


def test_static_noise_and_upload_filename_sanitization() -> None:
    """Filter static/video segments while keeping dynamic API and page routes."""
    assert is_static_noise_path("/static/app.css?v=123") is True
    assert is_static_noise_path("/assets/bundle.js") is True
    assert is_static_noise_path("/media/hero.png") is True
    assert is_static_noise_path("/fonts/inter.woff2") is True
    assert is_static_noise_path("/video/seg-01.ts") is True
    assert is_static_noise_path("/video/init.m4s") is True
    assert is_static_noise_path("/api/orders/") is False
    assert is_static_noise_path("/admin/login/") is False

    assert sanitize_upload_filename("../../etc/passwd") == "passwd"
    assert sanitize_upload_filename("C:\\fakepath\\hero image.jpg") == "hero_image.jpg"
    assert sanitize_upload_filename("..") == "upload.bin"


def test_scrubber_redacts_exact_url_b64_basic_and_csrf_in_memory(tmp_path: Path) -> None:
    """Scrub exact, URL-encoded, Base64, Basic auth, cookies, passwords, and CSRF tokens."""
    raw_secret = "Sup3r+Secret/Val=99!"
    url_q = quote(raw_secret, safe="")
    url_p = quote_plus(raw_secret)
    b64_std = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw_secret.encode("utf-8")).decode("ascii").rstrip("=")
    basic_val = base64.b64encode(f"admin:{raw_secret}".encode()).decode("ascii")
    csrf_tok = "csrf_live_token_abc123456"

    events: list[dict[str, Any]] = [
        {
            "method": "GET",
            "path": "/static/styles.css",
            "status_code": 200,
            "request_headers": [],
            "response_headers": [],
            "timestamp_ms": 1000,
        },
        {
            "method": "GET",
            "path": "/admin/login/",
            "status_code": 200,
            "request_headers": [
                ("Authorization", f"Basic {basic_val}"),
                ("Cookie", "sessionid=secret-sess-id"),
            ],
            "response_headers": [
                ("Set-Cookie", f"csrftoken={csrf_tok}; Secure; HttpOnly"),
            ],
            "response_body": (
                f'<form><input type="hidden" name="csrfmiddlewaretoken" value="{csrf_tok}"></form>'
            ),
            "timestamp_ms": 1200,
        },
        {
            "method": "POST",
            "path": f"/api/echo?a={url_q}&b={url_p}&c={b64_std}&d={b64_url}&password=pw123",
            "status_code": 200,
            "request_headers": [
                ("Authorization", "Bearer bearer-secret-token"),
                ("X-CSRFToken", csrf_tok),
                ("X-Api-Key", raw_secret),
                ("Content-Type", "application/json"),
            ],
            "response_headers": [("Content-Type", "application/json")],
            "request_body": json.dumps(
                {
                    "csrf_token": csrf_tok,
                    "password": "my-login-password",
                    "note": f"leaked {raw_secret} and {url_q} and {b64_std}",
                }
            ),
            "response_body": json.dumps({"echo": raw_secret, "csrf": csrf_tok}),
            "timestamp_ms": 2050,
        },
    ]

    scrubber = FlowScrubber(secret_values=[raw_secret], secret_keys=["API_TOKEN"])
    flow, review = scrubber.scrub_raw_events(
        events,
        flow_id="scrub-test-1",
        name="Scrubbed Capture",
        source="recorded",
    )

    # Static .css must be excluded, leaving 2 dynamic steps with think time.
    assert len(flow.steps) == 2
    assert flow.steps[0].path == "/admin/login/"
    assert flow.steps[0].wait_after_ms == 850
    assert flow.steps[0].csrf_templated is True
    assert flow.steps[1].csrf_templated is True
    assert REDACTED in flow.steps[1].path

    assert review["counts"]["authorization"] >= 2
    assert review["counts"]["cookies"] >= 2
    assert review["counts"]["csrf_tokens"] >= 3
    assert review["counts"]["passwords"] >= 2
    assert review["counts"]["env_secrets"] >= 4

    # Persist to disk and assert zero raw/URL/base64 secret bytes anywhere on disk.
    out_file = write_scrubbed_flow(tmp_path / "flows", flow)
    written_text = out_file.read_text(encoding="utf-8")
    review_text = json.dumps(review)
    for forbidden in (
        raw_secret,
        url_q,
        url_p,
        b64_std,
        b64_url,
        basic_val,
        csrf_tok,
        "bearer-secret-token",
        "secret-sess-id",
        "my-login-password",
        "pw123",
    ):
        assert forbidden not in written_text, f"Leaked {forbidden!r} into saved flow!"
        assert forbidden not in review_text, f"Leaked {forbidden!r} into review payload!"

    # Also verify direct scrub_text & scrub_headers helpers.
    clean_hdrs, hit = scrubber.scrub_headers([("X-Custom", f"Basic {basic_val}")])
    assert clean_hdrs[0][1] == f"Basic {REDACTED}"
    assert hit is False
    clean_txt, csrf_hit = scrubber.scrub_text(f"tok={csrf_tok} sec={raw_secret}")
    assert CSRF_PLACEHOLDER in clean_txt
    assert REDACTED in clean_txt
    assert csrf_hit is True


def test_asgi_recorder_streams_spooled_upload_sse_and_ws(tmp_path: Path) -> None:
    """ASGI recorder spools large uploads, passes SSE/WS untouched, and extracts binaries."""
    received_bytes = 0

    async def upstream_handler(request: httpx.Request) -> httpx.Response:
        nonlocal received_bytes
        if request.url.path == "/upload":
            data = await request.aread()
            received_bytes = len(data)
            return httpx.Response(201, json={"bytes": received_bytes})
        if request.url.path == "/events":
            class _SseStream(httpx.AsyncByteStream):
                async def __aiter__(self) -> Any:
                    yield b"data: tick-1\n\n"
                    yield b"data: tick-2\n\n"

            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_SseStream(),
            )
        if request.url.path == "/static/app.js":
            return httpx.Response(200, text="console.log(1);")
        return httpx.Response(200, text="ok")

    ws_called: list[str] = []

    async def mock_ws_relay(scope: Any, receive: Any, send: Any, upstream: str) -> None:
        _ = (scope, receive, send)
        ws_called.append(upstream)

    recorder = create_recorder_app(
        "http://upstream.internal:8000",
        recordings_dir=tmp_path / "recordings",
        transport=httpx.MockTransport(upstream_handler),
        ws_relay=mock_ws_relay,
        spool_max_bytes=64 * 1024,  # force rollover on 256 KiB payload
    )

    async def _run_http(
        method: str,
        path: str,
        body: bytes = b"",
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> tuple[int, bytes]:
        sent_body = False
        out_status = 0
        out_chunks = bytearray()

        async def receive() -> dict[str, Any]:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg: dict[str, Any]) -> None:
            nonlocal out_status
            if msg["type"] == "http.response.start":
                out_status = int(msg["status"])
            elif msg["type"] == "http.response.body":
                out_chunks.extend(msg.get("body", b""))

        scope: dict[str, Any] = {
            "type": "http",
            "method": method,
            "path": path.split("?", 1)[0],
            "query_string": path.split("?", 1)[1].encode("ascii") if "?" in path else b"",
            "headers": headers or [],
        }
        await recorder(scope, receive, send)
        return out_status, bytes(out_chunks)

    async def _exercise() -> None:
        payload = b"X" * (256 * 1024)
        status_up, _ = await _run_http(
            "POST",
            "/upload?name=hero.bin",
            body=payload,
            headers=[(b"content-type", b"application/octet-stream")],
        )
        assert status_up == 201
        assert received_bytes == len(payload)
        assert recorder.last_request_rolled_over is True

        status_sse, sse_body = await _run_http("GET", "/events")
        assert status_sse == 200
        assert b"data: tick-1" in sse_body
        assert b"data: tick-2" in sse_body

        status_js, _ = await _run_http("GET", "/static/app.js")
        assert status_js == 200

        async def noop_receive() -> dict[str, Any]:
            return {"type": "websocket.disconnect"}

        async def noop_send(msg: dict[str, Any]) -> None:
            _ = msg

        await recorder({"type": "websocket", "path": "/ws"}, noop_receive, noop_send)

    asyncio.run(_exercise())

    assert ws_called == ["http://upstream.internal:8000"]
    extracted = tmp_path / "recordings" / "files" / "hero.bin"
    assert extracted.is_file()
    assert extracted.stat().st_size == 256 * 1024

    scrubber = FlowScrubber()
    flow, _ = recorder.drain_scrubbed_flow(scrubber, flow_id="asgi-cap", name="ASGI Capture")
    assert [s.path for s in flow.steps] == ["/upload?name=hero.bin", "/events"]
    assert flow.steps[0].upload_fixture == "hero.bin"


def test_compose_recorder_service_and_api_auth(tmp_path: Path) -> None:
    """Verify Compose emits recorder sidecar script & API route enforces auth and scrubs."""
    repo_dir = tmp_path / "repo"
    home_dir = tmp_path / "home"
    repo_dir.mkdir(parents=True)
    store = ProjectStore(localprod_home=home_dir)
    secret_val = "ApiSecret_NeverOnDisk_42!"
    project = ProjectConfig(
        slug="rec-demo",
        name="Recorder Demo",
        domain="rec.internal",
        mode="managed",
        path=str(repo_dir),
        profiles=["recorder"],
        env_vars=[
            EnvVarItem(
                key="API_SECRET",
                value=secret_val,
                is_secret=True,
                storage_target=".env.secrets",
            )
        ],
    )
    saved = store.save_project(project)

    compose_dict = build_compose_dict(saved, project_dir=repo_dir)
    rec_svc = compose_dict["services"]["recorder"]
    assert rec_svc["expose"] == ["8788"]
    assert "host.docker.internal:host-gateway" in rec_svc["extra_hosts"]
    assert "recorder_sidecar.py" in " ".join(rec_svc["command"])
    assert "recorder_files" in compose_dict["volumes"]

    written = write_runtime_configs(saved, tmp_path / "runtime", project_dir=repo_dir)
    assert written["recorder_script"].is_file()

    def fake_runner(cmd: list[str], timeout_s: float) -> Any:
        import subprocess
        _ = timeout_s
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        command_runner=fake_runner,
    )
    app = create_app(
        localprod_home=home_dir,
        project_store=store,
        docker_manager=manager,
        persist_token=False,
    )
    calls: list[str] = []
    app.state.recorder_runtime_controller = lambda action, slug: calls.append(f"{action}:{slug}")
    app.state.recorder_events_fetcher = lambda slug: [
        {
            "method": "GET",
            "path": f"/echo?s={quote(secret_val, safe='')}",
            "status_code": 200,
            "request_headers": [("Authorization", f"Bearer {secret_val}")],
            "response_headers": [],
            "response_body": secret_val,
            "timestamp_ms": 1000,
        }
    ]
    auth = app.state.session_auth
    client = TestClient(app, base_url="http://127.0.0.1:8787")

    assert client.post("/api/projects/rec-demo/recorder", json={"active": True}).status_code == 403

    headers = {TOKEN_HEADER_NAME: auth.token, CSRF_HEADER_NAME: auth.csrf_token}
    cookies = {CSRF_COOKIE_NAME: auth.csrf_token}

    r_start = client.post(
        "/api/projects/rec-demo/recorder",
        json={"active": True},
        headers=headers,
        cookies=cookies,
    )
    assert r_start.status_code == 200
    assert r_start.json()["recording"] is True
    assert calls == ["start:rec-demo"]

    r_stop = client.post(
        "/api/projects/rec-demo/recorder",
        json={"active": False, "flow_name": "Captured Test"},
        headers=headers,
        cookies=cookies,
    )
    assert r_stop.status_code == 200
    body = r_stop.json()
    assert body["recording"] is False
    assert body["flow"]["name"] == "Captured Test"
    assert secret_val not in json.dumps(body)
    assert quote(secret_val, safe="") not in json.dumps(body)

    flows_dir = repo_dir / ".localprod" / "flows"
    flow_files = list(flows_dir.glob("*.json"))
    assert len(flow_files) == 1
    assert secret_val not in flow_files[0].read_text(encoding="utf-8")
