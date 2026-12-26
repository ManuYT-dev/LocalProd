"""Unit tests for HAR scrubbing, assertions/placeholders, upload generators, and flow routes."""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    TOKEN_HEADER_NAME,
    SessionAuth,
)
from localprod.config.store import ProjectStore
from localprod.models import EnvVarItem, FlowStep, ProjectConfig
from localprod.recorder.assertions import (
    evaluate_step_assertion,
    expand_placeholders,
    parse_csv_accounts,
)
from localprod.recorder.generators import (
    SYNTHETIC_UPLOAD_SPECS,
    build_synthetic_upload_bytes,
    get_upload_spec,
    iter_synthetic_upload,
    stream_upload_probe_https,
)
from localprod.recorder.har import parse_and_scrub_har
from localprod.recorder.scrubber import CSRF_PLACEHOLDER, REDACTED, FlowScrubber

pytestmark = pytest.mark.unit


def _make_sample_har(raw_secret: str) -> dict[str, Any]:
    url_secret = quote(raw_secret, safe="")
    b64_secret = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")
    basic_auth = base64.b64encode(f"admin:{raw_secret}".encode()).decode("ascii")
    return {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "time": 120.4,
                    "request": {
                        "method": "GET",
                        "url": "https://app.internal/static/styles.css",
                        "headers": [],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": "body{}"}},
                },
                {
                    "time": 240.6,
                    "request": {
                        "method": "POST",
                        "url": f"https://app.internal/login?s={url_secret}&b={b64_secret}",
                        "headers": [
                            {"name": "Authorization", "value": f"Basic {basic_auth}"},
                            {"name": "Cookie", "value": "sessionid=super-cookie-123"},
                            {"name": "X-CSRFToken", "value": "csrf-val-987654"},
                        ],
                        "postData": {
                            "mimeType": "application/x-www-form-urlencoded",
                            "params": [
                                {"name": "username", "value": "alice"},
                                {"name": "password", "value": "hunter2-secret"},
                                {"name": "csrfmiddlewaretoken", "value": "csrf-val-987654"},
                                {"name": "token_note", "value": raw_secret},
                            ],
                        },
                    },
                    "response": {
                        "status": 302,
                        "headers": [
                            {"name": "Set-Cookie", "value": "csrftoken=csrf-val-987654; Path=/"}
                        ],
                        "content": {
                            "mimeType": "text/html",
                            "text": f"<html><p>leaked={raw_secret}</p></html>",
                        },
                    },
                },
                {
                    "time": 55,
                    "request": {
                        "method": "POST",
                        "url": "https://app.internal/api/items",
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                            {"name": "Authorization", "value": f"Bearer {raw_secret}"},
                        ],
                        "postData": {
                            "mimeType": "application/json",
                            "text": json.dumps({"name": "widget", "api_key": raw_secret}),
                        },
                    },
                    "response": {
                        "status": 201,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"ok": True, "echo": b64_secret}),
                        },
                    },
                },
            ],
        }
    }


def _make_project_app(
    tmp_path: Path,
    *,
    raw_secret: str = "UnitHar+Secret/99=",
    flow_upload_client_factory: Any = None,
) -> tuple[TestClient, ProjectStore, SessionAuth, str]:
    home_dir = tmp_path / "localprod_home"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    store = ProjectStore(localprod_home=home_dir)
    slug = "demo-flows"
    project = ProjectConfig(
        slug=slug,
        name="Flows Test App",
        domain="flows-unit.internal",
        mode="managed",
        path=str(repo_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        env_vars=[
            EnvVarItem(
                key="APP_API_SECRET",
                value=raw_secret,
                is_secret=True,
                storage_target=".env.secrets",
            )
        ],
    )
    store.save_project(project)
    auth = SessionAuth(
        port=8787,
        localprod_home=home_dir,
        allowed_origins=frozenset({"http://127.0.0.1:8787", "http://localhost:8787"}),
    )
    app = create_app(
        port=8787,
        localprod_home=home_dir,
        session_auth=auth,
        project_store=store,
    )
    if flow_upload_client_factory is not None:
        app.state.flow_upload_client_factory = flow_upload_client_factory
    client = TestClient(app, base_url="http://127.0.0.1:8787")
    return client, store, auth, slug


def _auth_headers(client: TestClient, auth: SessionAuth) -> dict[str, str]:
    client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)
    return {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
        "Origin": "http://127.0.0.1:8787",
    }


def test_parse_and_scrub_har_redacts_secrets_and_filters_static() -> None:
    raw_secret = "Har+Secret/Value=42!"
    url_secret = quote(raw_secret, safe="")
    b64_secret = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")
    basic_auth = base64.b64encode(f"admin:{raw_secret}".encode()).decode("ascii")

    scrubber = FlowScrubber(secret_values=[raw_secret], secret_keys=["APP_API_SECRET"])
    har = _make_sample_har(raw_secret)
    flow, review = parse_and_scrub_har(
        har,
        scrubber=scrubber,
        name=f"Import {raw_secret}",
        flow_id="har-unit-1",
    )

    assert flow.id == "har-unit-1"
    assert flow.source == "har"
    assert len(flow.steps) == 2
    assert all(not step.path.endswith(".css") for step in flow.steps)
    assert all(step.body_contains is None for step in flow.steps)
    assert flow.steps[0].wait_after_ms == 241
    assert flow.steps[0].csrf_templated is True
    assert flow.steps[1].wait_after_ms == 55
    assert REDACTED in flow.name

    assert review["counts"]["authorization"] >= 2
    assert review["counts"]["cookies"] >= 2
    assert review["counts"]["csrf_tokens"] >= 1
    assert review["counts"]["passwords"] >= 1
    assert review["counts"]["env_secrets"] >= 1

    serialized = json.dumps({"flow": flow.model_dump(mode="json"), "review": review})
    for forbidden in (
        raw_secret,
        url_secret,
        b64_secret,
        basic_auth,
        "super-cookie-123",
        "hunter2-secret",
        "csrf-val-987654",
    ):
        assert forbidden not in serialized


def test_parse_and_scrub_har_rejects_empty_or_static_only() -> None:
    scrubber = FlowScrubber()
    with pytest.raises(ValueError, match="missing required 'log'"):
        parse_and_scrub_har({}, scrubber=scrubber)
    with pytest.raises(ValueError, match="no 'log.entries'"):
        parse_and_scrub_har({"log": {"entries": []}}, scrubber=scrubber)
    with pytest.raises(ValueError, match="static noise"):
        parse_and_scrub_har(
            {
                "log": {
                    "entries": [
                        {
                            "request": {"method": "GET", "url": "https://a.internal/app.css"},
                            "response": {"status": 200},
                        }
                    ]
                }
            },
            scrubber=scrubber,
        )


def test_assertions_placeholders_and_csv_accounts() -> None:
    step_status = FlowStep(id="s1", method="GET", path="/health", status_expected=200)
    ok_res = evaluate_step_assertion(step_status, 200, "ok")
    assert ok_res.passed is True
    assert ok_res.status_ok is True
    assert ok_res.body_ok is True

    step_body = FlowStep(
        id="s2",
        method="GET",
        path="/dashboard",
        status_expected=200,
        body_contains="Welcome back",
    )
    fail_body = evaluate_step_assertion(step_body, 200, "Sign in required")
    assert fail_body.passed is False
    assert fail_body.status_ok is True
    assert fail_body.body_ok is False
    assert "Welcome back" in fail_body.detail

    fail_both = evaluate_step_assertion(step_body, 500, "boom")
    assert fail_both.passed is False
    assert fail_both.status_ok is False
    assert fail_both.body_ok is False

    expanded = expand_placeholders(
        "email={{random_email}}&id={{uuid}}&csrf={{csrf_token}}&u={{csv.email}}&x={{csv.missing}}",
        csrf_token="tok-123",
        csv_row={"email": "alice@example.test"},
        random_email="gen@localprod.test",
        uuid_value="11111111-2222-3333-4444-555555555555",
    )
    assert expanded == (
        "email=gen@localprod.test&id=11111111-2222-3333-4444-555555555555"
        "&csrf=tok-123&u=alice@example.test&x={{csv.missing}}"
    )

    # Generated placeholders stay consistent within one call and prevent double-expansion.
    auto = expand_placeholders(
        "{{random_email}}|{{random_email}}|{{uuid}}|{{csrf_token}}",
        csrf_token="{{uuid}}",
    )
    parts = auto.split("|")
    assert parts[0] == parts[1]
    assert parts[0].endswith("@localprod.test")
    assert parts[3] == "{{uuid}}"

    rows = parse_csv_accounts("\ufeffemail, role \n alice@a.test , admin \n , \nbob@a.test, user\n")
    assert rows == [
        {"email": "alice@a.test", "role": "admin"},
        {"email": "bob@a.test", "role": "user"},
    ]
    assert parse_csv_accounts("") == []


def test_synthetic_upload_generators_framing_and_streaming() -> None:
    assert get_upload_spec("2mb-jpeg")["size_bytes"] == 2 * 1024 * 1024
    assert get_upload_spec("5mb-pdf")["content_type"] == "application/pdf"
    assert get_upload_spec("50mb-oversized")["size_bytes"] == 50 * 1024 * 1024
    with pytest.raises(ValueError, match="Unknown synthetic upload fixture"):
        get_upload_spec("999tb-nope")

    jpeg_bytes = build_synthetic_upload_bytes("2MB JPEG synthetic")
    assert len(jpeg_bytes) == 2 * 1024 * 1024
    assert jpeg_bytes.startswith(b"\xff\xd8\xff\xe0")
    assert jpeg_bytes.endswith(b"\xff\xd9")

    pdf_bytes = build_synthetic_upload_bytes("5MB PDF synthetic")
    assert len(pdf_bytes) == 5 * 1024 * 1024
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.endswith(b"\n%%EOF\n")

    # Verify 50MB fixture streams in bounded 64 KiB chunks with exact byte total.
    total_50 = 0
    max_chunk = 0
    for chunk in iter_synthetic_upload("50MB oversized synthetic", chunk_size=64 * 1024):
        total_50 += len(chunk)
        max_chunk = max(max_chunk, len(chunk))
    assert total_50 == 50 * 1024 * 1024
    assert max_chunk == 64 * 1024


def test_flows_api_routes_auth_crud_scrubber_and_upload_probe(tmp_path: Path) -> None:
    raw_secret = "RouteHar+Secret/77="
    observed_upload: dict[str, Any] = {}

    class _ProbeHandler(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            body_len = sum(len(chunk) for chunk in request.stream)
            observed_upload["url"] = str(request.url)
            observed_upload["content_type"] = request.headers.get("content-type")
            observed_upload["content_length"] = request.headers.get("content-length")
            observed_upload["body_len"] = body_len
            return httpx.Response(413, text="Payload Too Large")

    def _factory() -> httpx.Client:
        return httpx.Client(transport=_ProbeHandler())

    client, _, auth, slug = _make_project_app(
        tmp_path,
        raw_secret=raw_secret,
        flow_upload_client_factory=_factory,
    )

    # Mutating endpoints reject unauthenticated requests with 403.
    assert client.post(f"/api/projects/{slug}/flows/import-har", json={}).status_code == 403
    assert client.put(f"/api/projects/{slug}/flows/f1", json={}).status_code == 403
    assert client.delete(f"/api/projects/{slug}/flows/f1").status_code == 403
    assert (
        client.post(
            f"/api/projects/{slug}/flows/probe-upload",
            json={"fixture": "50mb-oversized"},
        ).status_code
        == 403
    )

    fixtures_res = client.get(f"/api/projects/{slug}/flows/fixtures")
    assert fixtures_res.status_code == 200
    assert len(fixtures_res.json()["fixtures"]) == len(SYNTHETIC_UPLOAD_SPECS)

    headers = _auth_headers(client, auth)
    import_res = client.post(
        f"/api/projects/{slug}/flows/import-har",
        headers=headers,
        json={
            "name": "Checkout HAR",
            "flow_id": "checkout-har",
            "har": _make_sample_har(raw_secret),
        },
    )
    assert import_res.status_code == 200, import_res.text
    import_body = import_res.json()
    assert import_body["flow"]["id"] == "checkout-har"
    assert raw_secret not in json.dumps(import_body)

    # Pre-built flow payload is also re-scrubbed in memory before disk write.
    prebuilt_res = client.post(
        f"/api/projects/{slug}/flows/import-har",
        headers=headers,
        json={
            "id": "prebuilt-har",
            "name": f"Flow {raw_secret}",
            "source": "har",
            "steps": [
                {
                    "id": "s1",
                    "method": "GET",
                    "path": f"/search?token={quote(raw_secret, safe='')}",
                    "status_expected": 200,
                    "body_contains": f"ok {raw_secret}",
                }
            ],
        },
    )
    assert prebuilt_res.status_code == 200, prebuilt_res.text
    assert raw_secret not in json.dumps(prebuilt_res.json())
    assert REDACTED in prebuilt_res.json()["flow"]["steps"][0]["body_contains"]

    list_res = client.get(f"/api/projects/{slug}/flows")
    assert list_res.status_code == 200
    ids = {item["id"] for item in list_res.json()["flows"]}
    assert ids == {"checkout-har", "prebuilt-har"}

    # PUT validates ID match and re-scrubs secret edits.
    mismatch_res = client.put(
        f"/api/projects/{slug}/flows/checkout-har",
        headers=headers,
        json={"id": "other-id", "name": "Mismatch", "source": "har", "steps": []},
    )
    assert mismatch_res.status_code == 400

    put_res = client.put(
        f"/api/projects/{slug}/flows/checkout-har",
        headers=headers,
        json={
            "id": "checkout-har",
            "name": "Checkout Updated",
            "source": "har",
            "steps": [
                {
                    "id": "step-1",
                    "method": "POST",
                    "path": "/checkout",
                    "status_expected": 200,
                    "body_contains": f"receipt {raw_secret}",
                    "csrf_templated": True,
                }
            ],
        },
    )
    assert put_res.status_code == 200, put_res.text
    updated_step = put_res.json()["flow"]["steps"][0]
    assert raw_secret not in updated_step["body_contains"]
    assert CSRF_PLACEHOLDER not in updated_step["body_contains"]
    assert REDACTED in updated_step["body_contains"]

    # DELETE removes the flow file safely and returns 404 when already deleted.
    del_res = client.delete(f"/api/projects/{slug}/flows/prebuilt-har", headers=headers)
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] == "prebuilt-har"
    assert (
        client.delete(
            f"/api/projects/{slug}/flows/prebuilt-har",
            headers=headers,
        ).status_code
        == 404
    )

    # Upload probe streams exact 50MB fixture and detects Caddy 413.
    probe_res = client.post(
        f"/api/projects/{slug}/flows/probe-upload",
        headers=headers,
        json={
            "fixture": "50MB oversized synthetic",
            "upload_path": "/upload?name=oversized.bin",
            "http_port": 18080,
            "https_port": 18443,
        },
    )
    assert probe_res.status_code == 200, probe_res.text
    probe_body = probe_res.json()
    assert probe_body["status_code"] == 413
    assert probe_body["rejected_413"] is True
    assert probe_body["size_bytes"] == 50 * 1024 * 1024
    assert observed_upload["body_len"] == 50 * 1024 * 1024
    assert observed_upload["content_length"] == str(50 * 1024 * 1024)
    assert observed_upload["url"] == "https://flows-unit.internal:18443/upload?name=oversized.bin"

    # Confirm zero raw secrets persisted anywhere under the project repo.
    for file_path in (tmp_path / "repo").rglob("*"):
        if not file_path.is_file() or file_path.name == ".env.secrets":
            continue
        assert raw_secret.encode("utf-8") not in file_path.read_bytes()


def test_stream_upload_probe_https_captures_early_413() -> None:
    """Verify concurrent reader captures early 413 without deadlocking on 50MB stream."""
    observed: dict[str, Any] = {"read_bytes": 0, "host": ""}

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            for line in head.decode("latin-1").split("\r\n"):
                if line.lower().startswith("host:"):
                    observed["host"] = line.split(":", 1)[1].strip()
            target = 128 * 1024
            while observed["read_bytes"] < target:
                chunk = await reader.read(64 * 1024)
                if not chunk:
                    break
                observed["read_bytes"] += len(chunk)
            writer.write(
                b"HTTP/1.1 413 Payload Too Large\r\n"
                b"Content-Length: 0\r\n"
                b"Connection: close\r\n\r\n"
            )
            await writer.drain()
        finally:
            writer.close()

    async def _run() -> int:
        server = await asyncio.start_server(_handle, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        async with server:
            return await stream_upload_probe_https(
                "upload-probe.internal",
                https_port=port,
                upload_path="/upload?name=oversized.bin",
                fixture_label="50MB oversized synthetic",
                use_tls=False,
                timeout_s=10.0,
            )

    code = asyncio.run(_run())
    assert code == 413
    assert observed["host"] == "upload-probe.internal"
    assert observed["read_bytes"] >= 128 * 1024
