"""Unit tests for Stage 1 smoke test runner, loopback SNI transport, and smoke API route."""

from __future__ import annotations

import ssl
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.audit.smoke import (
    DEFAULT_SMOKE_UPLOAD_CONTENT,
    run_smoke_test,
    summarize_smoke_checks,
)
from localprod.audit.transport import LocalProdLoopbackTransport, build_loopback_client
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.docker.profiles import MailpitError
from localprod.models import ProjectConfig

pytestmark = pytest.mark.unit

FAKE_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBCgKCAQEAtestholder\n"
    "-----END CERTIFICATE-----\n"
)


def _make_project(
    *,
    domain: str = "demo.internal",
    health_path: str = "/health",
    profiles: list[str] | None = None,
) -> ProjectConfig:
    """Create a sample `ProjectConfig` for offline smoke test unit checks."""
    return ProjectConfig(
        slug="demo",
        name="Demo App",
        domain=domain,
        mode="managed",
        health_path=health_path,
        profiles=list(profiles or []),
    )


def _make_all_pass_handler(
    domain: str = "demo.internal",
    *,
    health_path: str = "/health",
) -> Callable[[httpx.Request], httpx.Response]:
    """Build a mock HTTP handler returning healthy Stage 1 responses across all routes."""
    uploaded_media: dict[str, bytes] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.url.scheme == "http" and path == "/":
            return httpx.Response(308, headers={"Location": f"https://{domain}/"})
        if request.url.scheme == "https" and path == "/":
            return httpx.Response(
                200,
                json={"status": "ok", "x_forwarded_proto": "https"},
            )
        if path == health_path:
            return httpx.Response(200, json={"status": "ok"})
        if path == "/headers":
            return httpx.Response(
                200,
                json={
                    "headers": {"x-forwarded-proto": "https"},
                    "x_forwarded_proto": "https",
                },
            )
        if path == "/set-cookie":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "session=abc; Path=/; HttpOnly; SameSite=Lax; Secure"},
                json={"cookie_set": True},
            )
        if path == "/static/app.txt":
            return httpx.Response(
                200,
                content=b"static-ok\n",
                headers={"Cache-Control": "public, max-age=3600"},
            )
        if request.method == "POST" and path == "/upload":
            name = request.url.params.get("name") or request.headers.get("X-Upload-Filename") or ""
            uploaded_media[name] = request.read()
            return httpx.Response(201, json={"status": "uploaded", "filename": name})
        if request.method == "GET" and path.startswith("/media/"):
            name = path.removeprefix("/media/")
            if name in uploaded_media:
                return httpx.Response(200, content=uploaded_media[name])
            return httpx.Response(404, json={"error": "not_found"})
        return httpx.Response(404, json={"error": "not_found"})

    return handler


def _factory_for(
    handler: Callable[[httpx.Request], httpx.Response],
) -> Callable[[], httpx.Client]:
    """Wrap an `httpx.MockTransport` handler as a zero-arg client factory."""
    transport = httpx.MockTransport(handler)
    return lambda: httpx.Client(transport=transport, follow_redirects=False)


class _StubMailpit:
    """Minimal Mailpit stub supporting pass or failure outcomes."""

    def __init__(self, *, fail: bool = False) -> None:
        self._fail = fail

    def health(self) -> dict[str, Any]:
        if self._fail:
            raise MailpitError("connection refused")
        return {"Version": "v1.21.0"}


def test_smoke_all_pass_checklist() -> None:
    """Verify every default Stage 1 check passes when the target responds cleanly."""
    project = _make_project()
    checks = run_smoke_test(
        project,
        client_factory=_factory_for(_make_all_pass_handler()),
    )
    by_id = {item.id: item for item in checks}
    expected_ids = [
        "http_redirect",
        "tls_validity",
        "healthcheck",
        "forwarded_proto",
        "secure_cookie",
        "static_serving",
        "media_upload",
    ]
    assert list(by_id.keys()) == expected_ids
    for check_id in expected_ids:
        assert by_id[check_id].status == "pass", by_id[check_id].detail
    summary = summarize_smoke_checks(checks)
    assert summary["passed"] == 7
    assert summary["warned"] == 0
    assert summary["failed"] == 0
    assert summary["pending"] == 0


def test_smoke_http_non_redirect_and_temp_redirect_fail() -> None:
    """Non-redirect (200) and temporary redirect (302) on HTTP root must fail."""
    base = _make_all_pass_handler()

    def serve_200(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http" and request.url.path == "/":
            return httpx.Response(200, text="insecure plain http")
        return base(request)

    checks_200 = run_smoke_test(_make_project(), client_factory=_factory_for(serve_200))
    by_id_200 = {item.id: item for item in checks_200}
    assert by_id_200["http_redirect"].status == "fail"
    assert "200" in by_id_200["http_redirect"].detail

    def serve_302(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http" and request.url.path == "/":
            return httpx.Response(302, headers={"Location": "https://demo.internal/"})
        return base(request)

    checks_302 = run_smoke_test(_make_project(), client_factory=_factory_for(serve_302))
    by_id_302 = {item.id: item for item in checks_302}
    assert by_id_302["http_redirect"].status == "fail"
    assert "302" in by_id_302["http_redirect"].detail


def test_smoke_tls_ssl_error_fails_clearly() -> None:
    """Wrapped `ssl.SSLError` must be classified clearly as a TLS verification failure."""
    base = _make_all_pass_handler()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https" and request.url.path == "/":
            cause = ssl.SSLCertVerificationError("certificate verify failed: self-signed")
            err = httpx.ConnectError("handshake failed", request=request)
            raise err from cause
        return base(request)

    checks = run_smoke_test(_make_project(), client_factory=_factory_for(handler))
    tls_item = {item.id: item for item in checks}["tls_validity"]
    assert tls_item.status == "fail"
    assert "TLS certificate verification failed" in tls_item.detail


def test_smoke_healthcheck_redirect_loop_and_auth_fail() -> None:
    """Healthcheck returning 302 redirect loop or 401/403 auth gate must fail."""
    base = _make_all_pass_handler()

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(302, headers={"Location": "https://demo.internal/health"})
        return base(request)

    res_redir = {
        c.id: c
        for c in run_smoke_test(_make_project(), client_factory=_factory_for(redirect_handler))
    }
    assert res_redir["healthcheck"].status == "fail"
    assert "Redirect loop" in res_redir["healthcheck"].detail

    def auth_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(401, json={"detail": "unauthorized"})
        return base(request)

    res_auth = {
        c.id: c for c in run_smoke_test(_make_project(), client_factory=_factory_for(auth_handler))
    }
    assert res_auth["healthcheck"].status == "fail"
    assert "authentication" in res_auth["healthcheck"].detail


def test_smoke_missing_secure_cookie_warns() -> None:
    """Cookies served over HTTPS without the `Secure` attribute must trigger a warning."""
    base = _make_all_pass_handler()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/set-cookie":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "sessionid=xyz; Path=/; HttpOnly; SameSite=Lax"},
                json={"cookie_set": True},
            )
        return base(request)

    checks = run_smoke_test(_make_project(), client_factory=_factory_for(handler))
    cookie_item = {item.id: item for item in checks}["secure_cookie"]
    assert cookie_item.status == "warn"
    assert "sessionid" in cookie_item.detail


def test_smoke_missing_upload_endpoint_warns_gracefully() -> None:
    """Targets without `/upload` (`404`/`405`) produce a graceful warning instead of failing."""
    base = _make_all_pass_handler()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/upload":
            return httpx.Response(404, json={"error": "not_found"})
        return base(request)

    checks = run_smoke_test(_make_project(), client_factory=_factory_for(handler))
    upload_item = {item.id: item for item in checks}["media_upload"]
    assert upload_item.status == "warn"
    assert "skipping" in upload_item.detail.lower()


def test_smoke_forwarded_proto_fallback_and_static_cache_warning() -> None:
    """Verify `/headers` fallback to `/` and missing `Cache-Control` warning on static assets."""
    base = _make_all_pass_handler()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/headers":
            return httpx.Response(404)
        if request.url.path == "/static/app.txt":
            return httpx.Response(200, content=b"hello")
        return base(request)

    checks = {
        c.id: c for c in run_smoke_test(_make_project(), client_factory=_factory_for(handler))
    }
    assert checks["forwarded_proto"].status == "pass"
    assert "via /" in checks["forwarded_proto"].detail
    assert checks["static_serving"].status == "warn"
    assert "Cache-Control" in checks["static_serving"].detail


def test_smoke_mailpit_hook_pass_and_fail() -> None:
    """Mailpit check runs only when enabled or injected and surfaces pass/fail accurately."""
    project = _make_project(profiles=["mailpit"])
    checks_pass = {
        c.id: c
        for c in run_smoke_test(
            project,
            client_factory=_factory_for(_make_all_pass_handler()),
            mailpit_client=_StubMailpit(fail=False),
        )
    }
    assert checks_pass["mailpit_check"].status == "pass"
    assert "v1.21.0" in checks_pass["mailpit_check"].detail

    checks_fail = {
        c.id: c
        for c in run_smoke_test(
            project,
            client_factory=_factory_for(_make_all_pass_handler()),
            mailpit_client=_StubMailpit(fail=True),
        )
    }
    assert checks_fail["mailpit_check"].status == "fail"
    assert "connection refused" in checks_fail["mailpit_check"].detail

    checks_no_client = {
        c.id: c
        for c in run_smoke_test(
            project,
            client_factory=_factory_for(_make_all_pass_handler()),
            mailpit_client=None,
        )
    }
    assert checks_no_client["mailpit_check"].status == "warn"


def test_loopback_transport_rewrites_host_and_sni() -> None:
    """`LocalProdLoopbackTransport` must connect to `127.0.0.1` while keeping `Host` and SNI."""
    captured: list[httpx.Request] = []

    class _InspectTransport(LocalProdLoopbackTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return super().handle_request(request)

    def _capture_super(self: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, content=DEFAULT_SMOKE_UPLOAD_CONTENT)

    transport = _InspectTransport("App.Internal", connect_ip="127.0.0.1", verify=False)
    monkeypatch_attr = httpx.HTTPTransport.handle_request
    try:
        httpx.HTTPTransport.handle_request = _capture_super  # type: ignore[method-assign]
        with httpx.Client(transport=transport) as client:
            resp = client.get("https://app.internal:18443/health")
    finally:
        httpx.HTTPTransport.handle_request = monkeypatch_attr  # type: ignore[method-assign]

    assert resp.status_code == 200
    assert len(captured) == 1
    req = captured[0]
    assert req.url.host == "127.0.0.1"
    assert req.url.port == 18443
    assert req.headers["host"] == "app.internal"
    assert req.extensions["sni_hostname"] == b"app.internal"

    with pytest.raises(ValueError, match="Invalid target domain"):
        build_loopback_client("bad host\r\n.internal")
    with pytest.raises(ValueError, match="Invalid http_port"):
        build_loopback_client("app.internal", http_port=0)


def test_smoke_api_route_auth_and_summary(tmp_path: Path) -> None:
    """`POST /api/projects/{slug}/smoke` requires auth and returns checklist + summary."""
    home_dir = tmp_path / "home"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    store = ProjectStore(localprod_home=home_dir)
    project = _make_project(domain="api-smoke.internal").model_copy(
        update={"path": str(repo_dir)}
    )
    store.save_project(project)

    def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        _ = timeout_s
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="caddy-cid-123\n", stderr="")
        if cmd[:2] == ["docker", "exec"] and "cat" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=FAKE_PEM, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")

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
    app.state.smoke_client_factory = _factory_for(
        _make_all_pass_handler(domain="api-smoke.internal")
    )
    auth = app.state.session_auth

    client = TestClient(app, base_url="http://127.0.0.1:8787")

    # 1. Unauthenticated POST must be rejected with 403.
    unauth = client.post("/api/projects/demo/smoke", json={})
    assert unauth.status_code == 403

    # 2. Authenticated POST executes smoke checks and returns summary counts.
    resp = client.post(
        "/api/projects/demo/smoke",
        json={"http_port": 18080, "https_port": 18443},
        headers={
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
        },
        cookies={CSRF_COOKIE_NAME: auth.csrf_token},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["slug"] == "demo"
    assert len(body["checks"]) == 7
    assert body["summary"]["passed"] == 7
    assert body["summary"]["failed"] == 0
    assert body["summary"]["warned"] == 0
    assert body["summary"]["pending"] == 0
    assert body["summary"]["total_duration_ms"] >= 0.0
