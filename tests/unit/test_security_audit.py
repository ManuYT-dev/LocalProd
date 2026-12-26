"""Unit tests for expanded Stage 1 security audit, SIGTERM/SIGKILL probe, and audit API routes."""

from __future__ import annotations

import gzip
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.audit.security import (
    EXEC_FORM_CMD_TIP,
    run_security_audit,
    run_shutdown_probe,
)
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.models import EnvVarItem, ProjectConfig

pytestmark = pytest.mark.unit

FAKE_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBCgKCAQEAtestholder\n"
    "-----END CERTIFICATE-----\n"
)


def _make_project(
    *,
    domain: str = "secure.internal",
    mode: str = "managed",
    env_vars: list[EnvVarItem] | None = None,
) -> ProjectConfig:
    """Create a sample `ProjectConfig` for offline security audit unit tests."""
    return ProjectConfig(
        slug="secure-demo",
        name="Secure Demo",
        domain=domain,
        mode=mode,  # type: ignore[arg-type]
        env_vars=list(env_vars or []),
    )


def _make_secure_handler() -> Callable[[httpx.Request], httpx.Response]:
    """Build a mock HTTPS handler that passes every single expanded security audit check."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                json={"service": "demo", "status": "ok", "debug": False},
                headers={
                    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Content-Security-Policy": "default-src 'self'",
                },
            )
        if path in {"/.env", "/.git/config", "/__debug__/"}:
            return httpx.Response(404, text="Not Found")
        if path == "/__localprod_nonexistent_404__":
            return httpx.Response(404, json={"error": "not_found"})
        if path == "/500":
            return httpx.Response(500, json={"error": "internal_server_error"})
        if path == "/static/app.txt":
            return httpx.Response(
                200,
                content=gzip.compress(b"static-asset-content\n"),
                headers={
                    "Cache-Control": "public, max-age=3600, immutable",
                    "Content-Encoding": "gzip",
                },
            )
        if path == "/slow":
            return httpx.Response(200, json={"status": "ok", "slept_ms": 10})
        return httpx.Response(404, text="Not Found")

    return handler


def _factory_for(
    handler: Callable[[httpx.Request], httpx.Response],
) -> Callable[[], httpx.Client]:
    """Wrap an `httpx.MockTransport` handler as a zero-arg client factory."""
    transport = httpx.MockTransport(handler)
    return lambda: httpx.Client(transport=transport, follow_redirects=False)


def _make_docker_inspect_runner(
    *,
    app_user: str = "appuser",
    published_ports_stdout: str = "",
) -> Callable[[list[str], float], subprocess.CompletedProcess[str]]:
    """Return a mock Docker CLI runner for `docker ps`, `docker port`, and `docker inspect`."""

    def runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
        _ = timeout_s
        if cmd[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="cid-app-001\n", stderr="")
        if cmd[:2] == ["docker", "port"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=published_ports_stdout, stderr="")
        if cmd[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{app_user}\n", stderr="")
        if cmd[:2] == ["docker", "exec"] and "cat" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=FAKE_PEM, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")

    return runner


def test_security_audit_all_pass_baseline() -> None:
    """All 9 expanded security checks pass against a properly hardened target."""
    project = _make_project(
        env_vars=[
            EnvVarItem(key="DEBUG", value="False", is_secret=False, storage_target="project.yaml"),
            EnvVarItem(
                key="ALLOWED_HOSTS",
                value="secure.internal",
                is_secret=False,
                storage_target="project.yaml",
            ),
        ]
    )
    checks = run_security_audit(
        project,
        compose_project="localprod_secure",
        client_factory=_factory_for(_make_secure_handler()),
        inspect_runner=_make_docker_inspect_runner(app_user="1000:1000"),
    )
    by_id = {item.id: item for item in checks}
    expected_ids = [
        "debug_env_check",
        "allowed_hosts_check",
        "exposed_internal_ports",
        "security_headers",
        "cors_policy",
        "sensitive_routes",
        "error_leak_probes",
        "non_root_container",
        "static_cache_and_compression",
    ]
    assert list(by_id.keys()) == expected_ids
    for check_id in expected_ids:
        assert by_id[check_id].status == "pass", f"{check_id}: {by_id[check_id].detail}"
    assert by_id["static_cache_and_compression"].category == "Static & Media"
    assert by_id["debug_env_check"].category == "Security Audit"


@pytest.mark.parametrize("raw_val", ["True", "true", "1", "yes", "ON"])
def test_debug_env_check_flags_truthy_values_and_body_markers(raw_val: str) -> None:
    """Truthy `DEBUG` values in `project.env_vars` and debug body markers must fail."""
    project = _make_project(
        env_vars=[
            EnvVarItem(key="DEBUG", value=raw_val, is_secret=False, storage_target="project.yaml"),
        ]
    )
    checks = {
        c.id: c
        for c in run_security_audit(
            project,
            client_factory=_factory_for(_make_secure_handler()),
        )
    }
    assert checks["debug_env_check"].status == "fail"
    assert "DEBUG=" in checks["debug_env_check"].detail

    base = _make_secure_handler()

    def body_debug_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, json={"debug": True, "debug_banner": "DEBUG=True"})
        return base(request)

    body_checks = {
        c.id: c
        for c in run_security_audit(
            _make_project(),
            client_factory=_factory_for(body_debug_handler),
        )
    }
    assert body_checks["debug_env_check"].status == "fail"


@pytest.mark.parametrize("raw_hosts", ["*", "secure.internal, *", '["*"]'])
def test_allowed_hosts_wildcard_flagged(raw_hosts: str) -> None:
    """`ALLOWED_HOSTS=*` in any common format must be flagged."""
    project = _make_project(
        env_vars=[
            EnvVarItem(
                key="ALLOWED_HOSTS",
                value=raw_hosts,
                is_secret=False,
                storage_target="project.yaml",
            )
        ]
    )
    checks = {
        c.id: c
        for c in run_security_audit(
            project,
            client_factory=_factory_for(_make_secure_handler()),
        )
    }
    assert checks["allowed_hosts_check"].status == "fail"
    assert "*" in checks["allowed_hosts_check"].detail


def test_exposed_internal_ports_via_port_checker_and_docker_port() -> None:
    """Published internal ports (`8000`, `5432`, `6379`, `1025`) must fail isolation checks."""
    project = _make_project()

    # 1. Via injectable port_checker returning mapping
    checks_map = {
        c.id: c
        for c in run_security_audit(
            project,
            client_factory=_factory_for(_make_secure_handler()),
            port_checker=lambda ports: {5432: "0.0.0.0:5432", 6379: "0.0.0.0:6379"},
        )
    }
    assert checks_map["exposed_internal_ports"].status == "fail"
    assert "5432" in checks_map["exposed_internal_ports"].detail
    assert "6379" in checks_map["exposed_internal_ports"].detail

    # 2. Via `docker port` inspection output
    published_output = "8000/tcp -> 0.0.0.0:8000\n1025/tcp -> 0.0.0.0:1025\n"
    checks_docker = {
        c.id: c
        for c in run_security_audit(
            project,
            compose_project="localprod_secure",
            client_factory=_factory_for(_make_secure_handler()),
            inspect_runner=_make_docker_inspect_runner(published_ports_stdout=published_output),
        )
    }
    assert checks_docker["exposed_internal_ports"].status == "fail"
    assert "8000" in checks_docker["exposed_internal_ports"].detail
    assert "1025" in checks_docker["exposed_internal_ports"].detail


def test_security_headers_missing_warns() -> None:
    """Missing HSTS, `nosniff`, or clickjacking headers on HTTPS `/` triggers a warning."""
    base = _make_secure_handler()

    def bare_root(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, json={"status": "ok"})
        return base(request)

    checks = {
        c.id: c
        for c in run_security_audit(_make_project(), client_factory=_factory_for(bare_root))
    }
    item = checks["security_headers"]
    assert item.status == "warn"
    assert "Strict-Transport-Security" in item.detail
    assert "X-Content-Type-Options: nosniff" in item.detail
    assert "X-Frame-Options" in item.detail


def test_cors_policy_reflected_or_wildcard_with_credentials_fails() -> None:
    """Wildcard or reflected arbitrary Origin paired with credentials must fail."""
    base = _make_secure_handler()

    def reflected_cors(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and request.headers.get("origin"):
            return httpx.Response(
                200,
                json={"status": "ok"},
                headers={
                    "Access-Control-Allow-Origin": request.headers["origin"],
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        return base(request)

    checks_reflected = {
        c.id: c
        for c in run_security_audit(_make_project(), client_factory=_factory_for(reflected_cors))
    }
    assert checks_reflected["cors_policy"].status == "fail"
    assert "evil.example" in checks_reflected["cors_policy"].detail

    def wildcard_cors(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and request.headers.get("origin"):
            return httpx.Response(
                200,
                json={"status": "ok"},
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        return base(request)

    checks_wildcard = {
        c.id: c
        for c in run_security_audit(_make_project(), client_factory=_factory_for(wildcard_cors))
    }
    assert checks_wildcard["cors_policy"].status == "fail"
    assert "*" in checks_wildcard["cors_policy"].detail


@pytest.mark.parametrize(
    ("route", "body"),
    [
        ("/.env", "SECRET_KEY=super-secret-value\nDEBUG=True\n"),
        ("/.git/config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"),
        ("/__debug__/", "<html><body>Django Debug Toolbar djdt panel</body></html>"),
    ],
)
def test_sensitive_routes_exposure_fails(route: str, body: str) -> None:
    """HTTP 200 on `/.env`, `/.git/config`, or `/__debug__/` with live markers must fail."""
    base = _make_secure_handler()

    def leaky_route(request: httpx.Request) -> httpx.Response:
        if request.url.path == route:
            return httpx.Response(200, text=body)
        return base(request)

    checks = {
        c.id: c
        for c in run_security_audit(_make_project(), client_factory=_factory_for(leaky_route))
    }
    assert checks["sensitive_routes"].status == "fail"
    assert route in checks["sensitive_routes"].detail


@pytest.mark.parametrize(
    ("route", "status_code", "body"),
    [
        (
            "/500",
            500,
            'Traceback (most recent call last):\n  File "app.py", line 10\nRuntimeError: boom\n',
        ),
        (
            "/__localprod_nonexistent_404__",
            404,
            (
                "<html><h1>Page not found</h1>"
                "<p>You're seeing this error because you have DEBUG = True</p></html>"
            ),
        ),
        (
            "/500",
            500,
            "<html><title>Werkzeug Debugger</title>The debugger caught an exception</html>",
        ),
        (
            "/500",
            500,
            "sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) relation missing",
        ),
    ],
)
def test_error_leak_probes_catch_tracebacks_debuggers_and_sql(
    route: str,
    status_code: int,
    body: str,
) -> None:
    """Verbose 404/500 tracebacks, Django/Werkzeug debug pages, and SQL leaks must fail."""
    base = _make_secure_handler()

    def leaky_error(request: httpx.Request) -> httpx.Response:
        if request.url.path == route:
            return httpx.Response(status_code, text=body)
        return base(request)

    checks = {
        c.id: c
        for c in run_security_audit(_make_project(), client_factory=_factory_for(leaky_error))
    }
    assert checks["error_leak_probes"].status == "fail"
    assert route in checks["error_leak_probes"].detail


@pytest.mark.parametrize("root_user", ["", "0", "root", "0:0", "root:root"])
def test_non_root_container_warns_for_root_and_passes_for_non_root(root_user: str) -> None:
    """Root container users warn while explicit non-root users pass."""
    project = _make_project()
    checks_root = {
        c.id: c
        for c in run_security_audit(
            project,
            compose_project="localprod_secure",
            client_factory=_factory_for(_make_secure_handler()),
            inspect_runner=_make_docker_inspect_runner(app_user=root_user),
        )
    }
    assert checks_root["non_root_container"].status == "warn"

    checks_non_root = {
        c.id: c
        for c in run_security_audit(
            project,
            compose_project="localprod_secure",
            client_factory=_factory_for(_make_secure_handler()),
            inspect_runner=_make_docker_inspect_runner(app_user="appuser"),
        )
    }
    assert checks_non_root["non_root_container"].status == "pass"
    assert "appuser" in checks_non_root["non_root_container"].detail


def test_static_cache_and_compression_check() -> None:
    """Static asset missing `Cache-Control` or `gzip`/`br` `Content-Encoding` warns cleanly."""
    base = _make_secure_handler()

    def uncompressed_static(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/static/app.txt":
            assert "gzip" in request.headers.get("accept-encoding", "").lower()
            return httpx.Response(
                200,
                content=b"plain-text-asset",
                headers={"Cache-Control": "public, max-age=3600"},
            )
        return base(request)

    checks = {
        c.id: c
        for c in run_security_audit(
            _make_project(),
            client_factory=_factory_for(uncompressed_static),
        )
    }
    item = checks["static_cache_and_compression"]
    assert item.status == "warn"
    assert "Content-Encoding" in item.detail


def test_shutdown_probe_sigterm_clean_vs_dropped_vs_sigkill() -> None:
    """Verify `SIGTERM` clean drain, `SIGTERM` drop tip, and `SIGKILL` abrupt drop metrics."""
    project = _make_project()
    restart_calls: list[tuple[str, int]] = []

    def ok_slow_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/slow"
        time.sleep(0.03)
        return httpx.Response(200, json={"status": "ok"})

    # 1. SIGTERM clean drain
    report_clean = run_shutdown_probe(
        project,
        signal="SIGTERM",
        concurrency=4,
        request_delay_ms=50,
        grace_period_s=10,
        client_factory=_factory_for(ok_slow_handler),
        restart_fn=lambda sig, grace: restart_calls.append((sig, grace)),
    )
    assert report_clean["signal"] == "SIGTERM"
    assert report_clean["total_requests"] == 4
    assert report_clean["completed_200"] == 4
    assert report_clean["dropped_or_error"] == 0
    assert report_clean["drained_cleanly"] is True
    assert report_clean["exec_form_cmd_tip"] == ""
    assert restart_calls == [("SIGTERM", 10)]

    # 2. SIGTERM with dropped requests emits exec_form_cmd_tip
    counter = {"n": 0}
    counter_lock = threading.Lock()

    def flaky_sigterm_handler(request: httpx.Request) -> httpx.Response:
        with counter_lock:
            idx = counter["n"]
            counter["n"] += 1
        if idx % 2 == 1:
            raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
        return httpx.Response(200, json={"status": "ok"})

    report_term_drop = run_shutdown_probe(
        project,
        signal="SIGTERM",
        concurrency=4,
        request_delay_ms=20,
        grace_period_s=10,
        client_factory=_factory_for(flaky_sigterm_handler),
        restart_fn=lambda: None,
    )
    assert report_term_drop["drained_cleanly"] is False
    assert report_term_drop["completed_200"] == 2
    assert report_term_drop["dropped_or_error"] == 2
    assert report_term_drop["exec_form_cmd_tip"] == EXEC_FORM_CMD_TIP
    assert "init: true" in report_term_drop["exec_form_cmd_tip"]

    # 3. SIGKILL reports dropped/errored in-flight requests cleanly without crashing
    def sigkill_drop_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("Connection reset by peer (SIGKILL)")

    report_kill = run_shutdown_probe(
        project,
        signal="SIGKILL",
        concurrency=3,
        request_delay_ms=20,
        grace_period_s=10,
        client_factory=_factory_for(sigkill_drop_handler),
        restart_fn=lambda sig, grace: None,
    )
    assert report_kill["signal"] == "SIGKILL"
    assert report_kill["total_requests"] == 3
    assert report_kill["completed_200"] == 0
    assert report_kill["dropped_or_error"] == 3
    assert report_kill["drained_cleanly"] is False
    assert report_kill["exec_form_cmd_tip"] == ""
    assert "SIGKILL" in report_kill["summary"]


def test_audit_api_routes_auth_and_payloads(tmp_path: Path) -> None:
    """Both `/audit/security` and `/audit/shutdown-probe` enforce auth (403) and return schemas."""
    home_dir = tmp_path / "home"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    store = ProjectStore(localprod_home=home_dir)
    project = _make_project(domain="api-audit.internal").model_copy(
        update={"path": str(repo_dir)}
    )
    store.save_project(project)

    fake_runner = _make_docker_inspect_runner(app_user="appuser")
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
    app.state.security_audit_client_factory = _factory_for(_make_secure_handler())
    app.state.security_audit_inspect_runner = fake_runner
    app.state.shutdown_probe_client_factory = _factory_for(_make_secure_handler())
    app.state.shutdown_probe_restart_fn = lambda sig, grace: None
    auth = app.state.session_auth

    client = TestClient(app, base_url="http://127.0.0.1:8787")

    # 1. Unauthenticated POSTs must return 403
    assert client.post("/api/projects/secure-demo/audit/security", json={}).status_code == 403
    assert client.post("/api/projects/secure-demo/audit/shutdown-probe", json={}).status_code == 403

    auth_headers = {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
    }
    auth_cookies = {CSRF_COOKIE_NAME: auth.csrf_token}

    # 2. Authenticated security audit returns 9 checks + summary
    sec_resp = client.post(
        "/api/projects/secure-demo/audit/security",
        json={"http_port": 18080, "https_port": 18443},
        headers=auth_headers,
        cookies=auth_cookies,
    )
    assert sec_resp.status_code == 200, sec_resp.text
    sec_body = sec_resp.json()
    assert sec_body["slug"] == "secure-demo"
    assert len(sec_body["checks"]) == 9
    assert sec_body["summary"]["passed"] == 9
    assert sec_body["summary"]["failed"] == 0

    # 3. Authenticated shutdown probe returns clean drain report
    probe_resp = client.post(
        "/api/projects/secure-demo/audit/shutdown-probe",
        json={
            "signal": "SIGTERM",
            "https_port": 18443,
            "concurrency": 3,
            "request_delay_ms": 10,
            "grace_period_s": 5,
        },
        headers=auth_headers,
        cookies=auth_cookies,
    )
    assert probe_resp.status_code == 200, probe_resp.text
    probe_body = probe_resp.json()
    assert probe_body["slug"] == "secure-demo"
    assert probe_body["signal"] == "SIGTERM"
    assert probe_body["total_requests"] == 3
    assert probe_body["completed_200"] == 3
    assert probe_body["dropped_or_error"] == 0
    assert probe_body["drained_cleanly"] is True
