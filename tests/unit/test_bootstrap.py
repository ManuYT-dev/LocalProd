"""Bootstrap tests for Commit 01: FastAPI static server, Host allowlist, CSP, and vendor assets."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from localprod.api.app import CONTENT_SECURITY_POLICY, WEBUI_DIR
from localprod.cli import app as cli_app

VENDOR_FILES = (
    "alpine.min.js",
    "chart.umd.min.js",
    "xterm.min.js",
    "xterm.css",
    "addon-fit.min.js",
)
EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
CSS_COMMENT_PATTERN = re.compile(r"/\*.*?\*/", re.DOTALL)


@pytest.mark.unit
@pytest.mark.parametrize("host", ["127.0.0.1:8787", "localhost:8787"])
def test_index_allows_loopback_hosts_and_sets_csp(client: TestClient, host: str) -> None:
    """GET / succeeds for loopback Host headers and emits the strict CSP."""
    response = client.get("/", headers={"host": host})
    assert response.status_code == 200
    assert response.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert response.headers["x-content-type-options"] == "nosniff"
    assert not EXTERNAL_URL_PATTERN.search(response.text)


@pytest.mark.unit
@pytest.mark.parametrize("host", ["evil.com", "evil.com:8787", "127.0.0.1:9999"])
def test_index_rejects_spoofed_hosts(client: TestClient, host: str) -> None:
    """GET / rejects non-allowlisted Host headers with HTTP 403."""
    response = client.get("/", headers={"host": host})
    assert response.status_code == 403


@pytest.mark.unit
def test_health_endpoint(client: TestClient) -> None:
    """GET /api/health returns ok status and package version."""
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "1.1.0"}


@pytest.mark.unit
def test_static_css_and_vendor_bundles_served(client: TestClient) -> None:
    """Compiled app.css and all vendored JS/CSS assets are served and non-empty."""
    css_resp = client.get("/static/app.css")
    assert css_resp.status_code == 200
    assert len(css_resp.content) > 100
    css_without_comments = CSS_COMMENT_PATTERN.sub("", css_resp.text)
    assert not EXTERNAL_URL_PATTERN.search(css_without_comments)

    for filename in VENDOR_FILES:
        resp = client.get(f"/vendor/{filename}")
        assert resp.status_code == 200, f"Missing vendor bundle: {filename}"
        assert len(resp.content) > 500, f"Vendor bundle unexpectedly small: {filename}"
        disk_path: Path = WEBUI_DIR / "vendor" / filename
        assert disk_path.is_file()


@pytest.mark.unit
def test_cli_ui_subcommand_and_loopback_guard() -> None:
    """`localprod ui` stays a named subcommand and refuses non-loopback hosts."""
    runner = CliRunner()
    help_result = runner.invoke(cli_app, ["ui", "--help"])
    assert help_result.exit_code == 0
    assert "--host" in help_result.output
    assert "--port" in help_result.output

    refuse_result = runner.invoke(cli_app, ["ui", "--host", "0.0.0.0"])
    assert refuse_result.exit_code == 2
    assert "non-loopback" in refuse_result.output.lower()
