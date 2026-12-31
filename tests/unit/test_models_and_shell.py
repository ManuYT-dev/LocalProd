"""Unit tests for Commit 02: Pydantic models, mockData schema parity, and Mission Control shell."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from localprod.api.app import WEBUI_DIR, _inject_auth_meta_tags, create_app
from localprod.api.security import SessionAuth
from localprod.config.store import ProjectStore
from localprod.models import (
    EnvVarItem,
    MockWorkspaceFixture,
    ProjectConfig,
    ServiceState,
)

MOCK_JSON_PATTERN = re.compile(
    r"/\*\s*MOCK_JSON_START\s*\*/(.*?)/\*\s*MOCK_JSON_END\s*\*/",
    re.DOTALL,
)
EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
CSS_COMMENT_PATTERN = re.compile(r"/\*.*?\*/", re.DOTALL)
SCRIPT_TAG_PATTERN = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)

EXPECTED_NAV_LABELS = (
    "Control Panel",
    "Smoke & Security",
    "Flow Recorder",
    "Load & Breakpoint",
    "Profiler (Spark)",
    "Run History",
    "Settings & Env",
    "Demo Apps",
)

EXPECTED_TOP_BAR_LABELS = (
    "Start All",
    "Stop All",
    "Smoke Test",
    "Record Flow",
    "Stop Recording",
    "Profile CPU/RAM",
    "Run Load Test",
    "Abort",
    "Tutorials",
)


def _load_mock_data_json() -> dict[str, object]:
    """Extract and parse the JSON fixture embedded in webui/static/mockData.js."""
    mock_file: Path = WEBUI_DIR / "static" / "mockData.js"
    raw_js = mock_file.read_text(encoding="utf-8")
    match = MOCK_JSON_PATTERN.search(raw_js)
    assert match is not None, "MOCK_JSON_START/END markers missing from mockData.js"
    return json.loads(match.group(1))


@pytest.mark.unit
def test_mock_data_validates_strictly_against_pydantic_schema() -> None:
    """webui/static/mockData.js round-trips verbatim through MockWorkspaceFixture."""
    payload = _load_mock_data_json()
    fixture = MockWorkspaceFixture.model_validate(payload)

    assert fixture.active_project_slug == "wagtail-blog"
    assert len(fixture.projects) >= 3
    slugs = {proj.slug for proj in fixture.projects}
    assert {"wagtail-blog", "fastapi-api", "flask-shop"}.issubset(slugs)

    # Confirm managed running stack has OOM 137 + throttled diagnostic examples.
    wagtail_services = fixture.services["wagtail-blog"]
    assert any(svc.oom_killed and svc.exit_code == 137 for svc in wagtail_services)
    assert any(svc.throttled for svc in wagtail_services)

    # Confirm attach mode project omits resource caps cleanly.
    attach_proj = next(proj for proj in fixture.projects if proj.slug == "fastapi-api")
    assert attach_proj.mode == "attach"
    assert attach_proj.resources.cpus is None
    assert attach_proj.resources.memory_mb is None

    # Confirm all 6 demo apps are present.
    assert len(fixture.demo_apps) == 6

    # Confirm zero raw secrets leak in mockData env_vars.
    for proj in fixture.projects:
        for env in proj.env_vars:
            if env.is_secret:
                assert env.value is None
                assert env.masked_value
                assert env.storage_target == ".env.secrets"


@pytest.mark.unit
def test_pydantic_models_reject_invalid_enums_and_security_violations() -> None:
    """Core schemas enforce domain/apt allowlists, secret isolation, and strict enums."""
    with pytest.raises(ValidationError):
        EnvVarItem(
            key="API_SECRET",
            value=None,
            is_secret=True,
            masked_value="••••",
            storage_target="project.yaml",
        )

    with pytest.raises(ValidationError):
        ProjectConfig(
            slug="bad-domain",
            name="Bad Domain",
            domain="example.com",
        )

    with pytest.raises(ValidationError):
        ProjectConfig(
            slug="bad-apt",
            name="Bad Apt",
            domain="app.internal",
            apt_packages=["libpq-dev; rm -rf /"],
        )

    with pytest.raises(ValidationError):
        ServiceState(
            id="app",
            name="App",
            role="app",
            status="crashed",  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        ProjectConfig(
            slug="extra-field",
            name="Extra Field",
            domain="app.test",
            unexpected_key="forbidden",  # type: ignore[call-arg]
        )


@pytest.mark.unit
def test_mission_control_shell_html_csp_and_static_assets(client: TestClient) -> None:
    """Mission Control HTML contains 8 nav tabs, top bar actions, zero inline scripts, zero CDNs."""
    response = client.get("/")
    assert response.status_code == 200
    raw_html = response.text
    unescaped_html = html.unescape(raw_html)

    assert not EXTERNAL_URL_PATTERN.search(raw_html)

    for label in EXPECTED_NAV_LABELS:
        assert label in unescaped_html, f"Missing nav rail label: {label}"

    for label in EXPECTED_TOP_BAR_LABELS:
        assert label in unescaped_html, f"Missing top bar control: {label}"

    # Verify zero inline <script> blocks and confirm required script bundles are loaded.
    script_srcs: list[str] = []
    for attrs, body in SCRIPT_TAG_PATTERN.findall(raw_html):
        assert not body.strip(), "Inline <script> bodies violate strict offline CSP"
        src_match = re.search(r'src="([^"]+)"', attrs)
        assert src_match is not None, f"<script> missing src attribute: {attrs}"
        script_srcs.append(src_match.group(1))

    for required_src in (
        "/static/mockData.js",
        "/static/apiClient.js",
        "/static/app.js",
        "/vendor/alpine.min.js",
    ):
        assert required_src in script_srcs

    # Confirm all static JS files are served cleanly and contain zero external URLs.
    for static_js in ("mockData.js", "apiClient.js", "app.js"):
        resp = client.get(f"/static/{static_js}")
        assert resp.status_code == 200
        assert len(resp.content) > 200
        assert not EXTERNAL_URL_PATTERN.search(resp.text)


@pytest.mark.unit
def test_compiled_tailwind_css_contains_shell_utilities(client: TestClient) -> None:
    """Compiled webui/static/app.css includes x-cloak, dark variant, pulse dot, and zero CDNs."""
    css_resp = client.get("/static/app.css")
    assert css_resp.status_code == 200
    css_text = CSS_COMMENT_PATTERN.sub("", css_resp.text)
    assert not EXTERNAL_URL_PATTERN.search(css_text)
    assert "[x-cloak]" in css_text
    assert ".dark" in css_text
    assert ".lp-pulse-dot" in css_text


@pytest.mark.unit
def test_active_project_meta_tags_escaped_and_empty_when_unregistered(tmp_path: Path) -> None:
    """Injected active project meta tags escape HTML chars and stay empty when none registered."""
    auth = SessionAuth(port=8787, localprod_home=tmp_path / "auth_home")
    escaped_html = _inject_auth_meta_tags(
        "<html><head></head><body></body></html>",
        auth,
        active_slug='slug"with<chars>&1',
        active_domain='bad"domain<xss>&.internal',
    )
    assert (
        '<meta name="localprod-active-slug" content="slug&quot;with&lt;chars&gt;&amp;1" />'
        in escaped_html
    )
    assert (
        '<meta name="localprod-active-domain" content="bad&quot;domain&lt;xss&gt;&amp;.internal" />'
        in escaped_html
    )

    empty_home = tmp_path / "empty_home"
    empty_app = create_app(host="127.0.0.1", port=8787, localprod_home=empty_home)
    empty_client = TestClient(empty_app, base_url="http://127.0.0.1:8787")
    empty_resp = empty_client.get("/")
    assert empty_resp.status_code == 200
    assert '<meta name="localprod-active-slug" content="" />' in empty_resp.text
    assert '<meta name="localprod-active-domain" content="" />' in empty_resp.text

    active_home = tmp_path / "active_home"
    repo_dir = tmp_path / "demo_repo"
    repo_dir.mkdir()
    store = ProjectStore(localprod_home=active_home)
    store.save_project(
        ProjectConfig(
            slug="hydration-demo",
            name="Hydration Demo",
            domain="hydration.internal",
            path=str(repo_dir),
            mode="managed",
        )
    )
    active_app = create_app(
        host="127.0.0.1",
        port=8787,
        localprod_home=active_home,
        project_store=store,
    )
    active_client = TestClient(active_app, base_url="http://127.0.0.1:8787")
    active_resp = active_client.get("/")
    assert active_resp.status_code == 200
    assert '<meta name="localprod-active-slug" content="hydration-demo" />' in active_resp.text
    assert (
        '<meta name="localprod-active-domain" content="hydration.internal" />'
        in active_resp.text
    )
