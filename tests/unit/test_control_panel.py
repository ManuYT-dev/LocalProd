"""Unit tests for Commit 03: XAMPP-style Control Panel view, drawers, and terminal.js."""

from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
SCRIPT_TAG_PATTERN = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)


@pytest.mark.unit
def test_control_panel_markers_and_readonly_caddyfile(client: TestClient) -> None:
    """Control Panel HTML exposes all required service actions, confirmations, and drawers."""
    resp = client.get("/")
    assert resp.status_code == 200
    raw_html = resp.text
    text = html.unescape(raw_html)

    assert not EXTERNAL_URL_PATTERN.search(raw_html)

    # Zero inline scripts + terminal.js & xterm.css linked
    script_srcs: list[str] = []
    for attrs, body in SCRIPT_TAG_PATTERN.findall(raw_html):
        assert not body.strip()
        src_match = re.search(r'src="([^"]+)"', attrs)
        assert src_match is not None
        script_srcs.append(src_match.group(1))

    assert "/vendor/xterm.min.js" in script_srcs
    assert "/vendor/addon-fit.min.js" in script_srcs
    assert "/static/terminal.js" in script_srcs
    assert script_srcs.index("/static/terminal.js") < script_srcs.index("/static/app.js")
    assert 'href="/vendor/xterm.css"' in raw_html

    # Required Control Panel controls & badges
    for marker in (
        "precheck-banner",
        "btn-toggle-mode-preview",
        "btn-view-caddyfile",
        "View Generated Caddyfile",
        "select-proxy-throttling",
        ">Off</option>",
        ">4G</option>",
        ">3G</option>",
        "LAN Access",
        "OOM 137",
        "THROTTLED",
        "Restart (SIGTERM)",
        "Force Kill (SIGKILL)",
        "Confirm SIGKILL",
        "Snapshot",
        "Restore",
        "Confirm Reset",
        "Inspect Active",
        "Open Inbox (127.0.0.1:8025)",
        "Chaos:",
        "Attach Mode",
        "drawer-logs",
        "btn-logs-sev-all",
        "btn-logs-sev-error",
        "btn-logs-sev-warn",
        "btn-logs-sev-info",
        "input-logs-filter",
        "btn-logs-regex-toggle",
        "logs-regex-error",
        'data-jump-logs="proxy"',
        'data-jump-logs="app"',
        "drawer-shell",
        "lp-xterm-container",
        "modal-caddyfile",
        "modal-confirm-sigkill",
        "modal-confirm-db-reset",
        "Read-only preview",
    ):
        assert marker in text, f"Missing Control Panel marker: {marker}"

    # Verify Caddyfile preview element is strictly read-only
    assert re.search(
        r'<textarea[^>]*id="caddyfile-readonly-view"[^>]*\breadonly\b',
        raw_html,
    ) is not None


@pytest.mark.unit
def test_terminal_js_controller_contract(client: TestClient) -> None:
    """terminal.js serves offline with LocalProdTerminal API, FitAddon, and mock commands."""
    resp = client.get("/static/terminal.js")
    assert resp.status_code == 200
    js = resp.text

    assert not EXTERNAL_URL_PATTERN.search(js)
    assert "window.LocalProdTerminal" in js
    assert "FitAddon" in js
    assert "this.terminal" in js
    for method in ("mount(", "fit(", "dispose(", "setTheme("):
        assert method in js
    for cmd in ('"help"', '"ls"', '"env"', '"ps"', '"whoami"', '"clear"'):
        assert cmd in js
