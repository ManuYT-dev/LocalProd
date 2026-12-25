"""Unit tests for Commit 06: Load & Breakpoint, Spark Profiler, Run History, and charts.js."""

from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
SCRIPT_TAG_PATTERN = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)


@pytest.mark.unit
def test_load_profiler_history_html_markers_and_csp(client: TestClient) -> None:
    """Views 4, 5, and 6 expose required controls, tutorials, and zero inline scripts/CDNs."""
    resp = client.get("/")
    assert resp.status_code == 200
    raw_html = resp.text
    text = html.unescape(raw_html)

    assert not EXTERNAL_URL_PATTERN.search(raw_html)

    script_srcs: list[str] = []
    for attrs, body in SCRIPT_TAG_PATTERN.findall(raw_html):
        assert not body.strip(), "Inline <script> bodies violate strict offline CSP"
        src_match = re.search(r'src="([^"]+)"', attrs)
        assert src_match is not None
        script_srcs.append(src_match.group(1))

    assert "/vendor/chart.umd.min.js" in script_srcs
    assert "/static/charts.js" in script_srcs
    assert script_srcs.index("/vendor/chart.umd.min.js") < script_srcs.index("/static/charts.js")
    assert script_srcs.index("/static/charts.js") < script_srcs.index("/static/app.js")

    for marker in (
        # View 4: Load & Breakpoint
        "view-load",
        "Find My Limit",
        "Traffic Mix",
        "Abort",
        "Worker Starvation",
        "Sample Failure Inspector",
        "chart-load-latency",
        "chart-load-resources",
        "btn-load-mode-mix",
        "btn-load-mode-breakpoint",
        "btn-load-view-toggle",
        "worker-starvation-banner",
        "persona-editor-card",
        "sample-failure-inspector",
        # View 5: Profiler (Spark)
        "view-profiler",
        "py-spy",
        "memray",
        "TODO",
        "flamegraph-panel",
        "hotspot-table-card",
        "btn-capture-profile",
        "select-profiler-tool",
        "input-profiler-duration",
        # View 6: Run History
        "view-history",
        "Run A",
        "Run B",
        "Export HTML",
        "Export Markdown",
        "Export JSON",
        "select-run-a",
        "select-run-b",
        "run-diff-card",
        # Dismissible tutorials
        "tutorial-callout",
        "btn-dismiss-tutorial",
        "btn-tutorials",
    ):
        assert marker in text, f"Missing Commit 06 HTML marker: {marker}"

    # Verify flamegraph avoids unsafe innerHTML / x-html injection directives.
    assert "x-html=" not in raw_html


@pytest.mark.unit
def test_charts_js_controller_contract_and_no_external_urls(client: TestClient) -> None:
    """charts.js serves offline with LocalProdCharts API and explicit this references."""
    resp = client.get("/static/charts.js")
    assert resp.status_code == 200
    js = resp.text

    assert not EXTERNAL_URL_PATTERN.search(js)
    assert "window.LocalProdCharts" in js
    assert "this.latencyChart" in js
    assert "this.resourceChart" in js
    for method in (
        "mountLatencyChart(",
        "mountResourceChart(",
        "update(",
        "setTheme(",
        "dispose(",
        "setRpsOverlay(",
    ):
        assert method in js, f"Missing charts.js method: {method}"


@pytest.mark.unit
def test_load_profiler_history_js_contracts_and_tutorials(client: TestClient) -> None:
    """app.js and apiClient.js expose Commit 06 helpers and tutorials for all 8 views."""
    app_resp = client.get("/static/app.js")
    assert app_resp.status_code == 200
    app_js = app_resp.text
    assert not EXTERNAL_URL_PATTERN.search(app_js)

    for marker in (
        "LocalProdCharts",
        "_startMockLoadTicker(",
        "_stopMockLoadTicker(",
        "setLoadMode(",
        "addPersona(",
        "removePersona(",
        "toggleFailureSample(",
        "captureProfile(",
        "flamegraphRows",
        "selectFlameFrame(",
        "runDiffRows",
        "exportRunReport(",
        "dismissCurrentTutorial(",
        "toggleTutorials(",
    ):
        assert marker in app_js, f"Missing app.js Commit 06 symbol: {marker}"

    # Ensure all 8 views have tutorial entries defined in VIEW_TUTORIALS.
    for view_key in (
        "control:",
        "smoke:",
        "recorder:",
        "load:",
        "profiler:",
        "history:",
        "settings:",
        "demos:",
    ):
        assert view_key in app_js, f"Missing contextual tutorial entry for {view_key}"

    api_resp = client.get("/static/apiClient.js")
    assert api_resp.status_code == 200
    api_js = api_resp.text
    assert not EXTERNAL_URL_PATTERN.search(api_js)

    for method in ("compareRuns(", "exportRunReport(", "startProfile("):
        assert method in api_js, f"Missing apiClient.js Commit 06 method: {method}"
