"""Unit tests for Commit 04: Settings & Env, resource presets, headroom, and secret-split UI."""

from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
SCRIPT_TAG_PATTERN = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)


@pytest.mark.unit
def test_settings_view_markers_csp_and_no_external_urls(client: TestClient) -> None:
    """View 7 exposes all required connection, build, preset, headroom, and env controls."""
    resp = client.get("/")
    assert resp.status_code == 200
    raw_html = resp.text
    text = html.unescape(raw_html)

    # Zero external URLs anywhere in HTML
    assert not EXTERNAL_URL_PATTERN.search(raw_html)

    # Zero inline <script> blocks
    for attrs, body in SCRIPT_TAG_PATTERN.findall(raw_html):
        assert not body.strip(), "Inline <script> bodies violate strict offline CSP"
        assert re.search(r'src="([^"]+)"', attrs) is not None

    required_html_markers = (
        "view-settings",
        "btn-mode-managed",
        "btn-mode-attach",
        "Unlimited",
        "Custom",
        "Swap-Lock",
        "vCPU",
        "CPU %",
        "Max Upload Size",
        "apt",
        "Dockerfile",
        ".env.secrets",
        "project.yaml",
        "Reveal",
        "Headroom",
        "^[a-z0-9]",
        "request_body",
        "mem_limit",
        "memswap_limit",
        "host.docker.internal:host-gateway",
        "input-env-key",
        "input-env-value",
        "input-env-secret",
        "btn-add-env",
        "slider-ram-mb",
        "input-cpu-vcpu",
        "input-cpu-pct",
        "input-apt-packages",
        "apt-validation-error",
        "headroom-panel",
        "headroom-status-message",
    )
    for marker in required_html_markers:
        assert marker in text, f"Missing Settings & Env HTML marker: {marker}"


@pytest.mark.unit
def test_settings_js_contracts_and_no_external_urls(client: TestClient) -> None:
    """app.js and apiClient.js expose settings/env methods cleanly without external URLs."""
    app_resp = client.get("/static/app.js")
    assert app_resp.status_code == 200
    app_js = app_resp.text
    assert not EXTERNAL_URL_PATTERN.search(app_js)

    for marker in (
        "Tiny VPS",
        "Small",
        "Medium",
        "Unlimited",
        "Custom",
        "selectResourcePreset(",
        "setCpuVcpu(",
        "setCpuPct(",
        "setMemoryMb(",
        "toggleSwapLock(",
        "validateAptDraft(",
        "addAptPackages(",
        "setUseCustomDockerfile(",
        "setMaxUploadMb(",
        "addEnvVar(",
        "toggleRevealSecret(",
        "toggleEnvRowSecret(",
        "removeEnvVar(",
        "effectiveRamMb",
        "headroomPct",
        "headroomLevel",
        "^[a-z0-9][a-z0-9+.-]*$",
    ):
        assert marker in app_js, f"Missing app.js Settings symbol: {marker}"

    api_resp = client.get("/static/apiClient.js")
    assert api_resp.status_code == 200
    api_js = api_resp.text
    assert not EXTERNAL_URL_PATTERN.search(api_js)

    for method in (
        "updateProjectSettings(",
        "addEnvVar(",
        "toggleEnvSecret(",
        "removeEnvVar(",
        "revealEnvSecret(",
    ):
        assert method in api_js, f"Missing apiClient.js method: {method}"
