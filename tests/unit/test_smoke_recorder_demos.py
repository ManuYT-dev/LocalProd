"""Unit tests for Commit 05: Smoke & Security, Flow Recorder, and Demo Apps views."""

from __future__ import annotations

import html
import re

import pytest
from fastapi.testclient import TestClient

EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
SCRIPT_TAG_PATTERN = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)


@pytest.mark.unit
def test_smoke_recorder_demos_html_markers_and_csp(client: TestClient) -> None:
    """Views 2, 3, and 8 expose all required markers with zero inline scripts or external URLs."""
    resp = client.get("/")
    assert resp.status_code == 200
    raw_html = resp.text
    text = html.unescape(raw_html)

    assert not EXTERNAL_URL_PATTERN.search(raw_html)

    for attrs, body in SCRIPT_TAG_PATTERN.findall(raw_html):
        assert not body.strip(), "Inline <script> bodies violate strict offline CSP"
        assert re.search(r'src="([^"]+)"', attrs) is not None

    # View 2: Smoke & Security + OS Trust Helpers + Mobile/LAN QR card
    for marker in (
        "view-smoke",
        "btn-smoke-run-check",
        "btn-run-security-audit",
        "btn-open-os-trust",
        "smoke-checklist",
        "shutdown-drain-card",
        "SIGTERM",
        "SIGKILL",
        "os-trust-helpers-card",
        "mobile-lan-qr-card",
        "lan-qr-svg",
        "btn-download-root-crt",
        "sslip.io",
        "A</span> record",
    ):
        assert marker in text, f"Missing Smoke & Security HTML marker: {marker}"

    # View 3: Flow Recorder + .har dropzone + Step Builder + Redaction Modal
    for marker in (
        "view-recorder",
        "btn-recorder-toggle",
        "select-active-flow",
        "btn-review-redactions",
        "btn-save-flow",
        "har-dropzone",
        "input-har-file",
        "btn-load-sample-har",
        ".har",
        "synthetic-uploads-panel",
        "step-builder-card",
        "{{csrf_token}}",
        "input-step-method",
        "input-step-path",
        "input-step-status",
        "input-step-assert",
        "input-step-wait",
        "input-step-upload",
        "btn-add-step",
        "413",
        "request_body",
        "modal-redaction-review",
        "authorization",
        "cookies",
        "csrf_tokens",
        "passwords",
        "env_secrets",
        "in memory before disk write",
    ):
        assert marker in text, f"Missing Flow Recorder HTML marker: {marker}"

    # View 8: Demo Apps
    for marker in (
        "view-demos",
        "Demo Apps",
        "demo-apps-grid",
        "Launch Demo",
    ):
        assert marker in text, f"Missing Demo Apps HTML marker: {marker}"


@pytest.mark.unit
def test_smoke_recorder_demos_js_contracts_and_snippets(client: TestClient) -> None:
    """app.js and apiClient.js include trust commands, scrubber, upload fixtures, and demo hooks."""
    app_resp = client.get("/static/app.js")
    assert app_resp.status_code == 200
    app_js = app_resp.text
    assert not EXTERNAL_URL_PATTERN.search(app_js)

    for marker in (
        "Import-Certificate",
        "security add-trusted-cert",
        "update-ca-certificates",
        "curl --resolve",
        "SECURE_PROXY_SSL_HEADER",
        "ProxyFix",
        "sslip.io",
        "2MB JPEG",
        "5MB PDF",
        "50MB oversized",
        "{{csrf_token}}",
        "[REDACTED]",
        "TLS & Redirects",
        "Healthcheck",
        "Static & Media",
        "Mailpit",
        "Security Audit",
        "Shutdown Probe",
        "runSecurityAudit(",
        "openOsTrustHelpers(",
        "downloadMockRootCert(",
        "addOrUpdateStep(",
        "moveFlowStep(",
        "deleteFlowStep(",
        "attachSyntheticUpload(",
        "saveActiveFlow(",
        "_scrubHarObject(",
        "handleHarDrop(",
        "handleHarFileInput(",
        "loadSampleHar(",
        "openRedactionReview(",
        "launchDemo(",
        "redaction",
    ):
        assert marker in app_js, f"Missing app.js Commit 05 symbol/snippet: {marker}"

    api_resp = client.get("/static/apiClient.js")
    assert api_resp.status_code == 200
    api_js = api_resp.text
    assert not EXTERNAL_URL_PATTERN.search(api_js)

    for method in (
        "runSecurityAudit(",
        "importHarPreview(",
        "saveFlow(",
        "launchDemoApp(",
    ):
        assert method in api_js, f"Missing apiClient.js Commit 05 method: {method}"
