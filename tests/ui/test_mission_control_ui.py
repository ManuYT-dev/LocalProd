"""Headless Chromium Playwright UI state tests against the ?mock=1 Mission Control UI."""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest
import uvicorn
from playwright.sync_api import Page, Route, expect

from localprod.api.app import create_app

pytestmark = pytest.mark.ui

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})

ALL_NAV_VIEWS: list[tuple[str, str]] = [
    ("control", "Control Panel"),
    ("smoke", "Smoke & Security"),
    ("recorder", "Flow Recorder"),
    ("load", "Load & Breakpoint"),
    ("profiler", "Profiler (Spark)"),
    ("history", "Run History"),
    ("settings", "Settings & Env"),
    ("demos", "Demo Apps"),
]


def _pick_free_port() -> int:
    """Reserve and return an available ephemeral loopback port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(base_url: str, thread: threading.Thread, timeout_s: float = 30.0) -> None:
    """Poll /api/health on the local Uvicorn server until HTTP 200 or timeout."""
    deadline = time.monotonic() + timeout_s
    health_url = f"{base_url}/api/health"
    last_error: str = "no response"

    while time.monotonic() < deadline:
        if not thread.is_alive():
            raise RuntimeError(f"Uvicorn server thread exited prematurely: {last_error}")
        try:
            response = httpx.get(health_url, timeout=2.0, trust_env=False)
            if response.status_code == 200:
                return
            last_error = f"HTTP {response.status_code}"
        except httpx.HTTPError as exc:
            last_error = str(exc)
        time.sleep(0.05)

    raise TimeoutError(f"LocalProd UI server did not become healthy at {health_url}: {last_error}")


@pytest.fixture(scope="module")
def live_server_url() -> Iterator[str]:
    """Run LocalProd FastAPI app on an ephemeral 127.0.0.1 port in a daemon thread."""
    port = _pick_free_port()
    app = create_app(host="127.0.0.1", port=port)
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]

    thread = threading.Thread(target=server.run, name="localprod-ui-test-server", daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    try:
        _wait_for_health(base_url, thread)
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.fixture()
def ui_page(page: Page, live_server_url: str) -> Iterator[Page]:
    """Open /?mock=1 at 1024x768 with strict offline-only routing and zero-error assertions."""
    page.set_viewport_size({"width": 1024, "height": 768})

    external_requests: list[str] = []
    page_errors: list[str] = []
    console_errors: list[str] = []

    def handle_route(route: Route) -> None:
        url = route.request.url
        if url.startswith(("data:", "blob:")):
            route.continue_()
            return
        hostname = urlparse(url).hostname
        if hostname in ALLOWED_LOOPBACK_HOSTS:
            route.continue_()
            return
        external_requests.append(url)
        route.abort("blockedbyclient")

    page.route("**/*", handle_route)
    page.on("pageerror", lambda exc: page_errors.append(str(exc)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )

    page.goto(f"{live_server_url}/?mock=1", wait_until="networkidle")
    expect(page.locator("#btn-project-switcher")).to_contain_text("blog.internal")
    expect(page.locator('[data-service-row="proxy"]')).to_be_visible()

    try:
        yield page
    finally:
        # Clean up any active mock interval before Playwright closes the page.
        page.unroute("**/*", handle_route)
        assert external_requests == [], f"Unexpected non-loopback requests: {external_requests}"
        assert page_errors == [], f"Unhandled page errors: {page_errors}"
        assert console_errors == [], f"Console errors recorded: {console_errors}"


def test_all_views_offline_no_overflow_and_theme(ui_page: Page) -> None:
    """Verify all 8 views fit 1024x768, theme toggles Dark/Light, and Left Rail collapses."""
    for tab_id, label in ALL_NAV_VIEWS:
        ui_page.locator(f'[data-nav-tab="{tab_id}"]').click()
        expect(ui_page.locator("main h1")).to_have_text(label)
        scroll_width = ui_page.evaluate("document.documentElement.scrollWidth")
        assert scroll_width <= 1024, (
            f"Horizontal overflow on view '{tab_id}': scrollWidth={scroll_width} > 1024"
        )

    # Toggle Dark -> Light -> Dark on root <html> element.
    html_el = ui_page.locator("html")
    expect(html_el).to_have_class(re.compile(r"\bdark\b"))

    ui_page.locator("#btn-theme-toggle").click()
    expect(html_el).not_to_have_class(re.compile(r"\bdark\b"))

    ui_page.locator("#btn-theme-toggle").click()
    expect(html_el).to_have_class(re.compile(r"\bdark\b"))

    # Collapse and re-expand the Left Rail navigation.
    rail = ui_page.locator('aside[aria-label="Primary navigation"]')
    first_nav_label = ui_page.locator('[data-nav-tab="control"] span').first
    expect(rail).to_have_class(re.compile(r"\bw-52\b"))
    expect(first_nav_label).to_be_visible()

    ui_page.locator("#btn-toggle-rail").click()
    expect(rail).to_have_class(re.compile(r"\bw-14\b"))
    expect(first_nav_label).to_be_hidden()

    ui_page.locator("#btn-toggle-rail").click()
    expect(rail).to_have_class(re.compile(r"\bw-52\b"))
    expect(first_nav_label).to_be_visible()


def test_project_switcher_running_stack_prompt(ui_page: Page) -> None:
    """Switching away from a running stack opens inline Stop & Switch confirmation."""
    switcher_btn = ui_page.locator("#btn-project-switcher")
    switch_modal = ui_page.locator("#modal-switch-project")

    expect(switcher_btn).to_contain_text("blog.internal")

    # Open switcher, request switch to fastapi-api, verify inline prompt, then cancel first.
    switcher_btn.click()
    ui_page.locator('[data-project-slug="fastapi-api"]').click()
    expect(switch_modal).to_be_visible()
    expect(switch_modal).to_contain_text("Stop Wagtail Blog & Switch?")

    ui_page.locator("#btn-cancel-switch").click()
    expect(switch_modal).to_be_hidden()
    expect(switcher_btn).to_contain_text("blog.internal")

    # Re-trigger switch and confirm Stop & Switch.
    switcher_btn.click()
    ui_page.locator('[data-project-slug="fastapi-api"]').click()
    expect(switch_modal).to_be_visible()

    ui_page.locator("#btn-confirm-switch").click()
    expect(switch_modal).to_be_hidden()
    expect(switcher_btn).to_contain_text("api.internal")
    expect(ui_page.locator("main")).to_contain_text("FastAPI Orders API")


def test_control_panel_badges_drawers_and_confirmations(ui_page: Page) -> None:
    """Verify OOM 137 & THROTTLED badges, throttling, LAN, confirmations, Logs, Shell, Caddyfile."""
    proxy_row = ui_page.locator('[data-service-row="proxy"]')
    app_row = ui_page.locator('[data-service-row="app"]')
    worker_row = ui_page.locator('[data-service-row="worker"]')

    # 1. OOM 137, THROTTLED, and RSS LEAK badges visible in summary header and service rows.
    expect(ui_page.get_by_text("OOM 137 Detected")).to_be_visible()
    expect(ui_page.get_by_text("CPU Throttled")).to_be_visible()
    expect(ui_page.locator("#badge-header-rss-leak")).to_be_visible()
    expect(ui_page.locator("#badge-header-rss-leak")).to_contain_text("RSS LEAK")
    expect(worker_row.get_by_text("OOM 137")).to_be_visible()
    expect(app_row.get_by_text("THROTTLED")).to_be_visible()

    # 2. Switch Network Throttling to 3G and verify badge updates.
    ui_page.locator("#select-proxy-throttling").select_option("3g")
    expect(ui_page.locator("#select-proxy-throttling")).to_have_value("3g")
    expect(proxy_row).to_contain_text(re.compile(r"NET 3g", re.IGNORECASE))

    # 3. Toggle LAN Access and verify switch state + LAN 0.0.0.0 badge.
    lan_btn = ui_page.locator("#btn-lan-access-toggle")
    expect(lan_btn).to_have_attribute("aria-checked", "false")
    lan_btn.click()
    expect(lan_btn).to_have_attribute("aria-checked", "true")
    expect(lan_btn).to_contain_text("ON")
    expect(proxy_row.get_by_text("LAN 0.0.0.0")).to_be_visible()

    # 4. SIGKILL inline confirmation (cancel, then confirm).
    sigkill_modal = ui_page.locator("#modal-confirm-sigkill")
    ui_page.locator("#btn-app-sigkill").click()
    expect(sigkill_modal).to_be_visible()
    ui_page.locator("#btn-cancel-sigkill").click()
    expect(sigkill_modal).to_be_hidden()
    expect(app_row).to_contain_text("running")

    ui_page.locator("#btn-app-sigkill").click()
    expect(sigkill_modal).to_be_visible()
    ui_page.locator("#btn-confirm-sigkill").click()
    expect(sigkill_modal).to_be_hidden()
    expect(app_row).to_contain_text("error")
    expect(app_row.get_by_text("OOM 137")).to_be_visible()

    # 5. DB Reset inline confirmation (cancel, then confirm).
    reset_modal = ui_page.locator("#modal-confirm-db-reset")
    ui_page.locator("#btn-db-reset").click()
    expect(reset_modal).to_be_visible()
    ui_page.locator("#btn-cancel-db-reset").click()
    expect(reset_modal).to_be_hidden()

    ui_page.locator("#btn-db-reset").click()
    expect(reset_modal).to_be_visible()
    ui_page.locator("#btn-confirm-db-reset").click()
    expect(reset_modal).to_be_hidden()

    # 6. Open Logs drawer, confirm log output, then close.
    proxy_row.get_by_role("button", name="Logs").click()
    logs_drawer = ui_page.locator("#drawer-logs")
    expect(logs_drawer).to_be_visible()
    expect(logs_drawer).to_contain_text("local CA certificate ready")
    ui_page.locator("#btn-logs-close").click()
    expect(logs_drawer).to_be_hidden()

    # 7. Open Shell drawer, verify xterm.js renders, run 'help', verify output, then close.
    ui_page.locator("#btn-app-shell").click()
    shell_drawer = ui_page.locator("#drawer-shell")
    expect(shell_drawer).to_be_visible()

    xterm_screen = ui_page.locator("#lp-xterm-container .xterm-screen")
    expect(xterm_screen).to_be_visible()
    box = xterm_screen.bounding_box()
    assert box is not None and box["width"] > 0 and box["height"] > 0
    expect(ui_page.locator("#lp-xterm-container .xterm-rows")).to_be_visible()

    xterm_screen.click()
    ui_page.keyboard.type("help")
    ui_page.keyboard.press("Enter")

    # Read active xterm buffer lines directly so verification works for DOM and canvas renderers.
    ui_page.wait_for_function(
        """() => {
            const term = window.LocalProdTerminal && window.LocalProdTerminal.terminal;
            if (!term) return false;
            const buf = term.buffer.active;
            const lines = [];
            for (let i = 0; i < buf.length; i += 1) {
                const line = buf.getLine(i);
                if (line) lines.push(line.translateToString(true));
            }
            return lines.join("\\n").includes("Available mock commands:");
        }""",
        timeout=5000,
    )
    ui_page.locator("#btn-shell-close").click()
    expect(shell_drawer).to_be_hidden()

    # 8. Open read-only View Generated Caddyfile modal and verify readonly textarea.
    ui_page.locator("#btn-view-caddyfile").click()
    caddy_modal = ui_page.locator("#modal-caddyfile")
    expect(caddy_modal).to_be_visible()
    caddy_textarea = ui_page.locator("#caddyfile-readonly-view")
    expect(caddy_textarea).to_have_attribute("readonly", "")
    expect(caddy_textarea).to_have_value(re.compile(r"request_body\s*\{"))
    expect(caddy_textarea).to_have_value(re.compile(r"tls internal"))
    ui_page.locator("#btn-close-caddyfile").click()
    expect(caddy_modal).to_be_hidden()

    # 9. Verify DB-side Postgres pg_stat_statements card badges, Reset Counters, and width fit.
    pg_card = ui_page.locator("#pg-stats-card")
    expect(pg_card).to_be_visible()
    expect(ui_page.locator("#btn-db-pg-stats")).to_be_visible()
    expect(pg_card).to_contain_text("N+1 BURST")
    expect(pg_card).to_contain_text("SLOW")
    expect(pg_card).to_contain_text("[REDACTED]")
    expect(ui_page.locator("#pg-stats-slow-pill")).to_contain_text("1 SLOW")
    expect(ui_page.locator("#pg-stats-n1-pill")).to_contain_text("1 N+1 BURST")
    expect(pg_card.locator("[data-pg-stat-row]")).to_have_count(3)

    scroll_width = ui_page.evaluate("document.documentElement.scrollWidth")
    assert scroll_width <= 1024, (
        f"Horizontal overflow on Control Panel with #pg-stats-card: scrollWidth={scroll_width}"
    )

    ui_page.locator("#btn-pg-stats-reset").click()
    expect(ui_page.locator("#pg-stats-slow-pill")).to_contain_text("0 SLOW")
    expect(ui_page.locator("#pg-stats-n1-pill")).to_contain_text("0 N+1 BURST")
    expect(pg_card.locator("[data-pg-stat-row]")).to_have_count(0)


def test_logs_drawer_filtering_and_failure_jump(ui_page: Page) -> None:
    """Verify #drawer-logs severity/regex filtering, invalid regex safety, and log jump."""
    app_row = ui_page.locator('[data-service-row="app"]')
    logs_drawer = ui_page.locator("#drawer-logs")
    regex_toggle = ui_page.locator("#btn-logs-regex-toggle")
    filter_input = ui_page.locator("#input-logs-filter")
    regex_error = ui_page.locator("#logs-regex-error")

    # 1. Open app logs and verify severity pills filter lines accurately.
    app_row.get_by_role("button", name="Logs").click()
    expect(logs_drawer).to_be_visible()
    expect(logs_drawer).to_contain_text("4 / 4 line(s)")

    ui_page.locator("#btn-logs-sev-error").click()
    expect(logs_drawer).to_contain_text("2 / 4 line(s)")
    expect(logs_drawer).to_contain_text(
        "Worker timeout handling POST /admin/images/multiple/add/ (504)"
    )
    expect(logs_drawer).not_to_contain_text("CPU quota throttled")
    expect(logs_drawer).not_to_contain_text("Listening at: 0.0.0.0:8000")

    ui_page.locator("#btn-logs-sev-warn").click()
    expect(logs_drawer).to_contain_text("1 / 4 line(s)")
    expect(logs_drawer).to_contain_text("CPU quota throttled")
    expect(logs_drawer).not_to_contain_text("Worker timeout handling")

    ui_page.locator("#btn-logs-sev-info").click()
    expect(logs_drawer).to_contain_text("1 / 4 line(s)")
    expect(logs_drawer).to_contain_text("Listening at: 0.0.0.0:8000")
    expect(logs_drawer).not_to_contain_text("CPU quota throttled")

    ui_page.locator("#btn-logs-sev-all").click()
    expect(logs_drawer).to_contain_text("4 / 4 line(s)")

    # 2. Invalid regex displays inline alert without console/page errors.
    regex_toggle.click()
    expect(regex_toggle).to_have_attribute("aria-pressed", "true")
    filter_input.fill("[unclosed")
    expect(regex_error).to_be_visible()
    expect(logs_drawer).to_contain_text("0 / 4 line(s)")

    # 3. Valid regex matches multiple lines cleanly.
    filter_input.fill("Listening|502")
    expect(regex_error).to_be_hidden()
    expect(logs_drawer).to_contain_text("2 / 4 line(s)")
    expect(logs_drawer).to_contain_text("Listening at: 0.0.0.0:8000")
    expect(logs_drawer).to_contain_text("Connection reset on GET /search/?query=gunicorn (502)")

    ui_page.locator("#btn-logs-close").click()
    expect(logs_drawer).to_be_hidden()

    # 4. Expand fail-1 in #sample-failure-inspector and jump to Proxy Logs.
    ui_page.locator('[data-nav-tab="load"]').click()
    expect(ui_page.locator("#view-load")).to_be_visible()

    fail_row = ui_page.locator('#sample-failure-inspector [data-failure-id="fail-1"]')
    fail_row.locator("button").first.click()
    jump_proxy_btn = fail_row.locator('[data-jump-logs="proxy"]')
    expect(jump_proxy_btn).to_be_visible()
    jump_proxy_btn.click()

    expect(logs_drawer).to_be_visible()
    expect(ui_page.locator("#drawer-logs-title")).to_contain_text("Proxy")
    expect(filter_input).to_have_value(re.compile(r"20:32:11"))
    highlighted = logs_drawer.locator('[data-log-highlighted="true"]')
    expect(highlighted).to_have_count(1)
    expect(highlighted).to_be_visible()
    expect(highlighted).to_contain_text("504")
    expect(highlighted).to_contain_text("/admin/images/multiple/add/")

    scroll_width = ui_page.evaluate("document.documentElement.scrollWidth")
    assert scroll_width <= 1024, (
        f"Horizontal overflow with Logs drawer open: scrollWidth={scroll_width} > 1024"
    )
    ui_page.locator("#btn-logs-close").click()
    expect(logs_drawer).to_be_hidden()


def test_attach_mode_disables_lifecycle_and_limits(ui_page: Page) -> None:
    """Attach Mode disables Your App lifecycle buttons and Settings build/resource limits."""
    # Switch to the Attach Mode project (fastapi-api).
    ui_page.locator("#btn-project-switcher").click()
    ui_page.locator('[data-project-slug="fastapi-api"]').click()
    ui_page.locator("#btn-confirm-switch").click()
    expect(ui_page.locator("#btn-project-switcher")).to_contain_text("api.internal")

    # Control Panel: Your App lifecycle buttons disabled with explanatory tooltips.
    app_row = ui_page.locator('[data-service-row="app"]')
    expect(app_row).to_contain_text("Attach Mode")

    stop_start_btn = app_row.get_by_role("button", name=re.compile(r"^(Start|Stop)$"))
    restart_btn = app_row.get_by_role("button", name="Restart (SIGTERM)")
    sigkill_btn = ui_page.locator("#btn-app-sigkill")

    for btn in (stop_start_btn, restart_btn, sigkill_btn):
        expect(btn).to_be_disabled()
        expect(btn).to_have_attribute("title", re.compile(r"Attach Mode", re.IGNORECASE))

    # Settings & Env: Docker build & cgroup resource controls are disabled.
    ui_page.locator('[data-nav-tab="settings"]').click()
    expect(ui_page.locator("#view-settings")).to_be_visible()
    expect(ui_page.locator("#settings-resources-card")).to_contain_text("Disabled in Attach Mode")

    disabled_settings_controls = [
        "#btn-toggle-custom-dockerfile",
        "#input-apt-packages",
        "#btn-add-apt",
        "#btn-preset-tiny",
        "#btn-preset-small",
        "#btn-preset-medium",
        "#btn-preset-unlimited",
        "#btn-preset-custom",
        "#slider-cpu",
        "#input-cpu-vcpu",
        "#input-cpu-pct",
        "#slider-ram-mb",
        "#input-ram-mb",
        "#btn-swap-lock-toggle",
    ]
    for selector in disabled_settings_controls:
        expect(ui_page.locator(selector)).to_be_disabled()


def test_settings_presets_converter_headroom_and_secrets(ui_page: Page) -> None:
    """Verify VPS presets, CPU %<->vCPU sync, VM-aware headroom alerts, apt & secret masking."""
    ui_page.locator('[data-nav-tab="settings"]').click()
    expect(ui_page.locator("#view-settings")).to_be_visible()

    cpu_vcpu = ui_page.locator("#input-cpu-vcpu")
    cpu_pct = ui_page.locator("#input-cpu-pct")
    ram_input = ui_page.locator("#input-ram-mb")
    unlimited_note = ui_page.locator("#unlimited-omission-note")

    # 1. Presets: Tiny VPS -> Unlimited (omission notice) -> Custom.
    ui_page.locator("#btn-preset-tiny").click()
    expect(cpu_vcpu).to_have_value("0.5")
    expect(cpu_pct).to_have_value("50")
    expect(ram_input).to_have_value("512")
    expect(unlimited_note).to_be_hidden()

    ui_page.locator("#btn-preset-unlimited").click()
    expect(unlimited_note).to_be_visible()
    expect(unlimited_note).to_contain_text("conditionally omitted")
    expect(cpu_vcpu).to_have_value("")
    expect(ram_input).to_have_value("")
    expect(ui_page.locator("#btn-swap-lock-toggle")).to_be_disabled()

    ui_page.locator("#btn-preset-custom").click()
    expect(unlimited_note).to_be_hidden()
    expect(cpu_vcpu).to_have_value("1")
    expect(ram_input).to_have_value("2048")

    # 2. CPU % <-> vCPU bidirectional sync.
    cpu_vcpu.fill("2.5")
    expect(cpu_pct).to_have_value("250")

    ui_page.locator("#btn-cpu-unit-pct").click()
    cpu_pct.fill("150")
    expect(cpu_vcpu).to_have_value("1.5")

    # 3. VM-aware RAM headroom warning: >70% Amber and >80% Rose against min(32768, 8192) = 8192 MB.
    headroom_msg = ui_page.locator("#headroom-status-message")
    headroom_bar = ui_page.locator("#headroom-bar-fill")

    ram_input.fill("6000")  # 73.2% of 8192 MB
    expect(headroom_msg).to_contain_text("Headroom Warning")
    expect(headroom_msg).to_contain_text("73.2%")
    expect(headroom_bar).to_have_class(re.compile(r"bg-\[#F59E0B\]"))

    ram_input.fill("7000")  # 85.4% of 8192 MB
    expect(headroom_msg).to_contain_text("Critical Headroom Alert")
    expect(headroom_msg).to_contain_text("85.4%")
    expect(headroom_bar).to_have_class(re.compile(r"bg-\[#F43F5E\]"))

    # 4. Reject invalid apt package names.
    ui_page.locator("#input-apt-packages").fill("libpq-dev; rm -rf /")
    ui_page.locator("#btn-add-apt").click()
    apt_err = ui_page.locator("#apt-validation-error")
    expect(apt_err).to_be_visible()
    expect(apt_err).to_contain_text("Rejected invalid apt package")

    # 5. Add a Secret env var -> masked by default -> Reveal -> Hide.
    secret_val = "mock-stripe-live-secret-9988"
    ui_page.locator("#input-env-key").fill("TEST_PAYMENT_SECRET")
    ui_page.locator("#input-env-value").fill(secret_val)
    ui_page.locator("#input-env-secret").check()
    ui_page.locator("#btn-add-env").click()

    env_row = ui_page.locator('[data-env-row="TEST_PAYMENT_SECRET"]')
    expect(env_row).to_be_visible()
    expect(env_row).to_contain_text(".env.secrets")
    expect(env_row).not_to_contain_text(secret_val)
    expect(env_row).to_contain_text("•")

    reveal_btn = ui_page.locator('[data-env-reveal="TEST_PAYMENT_SECRET"]')
    expect(reveal_btn).to_have_text("Reveal")
    reveal_btn.click()
    expect(env_row).to_contain_text(secret_val)
    expect(reveal_btn).to_have_text("Hide")

    reveal_btn.click()
    expect(env_row).not_to_contain_text(secret_val)
    expect(reveal_btn).to_have_text("Reveal")


def test_smoke_trust_flow_har_and_demos(ui_page: Page) -> None:
    """Verify Smoke OS trust tabs & QR card, Flow step builder & HAR scrubber modal, and 5 demos."""
    # 1. Smoke & Security: Shutdown drain preview + OS trust tabs + QR card + DNS fallback tip.
    ui_page.locator('[data-nav-tab="smoke"]').click()
    expect(ui_page.locator("#view-smoke")).to_be_visible()
    expect(ui_page.locator("#shutdown-drain-empty")).to_be_hidden()
    expect(ui_page.locator("#shutdown-drain-card")).to_contain_text("1420 ms")
    expect(ui_page.locator("#shutdown-drain-card")).to_contain_text("exit 137")
    expect(ui_page.locator("#os-trust-helpers-card")).to_be_visible()

    trust_code = ui_page.locator("#trust-snippet-code")
    for tab_id, expected_snippet in [
        ("windows", "Import-Certificate"),
        ("macos", "security add-trusted-cert"),
        ("linux", "update-ca-certificates"),
        ("flask", "ProxyFix"),
    ]:
        ui_page.locator(f"#btn-trust-tab-{tab_id}").click()
        expect(trust_code).to_contain_text(expected_snippet)

    qr_card = ui_page.locator("#mobile-lan-qr-card")
    expect(qr_card).to_be_visible()
    expect(ui_page.locator("#lan-qr-svg")).to_be_visible()
    expect(qr_card).to_contain_text("Offline / Air-Gapped DNS Fallback")
    expect(qr_card).to_contain_text("blog.internal")

    # 2. Flow Recorder: Add step with status + body assertion.
    ui_page.locator('[data-nav-tab="recorder"]').click()
    expect(ui_page.locator("#view-recorder")).to_be_visible()

    ui_page.locator("#input-step-method").select_option("POST")
    ui_page.locator("#input-step-path").fill("/api/orders/checkout/")
    ui_page.locator("#input-step-status").fill("201")
    ui_page.locator("#input-step-assert").fill("Order confirmed")
    ui_page.locator("#btn-add-step").click()

    step_table = ui_page.locator("#step-builder-card table")
    expect(step_table).to_contain_text("/api/orders/checkout/")
    expect(step_table).to_contain_text("201")
    expect(step_table).to_contain_text("Order confirmed")

    # Upload a synthetic .har buffer with sensitive headers/fields and verify scrubber review modal.
    raw_secret_token = "synthetic-bearer-token-never-shown"
    raw_password = "synthetic-password-never-shown"
    synthetic_har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "time": 95,
                    "request": {
                        "method": "POST",
                        "url": "https://blog.internal/admin/login/",
                        "headers": [
                            {"name": "Authorization", "value": f"Bearer {raw_secret_token}"},
                            {"name": "Cookie", "value": "sessionid=synth-session-42"},
                            {"name": "X-CSRFToken", "value": "synth-csrf-99"},
                        ],
                        "postData": {
                            "mimeType": "application/x-www-form-urlencoded",
                            "params": [
                                {"name": "csrfmiddlewaretoken", "value": "synth-csrf-99"},
                                {"name": "password", "value": raw_password},
                            ],
                        },
                    },
                    "response": {
                        "status": 302,
                        "headers": [
                            {"name": "Set-Cookie", "value": "sessionid=new-synth; Secure"}
                        ],
                        "content": {"text": "Redirecting"},
                    },
                }
            ],
        }
    }

    ui_page.locator("#input-har-file").set_input_files(
        {
            "name": "synthetic-capture.har",
            "mimeType": "application/json",
            "buffer": json.dumps(synthetic_har).encode("utf-8"),
        }
    )

    redaction_modal = ui_page.locator("#modal-redaction-review")
    expect(redaction_modal).to_be_visible()
    expect(redaction_modal).to_contain_text("Pre-Disk Scrubbed")
    expect(redaction_modal).to_contain_text("authorization")
    expect(redaction_modal).to_contain_text("cookies")
    expect(redaction_modal).to_contain_text("csrf_tokens")
    expect(redaction_modal).to_contain_text("passwords")
    expect(redaction_modal).not_to_contain_text(raw_secret_token)
    expect(redaction_modal).not_to_contain_text(raw_password)
    ui_page.locator("#btn-close-redaction-modal").click()
    expect(redaction_modal).to_be_hidden()

    # Regression: newly imported flow stays visually selected in #select-active-flow.
    active_flow_select = ui_page.locator("#select-active-flow")
    expect(active_flow_select).to_have_value(re.compile(r"^flow-har-"))

    # Regression: choosing a non-first flow in + Add Persona preserves selection in the added row.
    ui_page.locator('[data-nav-tab="load"]').click()
    expect(ui_page.locator("#view-load")).to_be_visible()
    flow_options = ui_page.locator("#input-persona-flow option")
    option_count = flow_options.count()
    assert option_count >= 2
    second_flow_id = flow_options.nth(1).get_attribute("value")
    assert second_flow_id
    ui_page.locator("#input-persona-name").fill("Regression Readers")
    ui_page.locator("#input-persona-flow").select_option(second_flow_id)
    ui_page.locator("#btn-add-persona").click()
    added_row_select = ui_page.get_by_label("Flow for Regression Readers")
    expect(added_row_select).to_have_value(second_flow_id)

    # 3. Demo Apps: Verify all 6 multi-framework cards render.
    ui_page.locator('[data-nav-tab="demos"]').click()
    expect(ui_page.locator("#view-demos")).to_be_visible()
    expect(ui_page.locator("[data-demo-card]")).to_have_count(6)
    for demo_id in (
        "demo-wagtail",
        "demo-flask",
        "demo-fastapi",
        "demo-node",
        "demo-go",
        "demo-buggy",
    ):
        expect(ui_page.locator(f'[data-demo-card="{demo_id}"]')).to_be_visible()


def test_load_abort_profiler_history_and_tutorials(ui_page: Page) -> None:
    """Verify Breakpoint load test + Chart.js + Abort, Profiler, Run History diff, and tutorials."""
    # 1. Load & Breakpoint: verify RSS leak banner, switch to Find My Limit, run, charts, Abort.
    ui_page.locator('[data-nav-tab="load"]').click()
    expect(ui_page.locator("#view-load")).to_be_visible()

    expect(ui_page.locator("#badge-header-rss-leak")).to_be_visible()
    leak_banner = ui_page.locator("#memory-leak-banner")
    expect(leak_banner).to_be_visible()
    expect(leak_banner).to_contain_text("MB/min")
    expect(leak_banner).to_contain_text("R²")
    expect(leak_banner).to_contain_text("OOM 137")
    load_scroll_width = ui_page.evaluate("document.documentElement.scrollWidth")
    assert load_scroll_width <= 1024, (
        f"Horizontal overflow on Load view with #memory-leak-banner: {load_scroll_width} > 1024"
    )

    breakpoint_btn = ui_page.locator("#btn-load-mode-breakpoint")
    breakpoint_btn.click()
    expect(breakpoint_btn).to_have_class(re.compile(r"text-\[#F59E0B\]"))

    ui_page.locator("#btn-load-view-toggle").click()
    top_load_btn = ui_page.locator("#btn-load-toggle")
    expect(top_load_btn).to_contain_text("Abort")
    expect(ui_page.locator("#load-controls-card")).to_contain_text("running")

    # Verify both Chart.js canvases render with non-zero dimensions.
    for canvas_id in ("#chart-load-latency", "#chart-load-resources"):
        canvas = ui_page.locator(canvas_id)
        expect(canvas).to_be_visible()
        box = canvas.bounding_box()
        assert box is not None and box["width"] > 0 and box["height"] > 0, (
            f"Chart canvas {canvas_id} did not render with non-zero dimensions: {box}"
        )

    # Hit red Abort kill-switch in global top bar.
    top_load_btn.click()
    expect(top_load_btn).to_contain_text("Run Load Test")
    expect(ui_page.locator("#load-controls-card")).to_contain_text("aborted")

    # Expand a sample failure row and verify redacted excerpt.
    first_failure = ui_page.locator("#sample-failure-inspector [data-failure-id]").first
    first_failure.locator("button").first.click()
    excerpt = first_failure.locator("pre")
    expect(excerpt).to_be_visible()
    expect(excerpt).to_contain_text("[REDACTED]")

    # 2. Profiler (Spark): TODO badge, flamegraph frame click-filtering, and memray switch.
    ui_page.locator('[data-nav-tab="profiler"]').click()
    expect(ui_page.locator("#view-profiler")).to_be_visible()

    todo_badge = ui_page.locator("#profiler-todo-badge")
    expect(todo_badge).to_be_visible()
    expect(todo_badge).to_contain_text("TODO")

    hotspot_rows = ui_page.locator("[data-hotspot-row]")
    initial_hotspots = hotspot_rows.count()
    assert initial_hotspots >= 5

    ui_page.locator('[data-flame-frame="render_rendition"]').first.click()
    expect(ui_page.locator("#btn-clear-flame-filter")).to_be_visible()
    expect(hotspot_rows).to_have_count(1)
    expect(hotspot_rows.first).to_contain_text("render_rendition")

    ui_page.locator("#btn-clear-flame-filter").click()
    expect(hotspot_rows).to_have_count(initial_hotspots)

    ui_page.locator("#select-profiler-tool").select_option("memray")
    ui_page.locator("#btn-capture-profile").click()
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("memray")
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("root (Python allocator)")

    ui_page.locator("#select-profiler-tool").select_option("pprof-cpu")
    ui_page.locator("#btn-capture-profile").click()
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("pprof-cpu")
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("root (Go pprof CPU)")

    ui_page.locator("#select-profiler-tool").select_option("pprof-heap")
    ui_page.locator("#btn-capture-profile").click()
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("pprof-heap")
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("root (Go pprof heap)")

    ui_page.locator("#select-profiler-tool").select_option("node-cpu")
    ui_page.locator("#btn-capture-profile").click()
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("node-cpu")
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("root (Node.js V8 CPU)")

    ui_page.locator("#select-profiler-tool").select_option("node-heap")
    ui_page.locator("#btn-capture-profile").click()
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("node-heap")
    expect(ui_page.locator("#flamegraph-panel")).to_contain_text("root (Node.js V8 heap)")

    # 3. Run History: Switch Run A / Run B and verify diff table updates.
    ui_page.locator('[data-nav-tab="history"]').click()
    expect(ui_page.locator("#view-history")).to_be_visible()

    diff_tbody = ui_page.locator("#run-diff-card tbody")
    before_diff_text = diff_tbody.inner_text()
    expect(diff_tbody).to_contain_text("rps")

    ui_page.locator("#select-run-a").select_option("run-b")
    ui_page.locator("#select-run-b").select_option("run-smoke-01")
    expect(diff_tbody).to_contain_text("passed")
    expect(diff_tbody).to_contain_text("warnings")
    after_diff_text = diff_tbody.inner_text()
    assert after_diff_text != before_diff_text

    # Export pre-scrubbed debug .zip support bundle from Run History.
    support_btn = ui_page.locator("#btn-export-support-bundle")
    expect(support_btn).to_be_visible()
    with ui_page.expect_download() as download_info:
        support_btn.click()
    download = download_info.value
    assert download.suggested_filename.endswith(".zip")
    expect(ui_page.locator("body")).to_contain_text("Exported pre-scrubbed support bundle")
    hist_scroll_width = ui_page.evaluate("document.documentElement.scrollWidth")
    assert hist_scroll_width <= 1024, (
        f"Horizontal overflow on History view with Support Bundle button: {hist_scroll_width}"
    )

    # 4. Dismiss contextual tutorial callout and re-open via ? Tutorials.
    tutorial_callout = ui_page.locator("#tutorial-callout")
    expect(tutorial_callout).to_be_visible()

    ui_page.locator("#btn-dismiss-tutorial").click()
    expect(tutorial_callout).to_be_hidden()

    ui_page.locator("#btn-tutorials").click()
    expect(tutorial_callout).to_be_visible()


def test_live_demo_launch_from_ui(page: Page, tmp_path: Path) -> None:
    """Verify live-mode (non-mock) Demo Apps view launches demo-flask and demo-go cleanly."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    examples_root = repo_root / "examples"
    port = _pick_free_port()
    app = create_app(
        host="127.0.0.1",
        port=port,
        localprod_home=tmp_path / "localprod_home",
        examples_root=examples_root,
    )
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    thread = threading.Thread(target=server.run, name="localprod-demo-ui-server", daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    external_requests: list[str] = []
    page_errors: list[str] = []
    console_errors: list[str] = []

    def handle_route(route: Route) -> None:
        url = route.request.url
        if url.startswith(("data:", "blob:")):
            route.continue_()
            return
        if urlparse(url).hostname in ALLOWED_LOOPBACK_HOSTS:
            route.continue_()
            return
        external_requests.append(url)
        route.abort("blockedbyclient")

    try:
        _wait_for_health(base_url, thread)
        page.set_viewport_size({"width": 1024, "height": 768})
        page.route("**/*", handle_route)
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )

        page.goto(f"{base_url}/", wait_until="networkidle")

        # Live mode must show empty state in #shutdown-drain-card until a probe runs.
        page.locator('[data-nav-tab="smoke"]').click()
        expect(page.locator("#view-smoke")).to_be_visible()
        expect(page.locator("#shutdown-drain-empty")).to_be_visible()
        expect(page.locator("#shutdown-drain-card")).not_to_contain_text("1420 ms")

        page.locator('[data-nav-tab="demos"]').click()
        expect(page.locator("#view-demos")).to_be_visible()
        expect(page.locator("[data-demo-card]")).to_have_count(6)

        scroll_width = page.evaluate("document.documentElement.scrollWidth")
        assert scroll_width <= 1024

        page.locator('[data-demo-card="demo-flask"]').get_by_role(
            "button", name="Launch Demo"
        ).click()
        expect(page.locator("#btn-project-switcher")).to_contain_text(
            "flask-demo.internal", timeout=15000
        )

        page.locator('[data-demo-card="demo-go"]').get_by_role(
            "button", name="Launch Demo"
        ).click()
        expect(page.locator("#btn-project-switcher")).to_contain_text(
            "go-demo.internal", timeout=15000
        )

        # Observe #btn-project-switcher across reload to ensure "Select project" never flashes.
        page.add_init_script(
            """
            window.__lpSwitcherTexts = [];
            const recordSwitcher = () => {
              const btn = document.getElementById("btn-project-switcher");
              if (!btn) return;
              const text = (btn.innerText || btn.textContent || "").trim();
              if (text && window.__lpSwitcherTexts[window.__lpSwitcherTexts.length - 1] !== text) {
                window.__lpSwitcherTexts.push(text);
              }
            };
            const obs = new MutationObserver(recordSwitcher);
            obs.observe(document, { childList: true, subtree: true, characterData: true });
            document.addEventListener("DOMContentLoaded", recordSwitcher);
            """
        )
        page.reload(wait_until="domcontentloaded")
        expect(page.locator('meta[name="localprod-active-domain"]')).to_have_attribute(
            "content", "go-demo.internal"
        )
        expect(page.locator("#btn-project-switcher")).to_contain_text("go-demo.internal")
        switcher_texts: list[str] = page.evaluate("window.__lpSwitcherTexts || []")
        assert not any(
            "Select project" in item for item in switcher_texts
        ), f"Observed 'Select project' hydration flash: {switcher_texts}"
    finally:
        page.unroute("**/*", handle_route)
        server.should_exit = True
        thread.join(timeout=5.0)
        assert external_requests == [], f"Unexpected non-loopback requests: {external_requests}"
        assert page_errors == [], f"Unhandled page errors: {page_errors}"
        assert console_errors == [], f"Console errors recorded: {console_errors}"
