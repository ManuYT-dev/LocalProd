---
trigger: always_on
description: "Mission Control design tokens, zero-Node/zero-CDN offline frontend stack, strict CSP, ?mock=1 seam, and 1024px viewport checks."
---

# Offline Mission Control UI Rules

LocalProd's Web UI follows **Template A: Mission Control** and operates 100% offline with zero Node.js build step.

## 1. Visual System (Locked)
- **Dark Surfaces (Default):** `#0B0F17` canvas, `#121826` cards, `#1E293B` `1px` borders, plus working **Light Mode** toggle.
- **Typography & Telemetry:** Use `tabular-nums` monospace alignment for ports, latencies (`p50`/`p95`/`p99`), RPS, CPU/RAM ratios, and exit codes.
- **Semantic Colors:**
  - Cyan `#22D3EE` — primary actions & active navigation
  - Emerald `#10B981` — healthy / running / pass
  - Amber `#F59E0B` — throttled / warning / headroom alert
  - Rose `#F43F5E` — OOM `137` / error / pulsing recording dot / `Abort` kill-switch

## 2. Zero-Node / Zero-CDN Stack & Strict CSP
- **Tailwind CSS v4 (No Node.js):** Compile CSS via `pytailwindcss` (standalone binary in dev deps, pinned `TAILWINDCSS_VERSION`) into `webui/static/app.css` and commit the compiled stylesheet. Never add `package.json`, `node_modules`, or `npm`/`npx` scripts for LocalProd's Web UI.
- **Locally Vendored JS/CSS:** Bundle **Alpine.js**, **Chart.js**, and **`xterm.js` + `xterm-addon-fit`** under `webui/vendor/`. Zero external CDN URLs, Google Fonts, icon packs, or remote images.
- **Content Security Policy:** Serve `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'` (permits standard Alpine.js directive evaluation while blocking external origins and inline `<script>` tags). Allow `data:` image URIs only if required for offline QR/SVG rendering (`img-src 'self' data:`). Keep JavaScript logic in external files under `webui/`, never inline `<script>` blocks.

## 3. Navigation, Layout & Responsive Contract
- **Shell Structure:** Sticky Global Top Bar (Project Switcher, `Start All`/`Stop All`, `Smoke Test`, `Record Flow`/`Stop Recording` pulsing red dot, `Profile CPU/RAM`, `Run Load Test` / red `Abort`, `? Tutorials`, Light/Dark toggle) + collapsible 8-view Left Rail:
  1. `Control Panel`
  2. `Smoke & Security`
  3. `Flow Recorder`
  4. `Load & Breakpoint`
  5. `Profiler (Spark)`
  6. `Run History`
  7. `Settings & Env`
  8. `Demo Apps`
- **Laptop Width Fit:** Must render cleanly down to `1024x768` with `document.documentElement.scrollWidth <= 1024`.
- **Dismissible Tutorials:** Provide contextual, dismissible per-view tutorial callouts re-openable via `? Tutorials`.

## 4. State Seam & UX Safety Guardrails
- **`?mock=1` Seam:** Route all UI data calls through `webui/apiClient.js`. Preserve `?mock=1` offline fixture mode across **all 26 commits** so `@pytest.mark.ui` tests stay deterministic even after backend wiring in Commit `08+`.
- **Inline Confirmations:** Require explicit inline confirmation dialogs before destructive actions (`SIGKILL`, DB `Reset`, `Uninstall`).
- **Attach Mode & Read-Only Views:** In Attach Mode, disable/hide `Start`/`Stop`/`Restart` and cgroup limit controls with explanatory tooltips. Keep `View Generated Caddyfile` strictly read-only.
