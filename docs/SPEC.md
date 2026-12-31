# LocalProd — Master Plan & Feature Specification (v6 — Hardened & Ready to Build)

A lightweight, open-source **local production parity tester** for web frameworks (Wagtail, Django, Flask, FastAPI, Node, Go, etc.). Unlike heavyweight dev environments (DDEV, Lando, Laravel Herd) or manual `mkcert` setups, LocalProd puts a clean Web UI, Caddy internal CA, smoke/security auditing, workflow recording, resource caps, Python spark-style profiling, mixed-traffic & auto-breakpoint load testing, and headless CLI/CI replay into one on-demand local sandbox.

## 1. Web UI Control Panel (XAMPP-Style), Multi-Project Switcher & Self-Security
- **Multi-Project Switcher:** Dropdown in the Web UI header to manage and switch between multiple saved projects (e.g., `wagtail.internal`, `api.internal`). Switching while a stack is running prompts `Stop <current> & Switch` (since Caddy claims ports `80`/`443`).
- **Canonical Config Source of Truth (Zero UI/CI Drift):**
  - **Managed Mode:** `<target_repo>/.localprod/` is canonical (`project.yaml` + scrubbed `flows/` committed to Git; `.localprod/.gitignore` ignores `.env.secrets`, `runtime/docker-compose.yml`, `runtime/Caddyfile`, `recordings/files/`, and `history/`).
  - **Folder-less Attach Mode:** Stored under `~/.localprod/projects/<slug>/`.
  - **UI Switcher Index:** `~/.localprod/registry.json` tracks registered projects so multiple projects never overwrite each other's generated Compose/Caddy files.
- **Settings without raw config editing:** Configure app port, fake domain, worker count, max upload body size, startup commands, system packages, and resource caps directly in the browser. Read-only `View Generated Caddyfile` modal for debugging.
- **Web UI Env Var & Secret-Split Manager:** Key/value table (`DATABASE_URL`, `DJANGO_SETTINGS_MODULE`, API keys, etc.) with a per-row **Secret** toggle:
  - Non-secrets save into portable `.localprod/project.yaml`.
  - Secrets save exclusively into git-ignored local `.localprod/.env.secrets` (`0600` permissions) or pull from CI env vars/secrets in headless mode.
  - Masked by default in the UI with reveal toggle; never returned in cleartext in bulk `GET /api/projects` responses.
- **Web UI Self-Security (DNS Rebinding, CSWSH & Workspace Trust):**
  - Binds strictly to `127.0.0.1:8787` by default.
  - Enforces a strict **`Host` allowlist middleware** (`127.0.0.1:8787`, `localhost:8787` only) on **all** HTTP and WebSocket routes to block DNS rebinding (`evil.com` → `127.0.0.1`).
  - Generates `X-LocalProd-Token` per launch via `secrets.token_urlsafe(32)` (saved to a `0600` local file) and enforces `X-LocalProd-Token` + CSRF checks on all `POST`/`PUT`/`DELETE` routes.
  - Authenticates WebSocket endpoints (`Shell`, live logs) by validating `Origin` (`http://127.0.0.1:8787`) and requiring a **single-use, 30-second ticket** issued by `POST /api/auth/ws-ticket` (guarded by `X-LocalProd-Token`).
  - **Untrusted `.localprod/` & Input Hardening:** Never allows arbitrary host volume bind mounts inside portable `.localprod/`; canonicalizes project paths (`Path.resolve()`) rejecting root/home/system paths; regex-validates `apt` packages (`^[a-z0-9][a-z0-9+.-]*$`) and domains (`^[a-z0-9-]+(\.[a-z0-9-]+)*\.(internal|test)$`); serializes Compose strictly via `yaml.safe_dump`; prompts for explicit first-open workspace trust before running container `PRE_START_CMD`/`START_CMD`.
  - Inline confirmation dialogs for destructive actions (`SIGKILL`, DB `Reset`, `Uninstall`).
- **Docker & Port Conflict Pre-Checks:** Before launching Caddy or the app, checks Docker + Compose v2 availability, port conflicts (`80`, `443`, app port) reporting blocking processes, and Linux rootless Docker `ip_unprivileged_port_start` blocks on ports `< 1024`.
- **Service Rows** (live running/stopped badge, port, CPU/RAM usage vs. cap, action buttons):
  - **Proxy & SSL (Caddy):** `Start`/`Stop` · `Reload` (applies domain/port/body-size edits without dropping certs) · `Logs` · `Open Site` (`https://<domain>`) · **`Network Throttling` selector (`Off` / `4G` / `3G`)** · **`LAN Access` opt-in toggle**.
  - **Your App (Managed Mode):** `Start`/`Stop` · `Restart` (`SIGTERM` / `SIGKILL` with confirmation) · `Logs` · `Shell` (authenticated `xterm.js` interactive container terminal via Docker Engine API exec socket, working on Windows, macOS, and Linux). In **Attach Mode**, `Start`/`Stop`/`Restart` and cgroup limits are disabled/hidden with tooltips.
  - **Background Worker (optional):** `Start`/`Stop` · `Restart` · `Logs` · `Inspect Active` (Celery or RQ).
  - **Database / Cache (optional):** `Start`/`Stop` · `Restart` · `Logs` · `Snapshot`/`Restore` · `Reset` (with confirmation).
  - **Email Sink — Mailpit (optional):** `Start`/`Stop` · `Logs` · `Open Inbox` (`http://127.0.0.1:8025`) · `Chaos Toggle`.
- **Global Top Bar:** Project Switcher · `Start All`/`Stop All` · `Smoke Test` · `Record Flow`/`Stop Recording` (pulsing red dot) · `Profile CPU/RAM` · `Run Load Test` / prominent red `Abort` kill-switch · `? Tutorials` drawer · Light/Dark toggle.
- **Intentionally Excluded:** Raw config file editors (`httpd.conf`/`php.ini` style), OS autostart/install-as-service, Kubernetes/multi-node simulation, built-in framework SQL profilers/APM agents, and cloud sync/accounts.

## 2. UI Design System — Template A: Mission Control (Locked)
- **Visual Direction:** Inspired by Railway, Linear, Grafana, and `spark` — dark slate surfaces (`#0B0F17` canvas, `#121826` cards, `#1E293B` `1px` borders), `tabular-nums` monospace telemetry, semantic colors (Cyan `#22D3EE` primary, Emerald `#10B981` healthy/pass, Amber `#F59E0B` throttled/warning, Rose `#F43F5E` OOM `137`/error/recording/Abort), plus Light Mode toggle.
- **Frontend Stack (Zero-Node / Offline-First):**
  - FastAPI serving HTML + locally compiled **Tailwind CSS v4** via `pytailwindcss` (standalone CLI binary in `dev` deps, pinned `TAILWINDCSS_VERSION`, zero Node.js, compiled `webui/static/app.css` committed to repo) + locally vendored **Alpine.js**, **Chart.js**, and **`xterm.js` + `xterm-addon-fit`**.
  - Zero external CDN requests (enforced by Playwright route interception in UI tests); CSP set to `default-src 'self'; script-src 'self' 'unsafe-eval'` (allowing standard Alpine.js directive evaluation while blocking all external/inline scripts).
  - Decoupled `apiClient.js` adapter supporting `?mock=1` offline mode alongside progressive live FastAPI wiring.
- **Layout & Navigation:** Sticky Top Bar + collapsible 8-view Left Rail (`Control Panel`, `Smoke & Security`, `Flow Recorder`, `Load & Breakpoint`, `Profiler (Spark)`, `Run History`, `Settings & Env`, `Demo Apps`). Usable down to `1024px` laptop viewports (`scrollWidth <= 1024`) with dismissible per-view tutorials.

## 3. Target Connection, Custom Dockerfiles & Packaging Detection
- **Managed Mode (Folder Picker):** Select/paste an existing project folder path without moving code. Auto-detects Wagtail, Django, Flask, FastAPI, Node, Go and populates `PRE_START_CMD`/`START_CMD`.
- **Custom `Dockerfile` & Extra System Packages (`apt`):** Auto-detects an existing project `Dockerfile` (with override toggle to use LocalProd's generic builder). Exposes an optional validated `apt` package list (e.g., `libpq-dev`, `libjpeg-dev`, `ffmpeg`, `libcairo2`) for `Dockerfile.prod`.
- **Modern Python Packaging:** Detects `requirements.txt`, `pyproject.toml`, `uv.lock` (pinned `ghcr.io/astral-sh/uv`, `UV_NO_DEV=1`, `UV_COMPILE_BYTECODE=1`, `uv sync --locked`, `.venv` in `.dockerignore`), and `poetry.lock` (`poetry install --only main --no-root --no-interaction --no-ansi`).
- **Attach Mode (Cross-Platform Loopback Safe):** Points directly at an already-running local port with zero container build. Always emits `extra_hosts: ["host.docker.internal:host-gateway"]` on Caddy/Recorder; on native Linux, pre-checks TCP reachability via `host-gateway:<port>` and if refused while `127.0.0.1:<port>` is open, offers an opt-in loopback→`docker0` TCP forwarder or an explicit bind/firewall fix hint.

## 4. Fake Domain, Trusted Local SSL & Mobile/LAN Access
- **Private TLDs:** Uses `.internal` or `.test` (avoids `.local` mDNS/Bonjour conflicts).
- **Shared Local CA:** Caddy `tls internal` backed by global named volume `localprod_caddy_pki` (trust Root CA once; valid HTTPS for all future `*.internal` projects).
- **Max Upload Size Control:** Configurable limit (`10MB`, `50MB`, `100MB`) rendered using Caddy's block syntax (`request_body { max_size 10MB }`, avoiding single-line syntax affected by Caddy issue #8507).
- **Safe Default Binding + Opt-In LAN Access & QR:** Caddy binds `127.0.0.1:80/443` by default so local apps are never exposed on public Wi-Fi. Toggling opt-in **`LAN Access`** rebinds `0.0.0.0:80/443`, adds `https://<slug>.<lan-ip>.sslip.io` to Caddy's site block, and shows a QR code + `root.crt` download route—paired with a manual local DNS `A` record tip as the offline fallback for air-gapped networks.
- **1-Click Setup Helpers:** Copy-paste OS cert trust commands (Windows `Import-Certificate`, macOS `security add-trusted-cert`, Linux `update-ca-certificates`), hosts/local DNS helpers, `curl --resolve`, and framework snippets (Django/Wagtail production settings; Flask `ProxyFix`).

## 5. Resource Limits, Server Presets & Graceful Shutdown (Managed Mode Only)
- **Compose v2 Cgroup Limits:** `deploy.resources.limits` (`cpus`, `memory`, `pids: 256`) stored cleanly and serialized via `yaml.safe_dump`. When **`Unlimited`** is selected, limit keys are **conditionally omitted** (never interpolated as empty/`0` strings). Disabled in Attach Mode.
- **Swap-Lock Toggle:** Emits matching service-root `mem_limit` and `memswap_limit` alongside `deploy.resources.limits.memory` (never placing `memswap_limit` inside `deploy`).
- **CPU `%` ↔ `vCPU` Converter, Presets & VM-Aware Headroom:** Presets (*Tiny VPS `0.5 vCPU / 512M`*, *Small `1 vCPU / 2G`*, *Medium `2 vCPU / 4G`*, *Unlimited*, custom). Computes the 70–80% RAM warning against `min(host_ram, docker_info_MemTotal)` so Docker Desktop VM limits on Windows/macOS are caught accurately.
- **Live Updates Without Restart:** Always passes `--memory` and `--memory-swap` together to `docker update --cpus ... --memory ... --memory-swap ...` on running Linux containers (saved back to config; unsupported on Windows containers).
- **Graceful Restart (`SIGTERM`) vs. Hard Kill (`SIGKILL`):** Tests `SIGTERM` + `stop_grace_period` (10s default, optional `init: true`, exec-form `CMD` guidance) under light traffic for clean request draining, plus `SIGKILL` crash-recovery testing.
- **Diagnostics:** Flags CPU throttling and exit code `137` (`OOMKilled: true`).

## 6. Optional Production Services (Profiles)
- **`postgres`, `redis` profiles:** Opt-in DB/cache. **Safe Snapshot/Restore/Reset** uses `pg_dump -Fc` and `pg_restore --clean --if-exists` (terminating active connections via `pg_terminate_backend` beforehand) rather than raw volume copies on a live Postgres container.
- **`worker` profile (Celery / RQ):** Runs on the same Docker network using Redis DB `0`/`1`, shares VPS resource caps, recommends JSON serialization & `worker_max_tasks_per_child`. (Celery Beat = TODO).
- **`mailpit` profile:** `axllent/mailpit` (SMTP `1025`, Web UI + REST API `8025`, optional `MP_DATABASE=/data/mailpit.db`, `MP_SMTP_AUTH_ACCEPT_ANY=1`, `MP_SMTP_AUTH_ALLOW_INSECURE=1`). Always launched with `MP_ENABLE_CHAOS=true` so Chaos Mode (`Sender`/`Recipient`/`Authentication` faults, `400–599`, `0–100%`) toggles dynamically via `PUT /api/v1/chaos` without restarting the container.
- **Slow-Network Simulator (`toxiproxy` profile):** Opt-in `toxiproxy` sidecar wired between Caddy and upstream (`Off` / `4G` / `3G` profiles), working identically across Linux, macOS, Windows, Managed Mode, and Attach Mode without `NET_ADMIN` or `tc netem`.

## 7. Built-In Tutorials & Multi-Framework Demo Apps
- Contextual in-UI tutorials, concise `README.md`, minimal test target container in `tests/fixtures/` (for early Docker integration tests), and one-click `examples/` apps across Wagtail/Django, Flask, FastAPI, Node.js, Go, and the intentional-bug Fault Lab (`buggy-demo`).

## 8. Stage 1 — Smoke Test, Healthcheck & Expanded Security Audit
- **Core Checks:** Boot check, `http`→`https` `301`/`308`, TLS validation (using extracted `root.crt` directly when headless/testing), `Secure` cookies & `X-Forwarded-Proto`, `/static/` & `/media/` serving + upload permissions, optional Mailpit REST verification, optional 1-user Playwright JS/DOM smoke check.
- **Healthcheck Audit:** Configurable `/health` / `/healthz` fast `200 OK` check (no auth or HTTPS redirect loop).
- **Expanded Security Audit:** `DEBUG=True`, `ALLOWED_HOSTS=*`, exposed internal ports (`8000`, `5432`, `6379`, `1025`), security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`/CSP), CORS, sensitive routes (`/.env`, `/.git/config`, `/__debug__/`), `404`/`500` leak probes, non-root container check, compression/`Cache-Control` on `/static/`.

## 9. 1-Click Flow Recorder, Assertions, Pre-Disk Redaction & `.har` Import
- **Transparent Proxy Recorder (ASGI Sidecar — Zero Load-Test Overhead):**
  - Opt-in lightweight ASGI sidecar on the Compose network. Toggling `Record Flow` hot-reloads Caddy between `reverse_proxy app:<port>` (normal/load tests) and `reverse_proxy recorder:8788` (recording), keeping app ports isolated and working identically for Managed & Attach modes.
  - Spools large bodies via `SpooledTemporaryFile` (streaming `50MB+` uploads to disk without OOM) and passes `Upgrade: websocket` and `text/event-stream` untouched.
  - Smart noise filter (drops `.css`, `.js`, `.png`, `.woff2`, `.ts`/`.m4s`), extracts `multipart/form-data` binaries into git-ignored `recordings/files/`, auto-replaces CSRF tokens with `{{csrf_token}}`, captures `wait_after` think time.
  - **Pre-Disk Secret Scrubbing (Mandatory Before Write):** Automatically strips/redacts `Authorization`, `Cookie`, `Set-Cookie`, password fields, and exact/URL/base64 matches of `.env.secrets` values **in memory before any `.json` flow touches disk**.
- **Assertions, Step Builder & `.har` Import:** Per-step status + body content assertions, interactive scrubber review modal, dynamic placeholders (`{{random_email}}`, `{{uuid}}`, CSV accounts), synthetic upload generators (`2MB JPEG`, `5MB PDF`, `50MB oversized`), `.har` drag-and-drop import, optional Playwright recorder.

## 10. Stage 2 — Traffic Mix, Auto-Breakpoint Finder, Python Spark Profiler & Run History
- **Traffic Mix & Auto-Breakpoint Finder (*"Find My Limit"*):** Multiple persona flows with exact virtual user counts, think time, ramp-up, plus step-up stress mode (`+N` users every `Xs` until `p95` or error threshold trips).
- **Execution Engine (Locked):** Pure Python `asyncio` + `httpx.AsyncClient(http2=True)` (one isolated client/cookie jar/CSRF per VU) running in a dedicated **`multiprocessing` worker process** so high-RPS traffic never starves FastAPI's live metrics or `Abort` kill-switch.
- **Metrics, Starvation Heuristic & Failure Inspector:** Overall & per-persona `p50`/`p95`/`p99`, RPS, error rates, `502`/`504` proxy logs, redacted Sample Failure Inspector, live CPU/RAM tracker, auto-stop safety guard, and deterministic **Worker Starvation** detection (`p95 / p50 >= 5` or `502`/`504` > `1%` while container CPU `< 40%` of cap and RAM `< 80%` of cap).
- **Spark-Style Profiler (Python Default, Custom-Dockerfile Safe):**
  - **`py-spy` (default CPU sampler):** Opt-in profiler sidecar running as `user: "0:0"` with `pid: "service:app"` and `cap_add: [SYS_PTRACE]` (never `--privileged`, omitted from default prod config) using a static musl `py-spy` binary—works on untouched glibc, Alpine, and non-root custom `Dockerfile`s (`--subprocesses`, SVG flamegraph / Speedscope JSON / `top` / `dump`).
  - **`memray` (optional memory/leak profiler):** Opt-in Compose override wrapping `START_CMD` with `memray run -o ...` (installing into an ephemeral mount/venv if absent) rather than fragile `gdb`-based `memray attach`.
  - Other runtimes: Go `pprof` (`T1`) and Node.js `--cpu-prof`/`--heap-prof` (`T2`) shipped in **`v1.1.0`** (**Section 13**); Rust/Java/Ruby remain **TODO**.
- **Run History:** Project-scoped git-ignored `history/` storing JSON snapshots + profiler artifacts, `Run A` vs. `Run B` diff table, HTML/Markdown/JSON export.

## 11. Portable Config, Headless CLI / CI Mode (`localprod`) & Teardown
- **Installable Python CLI (`Typer` + `Rich` + `[project.scripts]`):** Exposes `localprod` globally (or `uvx localprod` / `python -m localprod`) starting in Commit 01 (`localprod ui`), and expands to full headless execution (`localprod init`, `trust-cert`, `up`, `down`, `check`, `load`, `breakpoint`, `profile`, `uninstall`).
- **Mission Control Terminal Output (`Rich`):** Uses color-coded status panels, aligned check/persona tables, live progress bars, and bottleneck callouts matching the Mission Control palette (Cyan/Emerald/Amber/Rose), while automatically stripping ANSI codes when piped or when `NO_COLOR=1` is set.
- **Zero-Mutation CI Execution:** In `--ci` / headless mode, binds ephemeral high ports (or configured ports), passes extracted `root.crt` directly to `httpx(verify=...)` and maps the fake domain in-client (`--resolve` / custom transport) so CI runners (GitHub Actions, GitLab CI, Linux servers) **never need `sudo`, `/etc/hosts` edits, or OS Root CA installation**.
- **Secret Injection & Exit Codes:** Reads `.localprod/project.yaml` + `.localprod/flows/*.json` from Git, resolves required secret keys from `.localprod/.env.secrets` locally or process environment variables / GitHub Secrets in CI (failing fast with a clear missing-secret list), outputs Rich terminal summaries + optional `--report junit|json|markdown|html`, and returns standard exit codes (`0` pass, `1` threshold/audit failure, `2` config/secret/pre-check error).
- **Clean Uninstall / Teardown:** Removes LocalProd Docker volumes, managed `hosts` entries, and displays the OS command to remove the local CA cert.

## 12. Testing Architecture & Repository Layout
- **Testing Tiers:**
  - `@pytest.mark.unit` (`<5s`, mocked Docker/CLI, runs `docker compose config` schema checks against every preset).
  - `@pytest.mark.ui` (`pytest-playwright` in headless Chromium at `1024x768`, route interception banning non-`127.0.0.1` requests, testing Attach Mode disabling, Secret masking, confirmations, OOM `137` badges, and `scrollWidth <= 1024` against `?mock=1`).
  - `@pytest.mark.docker` (ephemeral `-p localprod_test_<id>` on non-conflicting high ports `18080`/`18443` with guaranteed `down -v --remove-orphans`, zero host OS CA or `/etc/hosts` mutations).
- **Layout:**
```text
localprod/
├── pyproject.toml              # FastAPI, uvicorn, httpx, Typer, Rich, pyyaml; dev: pytailwindcss, pytest, pytest-playwright
├── localprod/                  # Python package (cli.py, api/, docker/, config/, audit/, recorder/, load/, profiler/)
├── webui/                      # Templates, static/app.css (compiled Tailwind v4), vendor/ (Alpine, Chart, xterm), apiClient.js
├── presets/                    # wagtail, django, flask, fastapi presets
├── examples/                   # Multi-framework demo apps (Wagtail/Django, Flask, FastAPI, Node, Go, buggy-demo Fault Lab)
└── tests/                      # unit/, ui/, fixtures/ (minimal test container), integration/
```

## 13. Phase 2 (`v1.1.0`) Shipped Scope

`v1.0.0` shipped in Commits `01–30`. Phase 2 (`v1.1.0`, Commits `31–39`) shipped polyglot Spark profiling, DB-side query visibility, continuous soak leak tracking, log triage UX, support bundles, and two minor real-browser polish fixes — while strictly preserving the **Intentionally Excluded** boundary (no raw config editors, no OS autostart daemons, no Kubernetes/multi-node clustering, no in-app framework SQL profilers/APM agents, and no cloud sync/accounts/telemetry).

- **UI Polish (Real-Browser Audit Fixes — Commit `32`):**
  - Clear `#shutdown-drain-card` placeholder `SIGTERM`/`SIGKILL` numbers in live mode until a real drain probe executes (keep `?mock=1` deterministic preview fixture intact).
  - Eliminate the brief `"Select project"` flash inside `#btn-project-switcher` during reload hydration.
- **`N12` — Live Logs Filtering & Failure-to-Log Jump (Commit `33`):**
  - Add `All` / `ERROR` / `WARN` / `INFO` severity filter pills plus safe text/regex filtering inside `#drawer-logs`.
  - Add 1-click jump links from `#sample-failure-inspector` timestamps to correlated proxy/app log lines.
- **`T1` — Go `net/http/pprof` Profiling into Spark Viewer (Commit `34`):**
  - Opt-in Go `pprof` CPU and heap capture (`pprof-cpu` / `pprof-heap`) parsed in pure Python (zero host `go` binary dependency) into Mission Control's interactive flamegraph and Top-Function Hotspots table, with opt-in `examples/go` wiring.
- **`T2` — Node.js `--cpu-prof` / `--heap-prof` Override into Spark Viewer (Commit `35`):**
  - Opt-in Compose override running Node.js with `--cpu-prof` / `--heap-prof`, parsing V8 `.cpuprofile` / `.heapprofile` call trees into Spark flamegraphs and hotspots, verified against `examples/node`.
- **`N5` — Postgres `pg_stat_statements` Slow-Query & N+1 Summary (Commit `36`):**
  - Strictly **DB-side** `pg_stat_statements` extension on the `postgres` profile (**zero** framework SQL profiler or in-app APM agent). Surfaces slow queries and probable N+1 call bursts in Mission Control with mandatory `FlowScrubber` literal redaction before display or disk write.
- **`N6` — Continuous Soak RSS Memory-Leak Slope Tracker (Commit `37`):**
  - Post-warmup rolling linear-regression RSS tracker (`MB/min`, `R²`, projected time-to-OOM `137`) flagging sustained leaks inside `Load & Breakpoint` / `Control Panel` and exposing a `--max-rss-slope` gate for headless `--ci` runs.
- **`N11` — 1-Click Pre-Scrubbed Debug `.zip` Support Bundle (Commit `38`):**
  - 1-click Web UI export and `localprod support-bundle` CLI command packaging `project.yaml`, `Caddyfile`, `docker-compose.yml`, recent logs, Stage 1 audit JSON, Stage 2 load summary, and Spark flamegraph into a `.zip` archive with **mandatory pre-zip secret and `<USER_HOME>` host-path redaction** (`.env.secrets`, auth tokens, and `recordings/files/` are never bundled).
- **Still Deferred (`TODO`):** Rust/Java/Ruby profilers and Celery Beat remain explicit `TODO`s.
