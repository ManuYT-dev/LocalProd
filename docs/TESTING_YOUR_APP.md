# Testing Your Own App With LocalProd

This step-by-step guide walks through onboarding your own web app into LocalProd—from first launch and trusted local HTTPS to Stage 1 smoke/security checks, secret-scrubbed flow recording, Stage 2 load testing, Python profiling, and headless CI.

> For CLI flag tables, architecture diagrams, framework wiring snippets, and troubleshooting, see [docs/REFERENCE.md](REFERENCE.md).

## 1. Choose Managed Mode vs. Attach Mode

| Mode | Best For | Where Config Lives | What LocalProd Controls |
| :--- | :--- | :--- | :--- |
| **Managed Mode** | Testing full production container parity (`Dockerfile.prod`, non-root user, cgroup RAM/CPU caps, Swap-Lock, `py-spy`/`memray`) | `<target_repo>/.localprod/` *(portable `project.yaml` + scrubbed `flows/`)* | Builds & starts Caddy + `app` + optional profiles, enforces VPS resource caps, enables `Shell`, `SIGTERM`/`SIGKILL` probes |
| **Attach Mode** | Quickly auditing an app already running on your host (`127.0.0.1:<port>`) without building a container | `~/.localprod/projects/<slug>/` *(folder-less)* | Starts Caddy (+ optional Recorder/Toxiproxy) proxying `host.docker.internal:<port>`; disables app lifecycle & cgroup controls with tooltips |

> LocalProd also keeps a global UI switcher index at `~/.localprod/registry.json`. Never commit `.localprod/.env.secrets`, `runtime/`, `recordings/files/`, or `history/`—LocalProd creates `.localprod/.gitignore` automatically.

### Initialize via CLI or Web UI

```powershell
# Auto-detect framework, packager, custom Dockerfile, and write .localprod/project.yaml
.venv\Scripts\python.exe -m localprod init --path .\path\to\your-app --domain myapp.internal
```

Or launch `.venv\Scripts\python.exe -m localprod ui`, open **Settings & Env**, select **Managed Mode** (enter your folder path) or **Attach Mode** (enter your running localhost port), choose a `.internal` or `.test` domain, and configure:

- **Packaging & Custom `Dockerfile`:** LocalProd detects `requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, and existing `Dockerfile`s. Toggle **Use Custom Dockerfile** off to let LocalProd generate a hardened non-root `Dockerfile.prod` with optional regex-validated extra `apt` packages (e.g., `libpq-dev`, `ffmpeg`).
- **Max Upload Size:** `10MB`, `50MB`, `100MB`, or custom MB (rendered via Caddy block syntax `request_body { max_size ... }`).
- **VPS Resource Presets & Swap-Lock:** Pick *Tiny VPS* (`0.5 vCPU / 512 MB`), *Small* (`1 vCPU / 2048 MB`), *Medium* (`2 vCPU / 4096 MB`), *Unlimited*, or custom limits. Enable **Swap-Lock** so physical RAM caps match swap limits and realistic `OOM 137` errors surface instead of silently swapping.
- **Env Vars & Secret Split:** Add keys in **Settings & Env**. Non-secret keys persist in `.localprod/project.yaml`; toggling **Secret** moves the value into git-ignored `.localprod/.env.secrets` (`0600` / owner-only ACL) and masks it across the UI and bulk API responses.
- **Workspace Trust Gate:** On first launch of an existing `.localprod/` directory, approve the trust prompt before `PRE_START_CMD` or `START_CMD` is allowed to execute.

## 2. Boot Your Stack & Trust Local HTTPS

1. Click **Start All** in the Top Bar (or run `.venv\Scripts\python.exe -m localprod up --path .\path\to\your-app`).
   - Only one project stack claims ports `80`/`443` at a time. Switching projects while a stack is running prompts **Stop &lt;current&gt; &amp; Switch**.
2. Open **Control Panel** to verify `Proxy & SSL (Caddy)` and `Your App` show running status, live CPU/RAM bars, and active ports.

![Mission Control Stack & Cgroup Telemetry](assets/annotated-control-panel.png)
3. Trust the shared local Root CA **once** for all `*.internal` / `*.test` projects:
   - Use **Smoke & Security → OS Trust & Hosts Helpers** (or run `.venv\Scripts\python.exe -m localprod trust-cert --export --path .\path\to\your-app`) and copy the command for your OS (Windows `Import-Certificate`, macOS `security add-trusted-cert`, Linux `update-ca-certificates`) plus the `127.0.0.1 myapp.internal` hosts entry.
4. *(Optional)* Toggle **LAN Access** on the **Proxy & SSL** row to test from a phone or tablet over `0.0.0.0:80/443` using the generated `sslip.io` URL and offline SVG QR code. Turn it back off on public Wi-Fi to restore safe `127.0.0.1` binding.

> Framework reverse-proxy snippets (`SECURE_PROXY_SSL_HEADER`, `ProxyFix`, `--proxy-headers`, graceful `SIGTERM` handling) are documented in [docs/REFERENCE.md#framework-production-parity-wiring](REFERENCE.md#framework-production-parity-wiring).

## 3. Run Stage 1 — Smoke Test & Expanded Security Audit

1. Click **Smoke Test** in the Top Bar (or open **Smoke & Security**).
2. **Core Smoke Checks** verify HTTP → HTTPS `301`/`308`, TLS certificate validity via Caddy's `root.crt`, configurable `/health` (or `/healthz`) fast `200 OK`, `X-Forwarded-Proto`, `Secure` cookies, `/static/` and `/media/` serving/upload round-trips, and Mailpit health when enabled.
3. Click **Run Security Audit** to check `DEBUG=True`, `ALLOWED_HOSTS=*`, exposed internal ports (`8000`, `5432`, `6379`, `1025`), security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options` / CSP), CORS reflection, sensitive routes (`/.env`, `/.git/config`, `/__debug__/`), `404`/`500` stack-trace leaks, non-root execution, and compression/`Cache-Control` (and, in Managed Mode, automatically execute the **`SIGTERM` Graceful Shutdown Probe**).
4. Inspect the **Shutdown Drain Summary** (`SIGTERM` with `stop_grace_period` vs. `SIGKILL`) to confirm PID 1 forwards `SIGTERM` cleanly without dropping in-flight requests.

![Stage 1 Security Audit & SIGTERM Drain Summary](assets/annotated-smoke-security.png)

## 4. Record Realistic User Flows (or Import `.har`)

1. Click **Record Flow** in the Top Bar (pulsing red dot indicates recording is active).
   - LocalProd hot-reloads Caddy to proxy traffic through the transparent ASGI recorder sidecar (`recorder:8788`), spooling large uploads (`50MB+`) via `SpooledTemporaryFile` and passing WebSockets/SSE untouched.
2. Browse your app through `https://myapp.internal`, submit a form, or upload a file.
3. Click **Stop Recording**. Before any `.json` flow touches disk, LocalProd **scrubs secrets in memory**:
   - Strips `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and password/secret form & JSON fields.
   - Replaces CSRF tokens with `{{csrf_token}}`.
   - Scrubs exact, URL-encoded, and Base64-encoded matches of every value in `.env.secrets`.
4. Review and approve the **Redaction Review** modal, then optionally add **status / body-contains assertions**, dynamic placeholders (`{{random_email}}`, `{{uuid}}`, CSV accounts), or synthetic upload fixtures (`2MB JPEG`, `5MB PDF`, `50MB oversized`).

![Pre-Disk Secret-Scrubbing Review Modal](assets/annotated-flow-redaction.png)
5. **Alternative — `.har` Import:** In **Flow Recorder**, drag and drop a browser-exported `.har` file; it runs through the exact same pre-disk secret scrubber and review modal.

## 5. Run Stage 2 — Traffic Mix & *"Find My Limit"*

1. Open **Load & Breakpoint**.
2. Choose a mode:
   - **Traffic Mix:** Assign one or more personas to your saved flows with exact virtual user (VU) counts, think time, ramp-up, and total duration.
   - **Find My Limit (Auto-Breakpoint):** Start from baseline VUs and step up `+N` users every `Xs` until `p95` latency or error rate exceeds your configured threshold.
3. Click **Run Load Test**. Traffic runs in a dedicated `multiprocessing` (`spawn`) worker process so Mission Control stays responsive to live telemetry and the red **Abort** kill-switch.
4. Inspect live results:
   - Chart.js `p50` / `p95` / `p99` latency + optional RPS overlay and container CPU/RAM usage.
   - **Worker Starvation Detected** banner triggers when `p95 / p50 >= 5` or `502`/`504` > `1%` while container CPU `< 40%` of cap and RAM `< 80%` of cap (classic blocking I/O or insufficient workers).
   - **Sample Failure Inspector** displays scrubbed `5xx` / timeout samples and `502`/`504` proxy log excerpts without leaking secrets, plus 1-click **Jump to Proxy Logs** / **Jump to App Logs** buttons that open `#drawer-logs` with severity (`All`/`ERROR`/`WARN`/`INFO`), safe text/regex filtering, and timestamp highlighting.
   - **Continuous Soak RSS Leak Tracker** computes post-warmup OLS regression (`MB/min`, `R²`, and projected `ETA to OOM 137`) and surfaces the **`RSS LEAK`** badge / alert banner whenever memory climbs steadily over time.
5. Click **Abort** anytime to cancel immediately (`active_vus` drops to `0`).

![Stage 2 Load Telemetry & Worker Starvation Alert](assets/annotated-load-starvation.png)

## 6. Capture Polyglot Spark-Style Profiles (Python, Go, Node.js)

1. Open **Profiler (Spark)** (Rust, Java, and Ruby profilers remain planned `TODO`s).
2. Choose a runtime-matched backend, set duration (e.g., `15s`), and click **Capture Profile** while traffic is hitting your app:
   - **Python (`py-spy` / `memray`):** Opt-in `SYS_PTRACE` sidecar (never `--privileged`, works on non-root custom `Dockerfile`s) or opt-in `memray run` override wrapping `START_CMD`.
   - **Go (`pprof-cpu` / `pprof-heap`):** Opt-in `docker-compose.pprof.yml` internal `:6060` capture parsed in pure Python (zero host `go` binary required).
   - **Node.js (`node-cpu` / `node-heap`):** Opt-in `docker-compose.node-prof.yml` running V8 `--cpu-prof` / `--heap-prof` and flushing call trees on graceful `SIGTERM`.
3. Click frames inside the **Spark-Style Interactive Flamegraph** to inspect module, `self %`, `total %`, and sample counts, and filter matching rows in the **Top-Function Hotspots** table.

![Spark Interactive Flamegraph & Top-Function Hotspots](assets/annotated-spark-flamegraph.png)

## 7. Postgres `pg_stat_statements`, Run History & Support Bundles

- **Postgres Slow-Query & N+1 Summary (`postgres` profile):** Open **Control Panel → SQL Stats** to inspect DB-side `pg_stat_statements` slow queries (`SLOW`) and repeated narrow lookups (`N+1 BURST`) with mandatory in-memory `FlowScrubber` literal redaction (zero framework SQL profiler or in-app APM agent).
- **Run History & Diff:** Open **Run History** to inspect saved smoke, load, and profile snapshots (stored in git-ignored `.localprod/history/`). Assign **Run A** (baseline) and **Run B** (e.g., after raising workers or adding caching) to view color-coded deltas, then export offline **HTML**, **Markdown**, or **JSON** reports.
- **Pre-Scrubbed Support Bundle (`.zip`):** Click **Support Bundle (.zip)** in **Run History** / **Control Panel** (or run `localprod support-bundle`) to export scrubbed configs, logs, Stage 1/2 diagnostics, and Spark flamegraphs with secrets, tokens, and host home paths replaced by `[REDACTED]` and `<USER_HOME>`.

## 8. Run Headless in CI (Zero `sudo`, Zero Host Mutation)

Commit `.localprod/project.yaml` and `.localprod/flows/*.json` to Git, provide secrets through CI environment variables, and run `--ci` on ephemeral high ports without editing `/etc/hosts` or installing OS Root CAs:

```powershell
# Stage 1 smoke + security audit with JUnit XML report
.venv\Scripts\python.exe -m localprod check --path .\my-app --ci --security --report junit --report-out smoke.xml

# Stage 2 Traffic Mix threshold gate (+ optional continuous soak RSS leak gate)
.venv\Scripts\python.exe -m localprod load --path .\my-app --ci --duration 30 --vus 10 --p95-max 500 --error-max 2.0 --max-rss-slope 5.0 --soak-warmup 5.0

# Stage 2 Auto-Breakpoint gate
.venv\Scripts\python.exe -m localprod breakpoint --path .\my-app --ci --duration 60 --vus 2 --step-users 5 --step-interval 5 --p95-max 500 --max-rss-slope 5.0

# Export pre-scrubbed debug .zip support bundle
.venv\Scripts\python.exe -m localprod support-bundle --path .\my-app --out localprod-support-bundle.zip
```

Exit codes: `0` pass · `1` audit or threshold failure · `2` config, missing secret, or Docker pre-check error.
