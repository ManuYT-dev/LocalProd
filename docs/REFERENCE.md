# LocalProd Reference & Architecture

Technical reference for LocalProd's architecture, CLI flags, security/secret-isolation model, framework reverse-proxy wiring, OS-specific notes, troubleshooting, and automated testing tiers.

> Looking for a hands-on walkthrough? Start with [docs/TESTING_YOUR_APP.md](TESTING_YOUR_APP.md).

## Architecture Overview

```mermaid
flowchart LR
    Browser["Browser / User"] -->|"http://127.0.0.1:8787 (Host + Token + CSRF)"| UI["Mission Control Web UI (FastAPI + Alpine/Chart/xterm)"]
    CLI["localprod CLI / --ci"] --> Orchestrator["LocalProd Core (Config, Docker, Audit, Load, Profiler)"]
    UI --> Orchestrator

    Orchestrator -->|"Docker Engine API / Compose v2"| Caddy["Caddy Proxy (tls internal, 127.0.0.1:80/443)"]
    Caddy -->|"Normal / Load Traffic"| App["Target App (Managed Container or Attach host-gateway)"]
    Caddy -.->|"Record Flow (Hot-Reload)"| Recorder["ASGI Recorder Sidecar (:8788, Pre-Disk Scrubber)"]
    Recorder -.-> App
    Caddy -.->|"Throttling: 4G / 3G"| Toxi["Toxiproxy Sidecar (No NET_ADMIN)"]
    Toxi -.-> App

    Orchestrator -->|"spawn worker (httpx HTTP/2)"| LoadWorker["Isolated Load Process"]
    LoadWorker -->|"HTTPS + root.crt"| Caddy
    PySpy["Spark Profilers (py-spy / pprof / V8)"] -.-> App
    App -.-> Profiles["Optional Profiles: postgres (pg_stat_statements), redis, worker, mailpit"]
```

## Complete CLI & `--ci` Reference

Invoke via `localprod <command>` (after `pip install -e .`) or `.venv\Scripts\python.exe -m localprod <command>`. Set `NO_COLOR=1` to strip ANSI colors in CI logs.

| Command | Key Options *(verified against `--help`)* | Purpose |
| :--- | :--- | :--- |
| `ui` | `--host 127.0.0.1` · `--port 8787` | Launch the loopback-only Mission Control Web UI. Refuses non-loopback `--host` values. |
| `init [PATH]` | `--domain <name.internal\|name.test>` | Auto-detect framework/packaging and create canonical `.localprod/project.yaml`. |
| `trust-cert` | `--path` · `--slug` · `--out localprod-root.crt` · `--export` | Export Caddy's local Root CA PEM and print Windows/macOS/Linux trust + hosts commands. |
| `up` | `--path` · `--slug` · `--http-port 80` · `--https-port 443` · `--build / --no-build` | Start a project's Docker Compose parity stack. |
| `down` | `--path` · `--slug` · `--volumes / -v` | Stop and tear down a project's Docker Compose stack. |
| `check` | `--path` · `--slug` · `--ci` · `--security` · `--http-port 80` · `--https-port 443` · `--report junit\|json\|markdown\|html` · `--report-out` | Run Stage 1 smoke test (plus expanded security audit with `--security`). |
| `load` | `--path` · `--slug` · `--ci` · `--duration 10` · `--vus 5` · `--p95-max 500.0` · `--error-max 2.0` · `--max-rss-slope` · `--soak-warmup 5.0` · `--https-port 443` · `--report` · `--report-out` | Run a Stage 2 Traffic Mix load test headless (with optional RSS leak slope gate in MB/min). |
| `breakpoint` | `--path` · `--slug` · `--ci` · `--duration 20` · `--vus 2` · `--step-users 5` · `--step-interval 5` · `--p95-max 500.0` · `--error-max 2.0` · `--max-rss-slope` · `--soak-warmup 5.0` · `--https-port 443` · `--report` · `--report-out` | Run a Stage 2 *"Find My Limit"* step-up stress test headless (with optional RSS leak slope gate in MB/min). |
| `profile` | `--path` · `--slug` · `--tool py-spy\|memray\|pprof-cpu\|pprof-heap\|node-cpu\|node-heap` · `--duration 15` *(1–120)* | Capture a Python (`py-spy`/`memray`), Go (`pprof`), or Node.js V8 (`--cpu-prof`/`--heap-prof`) profile. |
| `support-bundle` | `--path` · `--slug` · `--out localprod-support-bundle.zip` | Export a pre-scrubbed debug `.zip` support bundle without secrets, tokens, or host paths (`<USER_HOME>`). |
| `uninstall` | `--yes` *(required)* | Tear down `localprod_*` stacks, remove `localprod_caddy_pki`, clean `~/.localprod`, and print manual OS CA/hosts cleanup commands (never executes `sudo`). |

### Exit Codes
- **`0`** — All checks/load thresholds passed.
- **`1`** — Smoke/security check failure or load/breakpoint threshold breach.
- **`2`** — Configuration error, invalid path/domain/package, missing required secret, or Docker pre-check failure.

## Security & `.env.secrets` Isolation Model

- **Canonical Two-File Split:**
  - Non-secret configuration lives in portable `<target_repo>/.localprod/project.yaml` (safe to commit to Git) alongside scrubbed `.localprod/flows/*.json`.
  - Secret values live exclusively in git-ignored `.localprod/.env.secrets` (`0600` on POSIX, owner-only ACL on Windows) locally, or resolve from process env vars in `--ci` mode.
  - Bulk `GET /api/projects` responses and `registry.json` never include cleartext secret values.
- **Pre-Disk Redaction:** Flow Recorder, `.har` imports, Load Test failure samples, DB-side Postgres `pg_stat_statements` SQL fingerprints, and `.zip` support bundles scrub `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, CSRF tokens (`{{csrf_token}}`), password/secret fields, and **exact, URL-encoded, and Base64-encoded** matches of `.env.secrets` **in memory before writing any file to disk**. Support bundles also replace host user-home paths with `<USER_HOME>` and never bundle `.env.secrets`, auth tokens, `recordings/files/`, or DB dumps.
- **Web UI Self-Security:**
  - Loopback-only bind (`127.0.0.1:8787`) and strict `Host` allowlist middleware on all HTTP and WebSocket routes (blocks DNS rebinding).
  - Per-launch `X-LocalProd-Token` (`0600` file) + constant-time CSRF check on every `POST`, `PUT`, and `DELETE` route.
  - WebSocket `Shell` and live logs require `Origin` validation plus a single-use, 30-second TTL ticket from `POST /api/auth/ws-ticket`.
  - Strict offline Content Security Policy: `default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:`.
- **Untrusted Repo Hardening:** `Path.resolve()` rejects roots, user home, and OS system folders; portable `project.yaml` forbids arbitrary host bind mounts; `apt` names (`^[a-z0-9][a-z0-9+.-]*$`) and domains (`^[a-z0-9-]+(\.[a-z0-9-]+)*\.(internal|test)$`) are regex-validated; Compose uses `yaml.safe_dump`; `PRE_START_CMD`/`START_CMD` require explicit first-open workspace trust.
- **Intentionally Excluded Scope:** Editable raw config file editors (read-only `View Generated Caddyfile` modal only), OS autostart/service daemons, Kubernetes/Swarm/multi-node clustering, built-in framework SQL/APM agents (DB-side Postgres `pg_stat_statements` is supported), and cloud sync/accounts/telemetry.

## Where Files Live

- **Managed Mode (`<target_repo>/.localprod/`):**
  - *Commit to Git:* `project.yaml`, `flows/*.json`, `.gitignore`.
  - *Git-Ignored (Local Only):* `.env.secrets`, `runtime/docker-compose.yml`, `runtime/Caddyfile`, `recordings/files/`, `history/`.
- **Attach Mode & Global Index (`~/.localprod/`):**
  - `~/.localprod/registry.json` — project switcher index.
  - `~/.localprod/projects/<slug>/` — Attach Mode configs, flows, secrets, and history.

## Framework Production Parity Wiring

### Wagtail / Django (`settings.py`)
```python
DEBUG = False
ALLOWED_HOSTS = ["wagtail-demo.internal", "127.0.0.1", "localhost"]
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
USE_X_FORWARDED_HOST = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    # ...
]
```

### Flask (`wsgi.py`)
```python
from werkzeug.middleware.proxy_fix import ProxyFix

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
app.config.update(SESSION_COOKIE_SECURE=True, PREFERRED_URL_SCHEME="https")
```

### FastAPI (`Dockerfile` / `start_cmd`)
```bash
uvicorn main:app --host 0.0.0.0 --port 8001 --workers 2 --proxy-headers --forwarded-allow-ips "*"
```

### Node.js / Express (`server.js`)
```javascript
// Express: app.set("trust proxy", 1);
process.on("SIGTERM", () => {
  server.close(() => process.exit(0));
});
```

### Go (`main.go`)
```go
ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
defer stop()
// ... after <-ctx.Done():
shutdownCtx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
defer cancel()
_ = srv.Shutdown(shutdownCtx)
```

## OS & Platform Notes

- **Windows (Docker Desktop):**
  - **Prefer a local-disk `.venv`:** Running Python/pytest virtual environments off a mapped SMB/NAS network share (`N:\` / UNC) adds dramatic cold-import latency (defender + SMB stat overhead). Put your dev `.venv` on a local SSD (e.g., `C:\venvs\localprod`) when possible.
  - **VM-Aware RAM Headroom:** Headroom warnings (70–80%) evaluate against `min(host_ram, docker_info_MemTotal)` so Docker Desktop's WSL2 VM limit is reflected accurately.
  - **Named-Pipe PTY Shell:** Interactive `xterm.js` shells connect directly to `npipe:////./pipe/docker_engine` (no POSIX `pty`/`termios` imports).
  - **Windows `spawn` Load Worker:** The Stage 2 load engine uses a persistent `spawn`-safe worker daemon so subsequent runs skip cold imports.
  - **LF Line Endings:** All generated `Caddyfile`, `Dockerfile.prod`, `docker-compose.yml`, and `.env.secrets` files write `\n` line endings.
- **Linux (Native Docker & Rootless):**
  - **Low Ports (`< 1024`):** Pre-checks warn if rootless Docker blocks ports `80`/`443` via `net.ipv4.ip_unprivileged_port_start`.
  - **Attach Mode Loopback:** Always emits `extra_hosts: ["host.docker.internal:host-gateway"]` and probes `host-gateway:<port>` when `127.0.0.1:<port>` is open so bind-address mismatches (`127.0.0.1` vs. `0.0.0.0`) are surfaced clearly.
- **macOS (Docker Desktop / Colima):**
  - Uses Unix socket `/var/run/docker.sock` for PTY `Shell` and VM-aware RAM headroom math.

## Built-In Demo Apps (`examples/`)

| Demo ID | Directory | Framework | Domain | Port | Health Path |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `demo-wagtail` | `examples/wagtail_django/` | Wagtail / Django | `wagtail-demo.internal` | `8000` | `/health/` |
| `demo-flask` | `examples/flask/` | Flask | `flask-demo.internal` | `5000` | `/health` |
| `demo-fastapi` | `examples/fastapi/` | FastAPI | `fastapi-demo.internal` | `8001` | `/healthz` |
| `demo-node` | `examples/node/` | Node.js (`node:http`) | `node-demo.internal` | `3000` | `/health` |
| `demo-go` | `examples/go/` | Go (`net/http`) | `go-demo.internal` | `8080` | `/health` |
| `demo-buggy` | `examples/buggy-demo/` | FastAPI *(Fault Lab)* | `buggy-demo.internal` | `8002` | `/healthz` |

## Troubleshooting FAQ

- **Slow Python/UI startup or slow `localprod load` first run:** Usually caused by a `.venv` stored on an SMB/NAS share or network drive. Recreate `.venv` on a local SSD; LocalProd also pre-warms its `spawn` load worker automatically when `localprod ui` starts.
- **Docker offline / named pipe denied:** Start Docker Desktop (or the Linux Docker daemon). Run `localprod ui --port 8787` and visit `http://127.0.0.1:8787/?mock=1` if you only want to inspect the UI without Docker.
- **Port `80`, `443`, or `8000` already in use:** Check the pre-check banner in **Control Panel** (it reports the blocking process) or pass `--http-port` / `--https-port` on CLI commands. Remember only one LocalProd stack runs on `80`/`443` at a time.
- **Browser shows "Not Secure" on `*.internal`:** Export and trust `root.crt` once using `localprod trust-cert --export` (see **Smoke & Security → SSL Trust Helpers**). In headless `--ci` mode no OS trust step is needed.
- **`OOM 137` badge appears during load or upload tests:** Your app exceeded its cgroup RAM cap with **Swap-Lock** enabled (`mem_limit == memswap_limit`). Reduce worker count, fix the allocation spike (see `memray`), or step up a preset (*Tiny VPS* → *Small*).
- **`THROTTLED` badge appears on `Your App`:** The container hit its CPU quota (`nr_throttled > 0`). Capture a `py-spy` profile in **Profiler (Spark)** to locate hot CPU loops.
- **Attach Mode buttons are greyed out:** By design—LocalProd does not start/stop or cgroup-cap host processes it did not launch. Switch to **Managed Mode** for container limits and `Shell`.
- **Upload returns `413 Payload Too Large`:** Raise **Max Upload Size** in **Settings & Env** and click **Reload** on `Proxy & SSL`.

## Testing & Contributing

```powershell
# Lint
.venv\Scripts\python.exe -m ruff check localprod tests

# Tier 1: Fast mocked/offline unit tests & Compose schema checks
.venv\Scripts\python.exe -m pytest -m unit

# Tier 2: Headless Chromium Playwright UI tests (1024x768, loopback-only)
.venv\Scripts\python.exe -m pytest -m ui

# Tier 3: Live ephemeral Docker Compose tests (-p localprod_test_<id>, 18080/18443)
.venv\Scripts\python.exe -m pytest -m docker
```

When contributing: keep the Web UI zero-Node and zero-CDN, serialize Compose strictly via `yaml.safe_dump` with UTF-8 LF (`\n`) line endings, preserve `?mock=1` in `webui/static/apiClient.js`, and never weaken `Host`, token/CSRF, WS ticket, or pre-disk redaction invariants.
