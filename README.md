# LocalProd

LocalProd is a lightweight, open-source **local production parity tester** for web frameworks (Wagtail, Django, Flask, FastAPI, Node.js, Go). It combines an offline-first **Mission Control Web UI**, Caddy internal CA HTTPS termination, Stage 1 smoke and security auditing, pre-disk secret-scrubbed flow recording, cgroup resource caps with Swap-Lock, Python spark-style profiling, multiprocess HTTP/2 load and auto-breakpoint testing, and a zero-sudo headless CLI for CI.

## Key Capabilities
- **Mission Control Web UI (`127.0.0.1:8787`):** Zero-Node, zero-CDN interface using locally compiled Tailwind CSS v4, Alpine.js, Chart.js, and `xterm.js`.
- **Managed & Attach Modes:** Build non-root `Dockerfile.prod` images (or reuse your custom `Dockerfile`) in Managed Mode, or proxy an already-running local port in Attach Mode via `host.docker.internal:host-gateway`.
- **Private Fake Domains & Shared Local CA:** `.internal` / `.test` domains backed by `tls internal` (`localprod_caddy_pki`), block-syntax upload ceilings (`request_body { max_size ... }`), and opt-in LAN access with QR code + `sslip.io`.
- **VPS Resource Limits & Diagnostics:** Compose v2 cgroup caps, Swap-Lock (`mem_limit == memswap_limit`), VM-aware RAM headroom alerts, CPU throttling detection, and exit `137` (`OOMKilled`) surfacing.
- **Stage 1 Smoke & Security Audit:** HTTP→HTTPS `301`/`308`, TLS verification via extracted `root.crt`, `/health`, `X-Forwarded-Proto`, `Secure` cookies, `/static/` & `/media/` upload round-trips, Mailpit REST health, `DEBUG`/CORS/header/sensitive-route checks, and `SIGTERM`/`SIGKILL` shutdown probes.
- **Flow Recorder & `.har` Import:** Transparent ASGI sidecar with mandatory **in-memory secret redaction before disk write** (`Authorization`, `Cookie`, `Set-Cookie`, CSRF→`{{csrf_token}}`, passwords, and exact/URL/base64 matches of `.env.secrets`).
- **Stage 2 Load & Auto-Breakpoint Finder:** Windows `spawn`-safe multiprocess `asyncio` + `httpx.AsyncClient(http2=True)` engine with Traffic Mix personas, step-up breakpoint mode, deterministic worker starvation heuristic, redacted failure inspector, and hard `Abort` kill-switch.
- **Python Spark Profiler & Run History:** Opt-in `py-spy` sidecar (`SYS_PTRACE`, never `--privileged`) and `memray` override, plus `history/` run snapshots, Run A vs. Run B diff tables, and offline HTML/Markdown/JSON/JUnit exports.

## Quickstart

### Install
```powershell
python -m venv --copies .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

### Launch Mission Control Web UI
```powershell
.venv\Scripts\python.exe -m localprod ui
```
Open `http://127.0.0.1:8787` (append `?mock=1` for deterministic offline preview mode without Docker).

### Zero-Mutation Headless CLI / CI Mode
`--ci` binds ephemeral loopback ports, verifies HTTPS directly against extracted `root.crt` in-client, resolves required secrets from process env vars, and tears down cleanly without `sudo`, `/etc/hosts` edits, or OS Root CA installation:

```powershell
# Initialize canonical .localprod/project.yaml
.venv\Scripts\python.exe -m localprod init --path .\my-app

# Stage 1 smoke test (+ security audit) with JUnit XML output
.venv\Scripts\python.exe -m localprod check --path .\my-app --ci --report junit --report-out report.xml

# Stage 2 Traffic Mix load test
.venv\Scripts\python.exe -m localprod load --path .\my-app --ci --duration 30 --vus 10 --p95-max 500

# Stage 2 Auto-Breakpoint ("Find My Limit")
.venv\Scripts\python.exe -m localprod breakpoint --path .\my-app --ci --duration 60 --vus 5 --step-users 5 --p95-max 500

# Clean teardown of LocalProd stacks and volumes
.venv\Scripts\python.exe -m localprod uninstall
```

Exit codes: `0` pass · `1` check/threshold failure · `2` config, missing secret, or Docker pre-check error.

## Security & Secret-Split Architecture
- **Canonical Two-File Split:** Non-secret settings live in portable `.localprod/project.yaml` (committed to Git). Secrets live exclusively in git-ignored `.localprod/.env.secrets` (`0600` / owner-only Windows ACL) or CI env vars.
- **Web UI Self-Security:** Bound strictly to `127.0.0.1:8787` with `Host` allowlist (DNS rebinding protection), per-launch `X-LocalProd-Token` + CSRF validation on mutating routes, `Origin` check + single-use 30s WebSocket tickets for `Shell` and logs, and CSP `default-src 'self'; script-src 'self' 'unsafe-eval'`.
- **Untrusted Repo Guardrails:** Canonical path checks reject roots/home/OS dirs; portable `project.yaml` forbids arbitrary host bind mounts; `apt` names and `.internal`/`.test` domains are regex-validated; Compose uses `yaml.safe_dump`; `PRE_START_CMD`/`START_CMD` require explicit first-open workspace trust.

## Framework Production Parity Wiring Snippets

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

## Built-In Demo Apps (`examples/`)

| Demo ID | Directory | Framework | Domain | Port | Health Path |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `demo-wagtail` | `examples/wagtail_django/` | Wagtail / Django | `wagtail-demo.internal` | `8000` | `/health/` |
| `demo-flask` | `examples/flask/` | Flask | `flask-demo.internal` | `5000` | `/health` |
| `demo-fastapi` | `examples/fastapi/` | FastAPI | `fastapi-demo.internal` | `8001` | `/healthz` |
| `demo-node` | `examples/node/` | Node.js (`node:http`) | `node-demo.internal` | `3000` | `/health` |
| `demo-go` | `examples/go/` | Go (`net/http`) | `go-demo.internal` | `8080` | `/health` |

## Testing Tiers

```powershell
.venv\Scripts\python.exe -m ruff check localprod tests
.venv\Scripts\python.exe -m pytest -m unit    # Fast mocked/offline checks & Compose schema
.venv\Scripts\python.exe -m pytest -m ui      # Headless Chromium (1024x768, loopback-only)
.venv\Scripts\python.exe -m pytest -m docker  # Live ephemeral stacks (-p localprod_test_<id>)
```

## Deferred `TODO`s & Intentionally Excluded Scope
- **TODO:** Non-Python profilers (Go `pprof`, Node `--cpu-prof`, Rust/Java/Ruby) — Python `py-spy` and `memray` are implemented.
- **TODO:** Celery Beat scheduler profile.
- **Intentionally Excluded:** Raw editable config file editors (read-only `View Generated Caddyfile` modal only), OS autostart/service daemons, Kubernetes/Swarm/multi-node clustering, built-in framework SQL profilers or APM agents, and cloud sync/accounts/telemetry.
