---
trigger: always_on
description: "Loopback binding, Host allowlist, token/CSRF/WS-ticket auth, .env.secrets isolation, pre-disk flow redaction, and untrusted input hardening."
---

# Security & Secret-Isolation Invariants

These invariants take highest precedence across all 25 commits. Never weaken, skip, or bypass them.

## 1. Local Web UI & WebSocket Self-Security
- **Loopback Default:** Bind FastAPI/Uvicorn strictly to `127.0.0.1:8787` by default. Bind Caddy to `127.0.0.1:80/443` by default; rebind `0.0.0.0:80/443` only when the user enables opt-in `LAN Access`.
- **DNS Rebinding Block (`Host` Allowlist):** Register middleware on **all HTTP and WebSocket routes** rejecting any `Host` header outside `{"127.0.0.1:8787", "localhost:8787"}` (or the configured loopback port) with HTTP `403` / WS close before route dispatch.
- **Per-Launch Token & CSRF:** Generate `X-LocalProd-Token` per launch using `secrets.token_urlsafe(32)`, persist it to a `0600` local file, and require constant-time (`hmac.compare_digest`) `X-LocalProd-Token` + CSRF validation on every `POST`, `PUT`, and `DELETE` route.
- **WebSocket Auth (CSWSH Block):** For `Shell` and live log streams, validate `Origin` strictly against `{"http://127.0.0.1:8787", "http://localhost:8787"}` and require a **single-use, 30-second TTL ticket** minted by `POST /api/auth/ws-ticket` (guarded by `X-LocalProd-Token`). Consume/delete tickets atomically on first use.

## 2. Canonical Config & Secret-Split Isolation
- **Two-File Split:**
  - Non-secret settings and env vars live in portable `<target_repo>/.localprod/project.yaml` (Managed Mode) or `~/.localprod/projects/<slug>/project.yaml` (Attach Mode).
  - Secret env vars live **exclusively** in git-ignored `.localprod/.env.secrets` (`0600` permissions + owner-only Windows ACL) locally, or resolve from process env vars / CI secrets in `--ci` mode.
- **No Cleartext Leaks:** Mask secrets by default in the UI (with explicit reveal action). Never emit cleartext secret values in bulk `GET /api/projects` responses, `project.yaml`, `registry.json`, `history/`, logs, error tracebacks, or exported reports.
- **Required `.localprod/.gitignore`:** Always generate and enforce entries ignoring `.env.secrets`, `runtime/docker-compose.yml`, `runtime/Caddyfile`, `recordings/files/`, and `history/`.

## 3. Mandatory Pre-Disk Secret Redaction (Recorder & `.har`)
- Scrub recorded HTTP flows, `.har` imports, and Load Test failure samples **in memory before any `.json` file touches disk**.
- Always redact: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, CSRF headers/tokens (replace CSRF with `{{csrf_token}}`), password/secret/token form & JSON fields, and **exact, URL-encoded, and base64-encoded** matches of every value in `.env.secrets`.

## 4. Untrusted `.localprod/` & Input Hardening
- **Path Canonicalization:** Normalize project paths with `Path.resolve()` and reject filesystem roots (`/` or `C:\`), user home root (`~`), and OS system directories (`C:\Windows`, `C:\Program Files`, `/etc`, `/usr`, `/var`, `/System`). Verify joined child paths stay within their intended parent (`is_relative_to`).
- **No Arbitrary Bind Mounts:** Never accept arbitrary host volume bind mounts declared inside portable `.localprod/project.yaml`.
- **Regex Allowlists:**
  - `apt` packages: `^[a-z0-9][a-z0-9+.-]*$`
  - Fake domains: `^[a-z0-9-]+(\.[a-z0-9-]+)*\.(internal|test)$`
- **Safe Serialization & Subprocess Execution:** Use `yaml.safe_load` / `yaml.safe_dump` exclusively (never `yaml.load` or string-interpolated YAML). Invoke subprocesses with argument arrays (`shell=False`, explicit `timeout`).
- **Workspace Trust Gate:** Prompt for explicit first-open workspace trust before executing `PRE_START_CMD` or `START_CMD` from an existing `.localprod/` directory.
