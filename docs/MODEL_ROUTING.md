# LocalProd — 26-Commit Model Routing Specification

This document defines the canonical model routing strategy for **Google Antigravity (`Orchestrator — Carbon` mode)** executing the 26 commits in `docs/ROADMAP.md` via `.agents/skills/build-roadmap/SKILL.md`.

## Routing Philosophy
- **`Gemini Helium (High)`** — Deterministic scaffolding, UI views against locked mock contracts, rule-based detectors, Compose profile wrappers, report exporters, and sequential HTTP checks. Fast iteration with lower token cost.
- **`Gemini Neon (High)`** — Shared API/UI contracts, security/auth middleware, path isolation, Compose/Caddy invariants, raw Docker Engine PTY sockets, SSL/PKI rebinding, DB/Toxiproxy choreography, concurrent `SIGTERM` drain probes, Windows `spawn` `multiprocessing` HTTP/2 load engine, `py-spy`/`memray` PID-namespace profiling, and zero-sudo `--ci` transport.
- **`Orchestrator (Carbon)`** — High-risk cross-system integration boundaries (`12`, `19`, `25`), final verification gate review, and mandatory **2-strike escalation** for any commit that fails verification twice.

## Escalation Policy
1. Delegate each commit using its assigned tier below (`invoke_subagent` with `TypeName: "self"` and matching `Model`).
2. `Orchestrator (Carbon)` verifies the test/gate output and runs the staged secret audit before committing.
3. If any commit fails verification twice consecutively—or hits an offline external dependency (e.g., stopped Docker Desktop daemon at Commit `12+`)—**halt immediately and escalate to `Orchestrator (Carbon)`** rather than bypassing tests or improvising around failing invariants.

## 26-Commit Routing Table

| Commit | Roadmap Message | Assigned Model | 1-Line Rationale |
| :--- | :--- | :--- | :--- |
| `01` | `chore: init repo layout, python env, and offline UI vendor assets` | `Gemini Helium (High)` | Deterministic package bootstrap, `.venv`, `pytailwindcss` v4 compile, vendored JS assets, and minimal `127.0.0.1:8787` static host-checked server. |
| `02` | `feat(ui): build mission control app shell, sticky top bar, and nav rail` | `Gemini Neon (High)` | Establishes shared JSON/Pydantic UI-API contracts, `apiClient.js` `?mock=1` seam, CSP headers, and the 8-view Alpine.js shell that Commits 03–07 build upon. |
| `03` | `feat(ui): implement xampp-style control panel view and drawers` | `Gemini Helium (High)` | Well-specified service rows, `xterm.js` drawer shell, confirmation modals, and Managed/Attach toggle states against Commit 02's mock contract. |
| `04` | `feat(ui): build settings, resource presets, and env secret-split view` | `Gemini Helium (High)` | Deterministic form state, CPU `%` ↔ `vCPU` converter, VM headroom warning math, and masked Secret toggle UI in `?mock=1` mode. |
| `05` | `feat(ui): build smoke audit, flow recorder, and demo apps views` | `Gemini Helium (High)` | Structured Stage 1 checklists, visual flow step/assertion editor, `.har` dropzone UI, and 1-click Demo App cards against mock fixtures. |
| `06` | `feat(ui): build load tester, spark profiler, and run history views` | `Gemini Helium (High)` | Chart.js telemetry bindings, mock breakpoint controls, flamegraph/hotspot panel, `Run A` vs `Run B` diff table, and dismissible tutorials. |
| `07` | `test(ui): add playwright UI state tests and finalize UI-only milestone` | `Gemini Neon (High)` | Stage 1 milestone gate requiring strict Playwright route-interception offline proofs, `1024x768` overflow assertions, and full interactive state checks. |
| `08` | `feat(api): add FastAPI backend core, host/token auth, and docker pre-checks` | `Gemini Neon (High)` | Security-critical `Host` allowlist, `0600` `X-LocalProd-Token` + CSRF enforcement, atomic 30s single-use WS tickets, and Docker/port pre-checks. |
| `09` | `feat(projects): implement canonical .localprod store and env secret-split` | `Gemini Neon (High)` | Security-critical `Path.resolve()` traversal guards, workspace-trust gate, `~/.localprod/registry.json` index, and zero-leak `.env.secrets` isolation. |
| `10` | `feat(detect): add framework, packaging, and custom Dockerfile detector` | `Gemini Helium (High)` | Rule-based detection across 6 frameworks and 4 Python packagers plus regex-validated `Dockerfile.prod` template generation. |
| `11` | `feat(config): generate Caddyfile, docker-compose, and resource limits` | `Gemini Neon (High)` | Subtle Compose v2 & Caddy invariants (`yaml.safe_dump`, conditional `Unlimited` omission, service-root `memswap_limit`, block `request_body`, `docker compose config`). |
| `12` | `feat(docker): wire service lifecycle, live cgroup telemetry, logs, and docker update` | `Orchestrator (Carbon)` | First live Docker daemon boundary (`\\.\pipe\docker_engine`), Compose lifecycle state machine, cgroup/OOM `137` telemetry, SSE logs, and ephemeral `18080`/`18443` test harness. |
| `13` | `feat(shell): add authenticated container PTY WebSocket shell` | `Gemini Neon (High)` | Cross-platform raw Docker Engine API `/exec` + `/resize` duplex stream over Windows named pipe and POSIX Unix socket with WS ticket/Origin auth. |
| `14` | `feat(ssl): add local CA export, OS trust helpers, LAN access toggle, and QR` | `Gemini Neon (High)` | Container PKI `root.crt` extraction, `127.0.0.1` vs `0.0.0.0` + `sslip.io` Caddy rebinding, offline QR rendering, and Linux Attach loopback diagnostics. |
| `15` | `feat(services): add safe DB snapshot/restore/reset and toxiproxy network simulator` | `Gemini Neon (High)` | Live Postgres `pg_terminate_backend` + `pg_dump -Fc` / `pg_restore` safety choreography and dynamic Caddy ↔ `toxiproxy` (`Off`/`4G`/`3G`) routing. |
| `16` | `feat(profiles): integrate Celery/RQ worker and Mailpit sink with Chaos mode` | `Gemini Helium (High)` | Well-scoped Compose profile additions (`worker`, `axllent/mailpit` with `MP_ENABLE_CHAOS=true`) and REST wrapper for dynamic `PUT /api/v1/chaos`. |
| `17` | `feat(smoke): implement stage 1 smoke test and healthcheck audit` | `Gemini Helium (High)` | Sequential HTTP/TLS probe runner using extracted `root.crt`, cookie/header checks, `/static/` + `/media/` verification, and `/health` check. |
| `18` | `feat(audit): add expanded security audit and SIGTERM/SIGKILL restart probe` | `Gemini Neon (High)` | Concurrent light-load request-draining probe across `SIGTERM` (`stop_grace_period`) vs `SIGKILL` plus leak, header, exposed-port, and non-root checks. |
| `19` | `feat(recorder): build ASGI proxy recorder sidecar, streaming uploads, and pre-disk scrubber` | `Orchestrator (Carbon)` | Highest data-safety & streaming complexity: ASGI transparent proxy, `50MB+` `SpooledTemporaryFile` streaming, WS/SSE pass-through, Caddy hot-reload, and mandatory pre-disk secret scrubbing. |
| `20` | `feat(flows): add HAR import, step assertions, review modal, and upload generators` | `Gemini Helium (High)` | Reuses Commit 19's pre-disk redaction engine for `.har` parsing, dynamic placeholders (`{{random_email}}`, `{{uuid}}`), assertions, and synthetic upload generators. |
| `21` | `feat(load): implement multiprocess async traffic mix and auto-breakpoint finder` | `Gemini Neon (High)` | Windows `spawn`-safe `multiprocessing` worker isolation, per-VU `httpx.AsyncClient(http2=True)` + CSRF jars, step-up breakpoint state machine, starvation math, and instant `Abort`. |
| `22` | `feat(profiler): integrate Python spark-style py-spy sidecar and memray override` | `Gemini Neon (High)` | Shared-PID container namespace (`pid: "service:app"`, `SYS_PTRACE`, static musl `py-spy`) against non-root targets plus `memray run` Compose override and flamegraph wiring. |
| `23` | `feat(history): persist run snapshots, Run A vs B diff, and report export` | `Gemini Helium (High)` | Structured JSON snapshot persistence in git-ignored `history/`, metric delta computation (`Run A` vs `Run B`), and HTML/Markdown/JSON report export. |
| `24` | `feat(cli): build Typer headless localprod CLI, CI runner, and clean teardown` | `Gemini Neon (High)` | Zero-sudo `--ci` transport (in-client domain mapping + `root.crt` TLS verification without `/etc/hosts`), CI env secret validation, exit codes `0`/`1`/`2`, and JUnit/Rich output. |
| `25` | `feat(examples): add multi-framework demo apps, full integration tests, and README` | `Orchestrator (Carbon)` | Final 5-framework integration sweep (Wagtail/Django, Flask, FastAPI, Node, Go), full 3-tier `pytest` (`unit + ui + docker`) release gate, and canonical `README.md`. |
| `26` | `docs(release): complete 26-commit audit and organize hub-and-spoke documentation` | `Orchestrator (Carbon)` | Full 26-commit audit fixes (standby `spawn` load daemon, threadpooled FastAPI routes, live UI poller) plus hub-and-spoke `README.md` + `docs/TESTING_YOUR_APP.md` + `docs/REFERENCE.md`. |
| `27` | `feat(examples): add intentional-bug demo app with live loop detection guide` | `Gemini Neon (High)` | Intentional-bug FastAPI Fault Lab (`burn_cpu_forever`, slow-block, memory-spike, misconfig toggle), catalog/mock/test wiring, and `docs/BUGGY_DEMO.md`. |
