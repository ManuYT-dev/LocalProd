# LocalProd

LocalProd is a lightweight, open-source **local production parity tester** for web apps. It bundles an offline-first **Mission Control Web UI** (`127.0.0.1:8787`), Caddy internal-CA HTTPS, VPS cgroup caps with Swap-Lock, Stage 1 smoke/security audits, pre-disk secret-scrubbed flow recording, live log filtering with failure-to-log jump, Stage 2 HTTP/2 load & auto-breakpoint testing with soak RSS leak slope tracking, polyglot Spark-style profiling (Python `py-spy`/`memray`, Go `net/http/pprof`, Node.js `--cpu-prof`/`--heap-prof`), DB-side Postgres `pg_stat_statements` slow-query/N+1 summaries, pre-scrubbed `.zip` support bundles, and a zero-sudo `--ci` CLI into one on-demand local sandbox.

![LocalProd Mission Control Web UI](docs/assets/hero-mission-control.png)

| Python `py-spy` Spark Flamegraph (`burn_cpu_forever`) | Stage 2 HTTP/2 Load & Worker Starvation Detection |
| :---: | :---: |
| [![Spark py-spy flamegraph catching burn_cpu_forever](docs/assets/spark-flamegraph.png)](docs/BUGGY_DEMO.md) | [![Stage 2 Load & Worker Starvation telemetry](docs/assets/load-starvation.png)](docs/TESTING_YOUR_APP.md) |

## Supported Backends & Packaging
- **Frameworks:** Wagtail, Django, Flask, FastAPI, Node.js, and Go — plus folder-less **Attach Mode** for any already-running local port via `host.docker.internal:host-gateway`.
- **Packaging & Docker:** Auto-detects `requirements.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, and existing custom `Dockerfile`s (with an override toggle and regex-validated extra `apt` packages).
- **Optional Service Profiles:** `postgres` (safe `pg_dump -Fc` / `pg_restore` + DB-side `pg_stat_statements` slow-query & N+1 summary with literal redaction), `redis`, `worker` (Celery/RQ), `mailpit` (dynamic SMTP Chaos Mode), and `toxiproxy` (`Off` / `4G` / `3G` throttling without `NET_ADMIN`).

## How LocalProd Differs From Other Tools

| Capability | LocalProd | Heavyweight Dev Suites *(DDEV, Lando, Laravel Herd)* | Manual `mkcert` + Compose Repos | Standalone Load Tools *(Locust, k6)* |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Goal** | Pre-deploy production parity & bottleneck finding | Day-to-day local development | Bespoke TLS/proxy boilerplate | High-scale load generation |
| **TLS, Proxy & Fake Domains** | Built-in Caddy `tls internal` (`*.internal` / `*.test`), shared CA, opt-in LAN QR | Built-in router & local CA | Manual cert, hosts, and proxy config per repo | Bring your own target stack |
| **VPS Caps, Swap-Lock & OOM `137`** | Built-in presets + live `docker update` + throttling & OOM badges | Minimal or manual overrides | Hand-edited Compose limits | Not managed |
| **Security & `SIGTERM` Audits** | Built-in Stage 1 smoke, header/debug/leak checks & shutdown drain probe | Not built in | Custom scripts | Not built in |
| **Secret-Scrubbed Flow Replay** | Built-in ASGI recorder + `.har` import, redacted in memory before disk write | Not built in | External tooling | Manual script authoring |
| **Spark CPU/RAM Profiling** | Integrated opt-in Python (`py-spy`/`memray`), Go (`pprof`), & Node.js (`--cpu-prof`/`--heap-prof`) flamegraphs | Manual add-ons | Manual setup | External APM / profiler |
| **Zero-Sudo Headless CI** | Ephemeral `--ci` stacks using extracted `root.crt` in-client | Designed for local workstations | Custom CI workflows | Scripted against staging URLs |

## Quickstart

Create a virtual environment (prefer a **local disk** over SMB/NAS shares for fast Python startup), install LocalProd, and launch Mission Control:

```powershell
python -m venv --copies .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m localprod ui
```

Open `http://127.0.0.1:8787` (add `?mock=1` to explore the UI offline without Docker).

> **Try It Live:** Launch the built-in intentional-bug Fault Lab (`demo-buggy`) and watch Mission Control catch an infinite CPU loop (`burn_cpu_forever`), worker starvation, `DEBUG=True`, and `OOM 137` live — follow **[docs/BUGGY_DEMO.md](docs/BUGGY_DEMO.md)**.

## Documentation & Guides

- **[Testing Your Own App](docs/TESTING_YOUR_APP.md)** — End-to-end walkthrough: Managed vs. Attach Mode, local SSL trust, Stage 1 smoke & security audits, live log filtering/jump, Flow Recorder & `.har` import, Traffic Mix / *"Find My Limit"* / soak RSS leak tracking, polyglot Spark profiling (Python, Go, Node.js), Postgres `pg_stat_statements`, pre-scrubbed `.zip` support bundles, Run History diffs, and headless `--ci` runs.
- **[Live Buggy Demo Guide](docs/BUGGY_DEMO.md)** — *"Catch an Infinite Loop in 5 Minutes"* using the on-demand Fault Lab (`examples/buggy-demo/`).
- **[Reference & Architecture](docs/REFERENCE.md)** — Architecture diagram, complete CLI & `--ci` reference, `.env.secrets` isolation model, Windows vs. Linux notes, framework wiring snippets, troubleshooting FAQ, and `pytest`/`ruff` testing tiers.
- **[Master Specification](docs/SPEC.md)** — Hardened product spec, security invariants, deferred `TODO`s, and intentionally excluded scope.
- **[Build Roadmap](docs/ROADMAP.md)** — Staged commit-by-commit build history and verification gates.
