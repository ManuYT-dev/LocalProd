---
trigger: always_on
description: "Compose v2 serialization/validation, cgroup/Swap-Lock/docker-update invariants, Caddy block syntax, profiles, sidecars, and ephemeral test isolation."
---

# Docker, Compose v2 & Caddy Rules

## 1. Compose YAML & Schema Validation
- **Strict Serialization:** Generate `docker-compose.yml` strictly with `yaml.safe_dump` (UTF-8, `\n` line endings). Never concatenate raw YAML strings from user fields.
- **Validation Gate:** From Commit `11+`, validate every preset and generated Compose file with `docker compose config`. Inside the Windows sandbox (where `~/.docker/config.json` is blocked), invoke `& "C:\Program Files\Docker\cli-plugins\docker-compose.exe" -f <path> config`.

## 2. Resource Limits, Swap-Lock & Live Updates
- **Managed Mode Cgroups:** Emit `deploy.resources.limits` (`cpus`, `memory`, `pids: 256`). When **`Unlimited`** is selected—or in **Attach Mode**—**conditionally omit** limit keys completely; never emit `0`, `null`, or empty strings.
- **Swap-Lock Parity:** When Swap-Lock is enabled, emit matching service-root `mem_limit` and `memswap_limit` alongside `deploy.resources.limits.memory`. Never place `memswap_limit` inside `deploy`.
- **VM-Aware Headroom Math:** Compute 70–80% RAM warnings against `min(host_ram, docker_info_MemTotal)` so Docker Desktop VM limits on Windows/macOS are accurately surfaced.
- **Paired `docker update`:** On running Linux containers, always pass `--memory` and `--memory-swap` **together** (`docker update --cpus ... --memory ... --memory-swap ...`) and persist updated values back to `project.yaml`. Guard gracefully when unsupported (Windows containers).

## 3. Caddy & Cross-Platform Attach Networking
- **Block-Form Upload Limit:** Always render Caddy upload caps in block syntax (`request_body {\n    max_size 10MB\n}`) to avoid Caddy issue #8507 with single-line syntax.
- **Shared Local CA:** Use `tls internal` backed by global named volume `localprod_caddy_pki` for normal user stacks.
- **Loopback & `host-gateway`:** Always emit `extra_hosts: ["host.docker.internal:host-gateway"]` on both Caddy and Recorder. Bind `127.0.0.1:80/443` by default; switch to `0.0.0.0:80/443` and add `https://<slug>.<lan-ip>.sslip.io` only when opt-in `LAN Access` is enabled.

## 4. Optional Service Profiles & Sidecars
- **Postgres Safe Snapshot/Restore:** Run `pg_terminate_backend` before `pg_restore --clean --if-exists` and use `pg_dump -Fc`. Never copy raw Postgres data volumes from a live container.
- **Mailpit Chaos Ready:** Always launch `axllent/mailpit` with `MP_ENABLE_CHAOS=true` so Chaos Mode toggles dynamically via `PUT /api/v1/chaos` without container restarts.
- **Toxiproxy (No `NET_ADMIN`):** Route `Off`/`4G`/`3G` throttling through the `toxiproxy` sidecar rather than `tc netem` or `NET_ADMIN` capabilities.
- **Profilers (Python Default):**
  - `py-spy` sidecar: `user: "0:0"`, `pid: "service:app"`, `cap_add: [SYS_PTRACE]`, static musl binary, omitted from default prod Compose. **Never** use `--privileged`.
  - `memray`: opt-in Compose override wrapping `START_CMD` with `memray run -o ...` (never fragile `gdb` attach).

## 5. Ephemeral Test & CI Isolation
- Isolate `@pytest.mark.docker` and `--ci` runs under `-p localprod_test_<id>` on high ports (`18080`/`18443`), with guaranteed `down -v --remove-orphans` cleanup in `finally` blocks.
- **Never** mutate host OS Root CA stores, `/etc/hosts`, or the user's `localprod_caddy_pki` volume during automated tests or `--ci` execution.
