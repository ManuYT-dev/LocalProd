---
trigger: always_on
description: "Pytest tier markers (unit/ui/docker), strict isolation via LOCALPROD_HOME, Playwright offline route blocking, and ephemeral Compose teardown."
---

# Pytest Tiers & Test Isolation Hygiene

## 1. Registered Strict Markers
Configure `pyproject.toml` with `addopts = "--strict-markers"` and register exactly three tier markers:
- `unit` — fast mocked/offline tests (`< 5s` total)
- `ui` — headless Chromium `pytest-playwright` tests at `1024x768`
- `docker` — live Docker Compose integration tests on ephemeral high ports

Every test module or test function must carry one of these markers.

## 2. `@pytest.mark.unit` (`< 5s` Budget)
- Mock Docker Engine calls, live HTTP calls, and subprocess invocations.
- Isolate filesystem state by pointing `LOCALPROD_HOME` (and target repo fixtures) into `tmp_path`; never read or write the developer's real `~/.localprod/`.
- Validate generated Compose YAML for every preset with `docker compose config` starting at Commit `11+`.
- Include happy path, boundary/empty cases, and invalid-input security rejections (spoofed `Host`, missing token, path traversal, bad `apt` names, bad domains, secret redaction leaks).

## 3. `@pytest.mark.ui` (Offline Playwright Contract)
- Run headless Chromium at viewport `1024x768` against `?mock=1` served from `127.0.0.1` on an ephemeral port (stopped cleanly on teardown).
- Register a `page.route("**/*", ...)` interceptor that **fails the test immediately** on any request whose host is not `127.0.0.1` or `localhost`.
- Assert zero `pageerror` and zero `console.error` events, `document.documentElement.scrollWidth <= 1024` on all 8 views, Attach Mode control disabling, Secret masking/reveal, `SIGKILL`/`Reset` inline confirmations, and OOM `137` / throttle badges.

## 4. `@pytest.mark.docker` (Ephemeral Cleanup Guarantee)
- Always pass a unique project name `-p localprod_test_<short_id>` and non-conflicting high ports (`18080`/`18443` or free ephemeral ports).
- Wrap stack startup in `try ... finally` executing `down -v --remove-orphans` so failed tests never leave orphaned containers, networks, or volumes.
- Verify HTTPS against extracted ephemeral `root.crt` via custom `httpx` verification/transport—never install certs into OS trust stores or modify `/etc/hosts`.
- Reuse the minimal fixture app under `tests/fixtures/` for fast feedback in Commits `12–24`; reserve full 5-framework demo sweeps for Commit `25`.
