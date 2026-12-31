# Try It Live: Catch an Infinite Loop in 5 Minutes

LocalProd ships with **`examples/buggy-demo/`** (**Buggy Demo (Fault Lab)**, `demo-buggy`, `buggy-demo.internal:8002`) so you can see Mission Control detect real production failures live inside Docker containers—without risking your own codebase or locking up your host machine.

> **Host Safety First:** `demo-buggy` defaults to the **Tiny VPS** preset (`0.5 vCPU` / `512 MB` RAM + **Swap-Lock**). Keep those cgroup caps enabled whenever triggering `/bug/infinite-loop` or `/bug/memory-spike` so Docker cleanly throttles CPU and kills runaway memory allocations with exit code `137`.

## 1. Launch the Fault Lab

1. Start LocalProd's Mission Control UI:
   ```powershell
   .venv\Scripts\python.exe -m localprod ui
   ```
2. Open `http://127.0.0.1:8787` (live mode—do **not** append `?mock=1`).
3. Go to **Demo Apps** in the left rail and click **Launch Demo** on **Buggy Demo (Fault Lab)** (`buggy-demo.internal`).
4. Click **Start All** in the Top Bar. Confirm `Proxy & SSL (Caddy)` and `Your App` show running status with `0.5 vCPU / 512 MB` caps.

The app boots completely **healthy**—`/` and `/healthz` return `200 OK`, security headers are enabled, and baseline Stage 1 Smoke checks pass.

## 2. Catch an Infinite CPU Loop (`burn_cpu_forever`) & CPU Throttling

The app exposes two on-demand routes backed by the top-level function `burn_cpu_forever()` in `examples/buggy-demo/main.py`:

| Endpoint | Behavior | Best For |
| :--- | :--- | :--- |
| `GET /bug/cpu-spin?seconds=30` | Bounded tight CPU loop (`0.05s–120s`) inside `burn_cpu_forever(max_seconds=...)` | Safe `py-spy` flamegraph capture + auto-recovery |
| `GET /bug/infinite-loop` | Unbounded tight CPU loop inside `burn_cpu_forever(max_seconds=None)` | Testing continuous lockup, `THROTTLED`, and `SIGTERM`/`SIGKILL` recovery |

1. Trigger a bounded 30–45 second CPU spin through Caddy (no `/etc/hosts` edit needed; use `curl` instead of `curl.exe` on macOS/Linux):
   ```powershell
   curl.exe -k --resolve buggy-demo.internal:443:127.0.0.1 "https://buggy-demo.internal/bug/cpu-spin?seconds=45"
   ```
2. Switch to **Control Panel** in the browser. Within a few seconds, the live poller updates `Your App` showing a pegged CPU bar and the amber **`THROTTLED`** badge.

![Annotated Control Panel — Start All, Tiny VPS Cap, and THROTTLED Badge](assets/annotated-control-panel.png)

3. Open **Profiler (Spark)**, keep **`py-spy`** selected, set duration to `10` seconds, and click **Capture Profile**.
4. Inspect the rendered **Spark-Style Interactive Flamegraph** and **Top-Function Hotspots** table: you will see **`burn_cpu_forever`** dominating CPU samples. Click its frame to highlight and filter the matching hotspot row.

![Annotated Spark Profiler — py-spy Catching burn_cpu_forever](assets/annotated-spark-flamegraph.png)

## 3. Trigger Worker Starvation & Test the `Abort` Kill-Switch

`GET /bug/slow-block?ms=800` intentionally calls synchronous `time.sleep()` inside an `async def` route, blocking Uvicorn's single event loop while CPU stays near zero.

1. Open **Load & Breakpoint**.
2. Add two personas using the demo's pre-loaded flows:
   - **Readers:** `Fault Lab Baseline (/ + /healthz)`, `4` VUs, think time `0.1s`.
   - **Slow Blockers:** `Blocking Event Loop (/bug/slow-block)`, `1` VU, think time `0.8s`.
3. Set duration to `30s` and click **Run Load Test**.
4. Watch `p95` spike relative to `p50` while container CPU remains low. Mission Control surfaces the **`Worker Starvation Detected`** warning banner (`p95 / p50 >= 5` or `502`/`504 > 1%` with `< 40%` CPU and `< 80%` RAM).
5. Click the red **`Abort`** button in the Top Bar to cancel immediately—status switches to `aborted` and active VUs drop to `0`.

![Annotated Load & Breakpoint — Worker Starvation and Abort Kill-Switch](assets/annotated-load-starvation.png)

## 4. Catch Intentional `DEBUG=True` & Header Misconfigurations

`POST /bug/misconfig?enabled=true` flips a runtime flag (`/tmp/localprod_buggy_misconfig.flag`) that exposes `debug: true`, strips security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`), reflects arbitrary CORS origins, disables `Secure`/`HttpOnly` on `/set-cookie`, and leaks a Python traceback on `404`.

1. Enable misconfiguration mode:
   ```powershell
   curl.exe -k -X POST --resolve buggy-demo.internal:443:127.0.0.1 "https://buggy-demo.internal/bug/misconfig?enabled=true"
   ```
2. Open **Smoke & Security** and click **Run Security Audit**.
3. Confirm **`Production DEBUG Mode`** (`FAIL`), **`CORS Origin & Credentials Policy`** reflection (`FAIL`), **`404/500 Error & Stack Trace Leaks`** (`FAIL`), and **`HTTP Security Headers`** (`WARN`) are flagged alongside the live **`SIGTERM` Shutdown Drain Summary**. *(Note: `Secure` cookie flags are checked by **Smoke Test**, not **Run Security Audit**.)*

![Annotated Smoke & Security Audit — Misconfigurations and Drain Summary](assets/annotated-smoke-security.png)
4. Disable it again when finished:
   ```powershell
   curl.exe -k -X POST --resolve buggy-demo.internal:443:127.0.0.1 "https://buggy-demo.internal/bug/misconfig?enabled=false"
   ```

## 5. Trigger `SIGKILL` Recovery & Real `OOM 137`

### Hard Lockup → `SIGKILL` Recovery
1. Trigger the unbounded loop in the background:
   ```powershell
   curl.exe -k --resolve buggy-demo.internal:443:127.0.0.1 "https://buggy-demo.internal/bug/infinite-loop"
   ```
2. In **Control Panel**, click **Force Kill (SIGKILL)** on `Your App`, confirm the inline prompt, and verify the container restarts cleanly back to healthy baseline serving.

### Memory Spike → `OOM 137` & Soak RSS Leak Slope
1. With **Tiny VPS (`512 MB` + Swap-Lock)** active, trigger a `620 MB` RSS allocation (touches every 4 KiB page):
   ```powershell
   curl.exe -k --resolve buggy-demo.internal:443:127.0.0.1 "https://buggy-demo.internal/bug/memory-spike?mb=620&hold_seconds=10"
   ```
2. Watch **Control Panel**: Docker kills the process immediately without swapping, and Mission Control displays the rose **`OOM 137`** badge.
3. Click **Start** on `Your App` to recover cleanly.
4. To test continuous soak leak slope detection without instant OOM, hit `/bug/memory-spike?mb=6&retain=true` repeatedly during a Stage 2 load run (`Load & Breakpoint` displays **`MB/min`**, **`R²`**, and projected **`ETA to OOM 137`**; pass `reset=true` to release retained chunks).

## 6. Clean Up

Stop the stack from **Control Panel → Stop All** (or run `.venv\Scripts\python.exe -m localprod down --slug demo-buggy --volumes`).

See [docs/TESTING_YOUR_APP.md](TESTING_YOUR_APP.md) to run the exact same workflow against your own application, or [docs/REFERENCE.md](REFERENCE.md) for CLI and architecture details.
