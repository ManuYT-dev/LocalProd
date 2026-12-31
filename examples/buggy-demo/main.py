"""LocalProd Intentional-Bug Demo (Fault Lab) for live browser & profiler verification.

Every route defaults to safe, healthy production parity so initial boot and Stage 1
smoke checks pass. Faults are triggered strictly on demand via `/bug/*` endpoints:

- `GET /bug/infinite-loop`     — Continuous CPU burn inside `burn_cpu_forever()` (test
                                 throttling, `py-spy` flamegraph, and `SIGTERM`/`SIGKILL`).
- `GET /bug/cpu-spin?seconds=` — Bounded CPU burn inside `burn_cpu_forever(max_seconds=...)`
                                 for safe flamegraph capture and automatic recovery.
- `GET /bug/slow-block?ms=`    — Blocking `time.sleep()` on the asyncio event loop to trigger
                                 low-CPU Worker Starvation under mixed traffic.
- `GET /bug/memory-spike?mb=`  — Touches real RSS pages to demonstrate OOM `137` under
                                 `Tiny VPS` (`512 MB`) + `Swap-Lock`.
- `GET|POST /bug/misconfig`    — Toggles `DEBUG=True`, stripped security headers, reflected
                                 CORS, insecure cookies, and traceback leak markers on 404.
"""

from __future__ import annotations

import hashlib
import re
import signal
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse

SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
STATIC_ROOT = Path("/srv/static")
MEDIA_ROOT = Path("/srv/media")
SEED_ROOT = Path("/opt/localprod-seed")
STATIC_FALLBACK = b"localprod-buggy-demo-static-asset\n"
MEDIA_FALLBACK = b"localprod-buggy-demo-media-sample\n"
MISCONFIG_FLAG_PATH = Path("/tmp/localprod_buggy_misconfig.flag")

# Cooperative stop hook checked by `burn_cpu_forever()` so unit tests and SIGTERM unwind cleanly.
_stop_loops_event = threading.Event()
_misconfig_lock = threading.Lock()
_retained_chunks: list[bytearray] = []
_retained_lock = threading.Lock()
_MAX_RETAINED_BYTES = 256 * 1024 * 1024


def _seed_mounted_volumes() -> None:
    """Populate `/srv/static` and `/srv/media` when empty named volumes are mounted."""
    pairs = (
        (STATIC_ROOT, "app.txt", STATIC_FALLBACK),
        (MEDIA_ROOT, "sample.txt", MEDIA_FALLBACK),
    )
    for target_dir, filename, fallback_bytes in pairs:
        if not target_dir.is_dir():
            continue
        dest = target_dir / filename
        if dest.exists():
            continue
        seed_src = SEED_ROOT / filename
        try:
            data = seed_src.read_bytes() if seed_src.is_file() else fallback_bytes
            dest.write_bytes(data)
        except OSError:
            continue


def _media_dir() -> Path:
    if MEDIA_ROOT.is_dir():
        return MEDIA_ROOT
    fallback = Path("/tmp/buggy-demo-media")
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _forwarded_proto(request: Request) -> str:
    raw = request.headers.get("x-forwarded-proto", request.url.scheme or "http")
    return raw.split(",", 1)[0].strip().lower() or "http"


def is_misconfig_enabled() -> bool:
    """Return True when the on-demand Stage 1 security misconfiguration toggle is active."""
    with _misconfig_lock:
        try:
            return MISCONFIG_FLAG_PATH.read_text(encoding="utf-8").strip().lower() == "true"
        except OSError:
            return False


def set_misconfig_enabled(enabled: bool) -> bool:
    """Persist the misconfiguration toggle across requests inside `/tmp`."""
    with _misconfig_lock:
        if enabled:
            MISCONFIG_FLAG_PATH.write_text("true\n", encoding="utf-8")
        else:
            MISCONFIG_FLAG_PATH.unlink(missing_ok=True)
    return enabled


def signal_stop_loops() -> None:
    """Request cooperative exit from active `burn_cpu_forever()` loops (tests/SIGTERM)."""
    _stop_loops_event.set()


def reset_stop_loops() -> None:
    """Clear the cooperative stop flag before starting a fresh loop test."""
    _stop_loops_event.clear()


def burn_cpu_forever(max_seconds: float | None = None) -> dict[str, object]:
    """Intentional unyielding CPU hotspot so `py-spy` reports `burn_cpu_forever` verbatim.

    When `max_seconds` is `None`, spins continuously until `SIGTERM` / `SIGKILL` or
    `signal_stop_loops()` is triggered. When `max_seconds` is provided, exits cleanly
    after that bounded window so users can capture flamegraphs without locking the worker.
    """
    start = time.perf_counter()
    deadline = None if max_seconds is None else start + float(max_seconds)
    digest = b"localprod-fault-lab"
    iterations = 0

    while not _stop_loops_event.is_set():
        # Inner tight hash loop keeps CPU utilization pegged in `burn_cpu_forever`.
        for _ in range(2000):
            digest = hashlib.sha256(digest).digest()
            iterations += 1
        if deadline is not None and time.perf_counter() >= deadline:
            break

    elapsed_s = round(time.perf_counter() - start, 3)
    return {
        "status": "stopped" if _stop_loops_event.is_set() else "completed",
        "function": "burn_cpu_forever",
        "elapsed_s": elapsed_s,
        "iterations": iterations,
        "bounded": max_seconds is not None,
    }


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    _seed_mounted_volumes()
    reset_stop_loops()
    try:
        prev_sigterm = signal.getsignal(signal.SIGTERM)
    except ValueError:
        prev_sigterm = None

    def _on_sigterm(signum: int, frame: object) -> None:
        signal_stop_loops()
        if callable(prev_sigterm):
            prev_sigterm(signum, frame)

    if prev_sigterm is not None and threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _on_sigterm)
    yield
    signal_stop_loops()


app = FastAPI(
    title="LocalProd Buggy Demo (Fault Lab)",
    docs_url=None,
    redoc_url=None,
    lifespan=_lifespan,
)


@app.middleware("http")
async def _parity_security_headers(request: Request, call_next: object) -> Response:
    response: Response = await call_next(request)  # type: ignore[operator]
    if is_misconfig_enabled():
        # Intentional vulnerability: reflect arbitrary Origin and omit hardening headers.
        origin = request.headers.get("origin")
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
        else:
            response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["X-Debug-Mode"] = "true"
        return response

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


@app.get("/")
async def index(request: Request) -> JSONResponse:
    misconfig = is_misconfig_enabled()
    payload: dict[str, object] = {
        "service": "localprod-demo-buggy",
        "framework": "fastapi",
        "status": "ok",
        "x_forwarded_proto": _forwarded_proto(request),
        "misconfig_enabled": misconfig,
        "fault_endpoints": [
            "/bug/cpu-spin?seconds=15",
            "/bug/infinite-loop",
            "/bug/slow-block?ms=800",
            "/bug/memory-spike?mb=620&hold_seconds=10",
            "/bug/misconfig?enabled=true",
        ],
    }
    if misconfig:
        # Matches LocalProd Stage 1 `DEBUG=True` audit markers.
        payload["debug"] = True
        payload["debug_banner"] = "DEBUG=True enabled (intentional fault lab toggle)"
    return JSONResponse(payload)


@app.get("/healthz")
@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "misconfig_enabled": is_misconfig_enabled()})


@app.get("/headers")
async def headers(request: Request) -> JSONResponse:
    header_map = {key.lower(): val for key, val in request.headers.items()}
    return JSONResponse({"headers": header_map, "x_forwarded_proto": _forwarded_proto(request)})


@app.get("/set-cookie")
async def set_cookie(request: Request) -> JSONResponse:
    misconfig = is_misconfig_enabled()
    is_https = _forwarded_proto(request) == "https"
    cookie_secure = False if misconfig else is_https
    cookie_httponly = not misconfig
    resp = JSONResponse(
        {
            "cookie_set": True,
            "secure": cookie_secure,
            "httponly": cookie_httponly,
            "misconfig_enabled": misconfig,
        }
    )
    resp.set_cookie(
        key="session",
        value="localprod-buggy-demo",
        path="/",
        httponly=cookie_httponly,
        samesite="lax",
        secure=cookie_secure,
    )
    return resp


@app.get("/static/app.txt")
async def static_asset() -> Response:
    asset = STATIC_ROOT / "app.txt"
    data = asset.read_bytes() if asset.is_file() else STATIC_FALLBACK
    return Response(
        content=data,
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.get("/media/{filename}")
async def media_file(filename: str) -> Response:
    clean = unquote(filename)
    if not SAFE_FILENAME_RE.fullmatch(clean):
        return JSONResponse({"error": "invalid_filename"}, status_code=400)
    candidate = _media_dir() / clean
    if not candidate.is_file():
        return JSONResponse({"error": "not_found", "filename": clean}, status_code=404)
    return Response(content=candidate.read_bytes(), media_type="application/octet-stream")


@app.post("/upload")
async def upload(request: Request, name: str | None = Query(default=None)) -> JSONResponse:
    raw_name = name or request.headers.get("x-upload-filename") or "upload.bin"
    filename = unquote(raw_name).strip()
    if not SAFE_FILENAME_RE.fullmatch(filename):
        return JSONResponse({"error": "invalid_filename"}, status_code=400)
    body = await request.body()
    target = _media_dir() / filename
    target.write_bytes(body)
    return JSONResponse(
        {"status": "uploaded", "filename": filename, "bytes": len(body)},
        status_code=201,
    )


@app.get("/bug/cpu-spin")
def bug_cpu_spin(
    seconds: float = Query(default=15.0, ge=0.05, le=120.0),
) -> JSONResponse:
    """Bounded CPU spin inside `burn_cpu_forever()` for safe `py-spy` flamegraph capture."""
    reset_stop_loops()
    result = burn_cpu_forever(max_seconds=seconds)
    return JSONResponse(result)


@app.get("/bug/infinite-loop")
def bug_infinite_loop() -> JSONResponse:
    """Unbounded CPU loop inside `burn_cpu_forever()` for throttling & `SIGKILL` recovery."""
    reset_stop_loops()
    result = burn_cpu_forever(max_seconds=None)
    return JSONResponse(result)


@app.get("/bug/slow-block")
async def bug_slow_block(
    ms: int = Query(default=800, ge=10, le=10000),
) -> JSONResponse:
    """Intentional blocking `time.sleep` inside `async def` to trigger Worker Starvation."""
    time.sleep(ms / 1000.0)
    return JSONResponse({"status": "ok", "fault": "slow_block", "blocked_ms": ms})


@app.get("/bug/memory-spike")
def bug_memory_spike(
    mb: int = Query(default=620, ge=1, le=1024),
    hold_seconds: float = Query(default=10.0, ge=0.05, le=60.0),
    retain: bool = Query(default=False),
    reset: bool = Query(default=False),
) -> JSONResponse:
    """Allocate and touch real RSS pages to trigger OOM `137` or a retained soak memory leak."""
    if reset:
        with _retained_lock:
            _retained_chunks.clear()
        return JSONResponse(
            {
                "status": "ok",
                "fault": "memory_spike",
                "retained_mb": 0,
                "reset": True,
            }
        )

    if retain:
        req_bytes = int(mb) * 1024 * 1024
        with _retained_lock:
            current_bytes = sum(len(chunk) for chunk in _retained_chunks)
            remaining_bytes = max(0, _MAX_RETAINED_BYTES - current_bytes)
            alloc_bytes = min(req_bytes, remaining_bytes)
            if alloc_bytes > 0:
                buf = bytearray(alloc_bytes)
                for offset in range(0, alloc_bytes, 4096):
                    buf[offset] = 1
                _retained_chunks.append(buf)
            total_retained_mb = round(
                sum(len(chunk) for chunk in _retained_chunks) / (1024 * 1024), 2
            )
        return JSONResponse(
            {
                "status": "ok",
                "fault": "memory_spike",
                "allocated_mb": round(alloc_bytes / (1024 * 1024), 2),
                "retained_mb": total_retained_mb,
                "retain": True,
            }
        )

    total_bytes = int(mb) * 1024 * 1024
    buf = bytearray(total_bytes)
    for offset in range(0, total_bytes, 4096):
        buf[offset] = 1
    _stop_loops_event.wait(timeout=float(hold_seconds))
    return JSONResponse(
        {
            "status": "ok",
            "fault": "memory_spike",
            "allocated_mb": mb,
            "held_seconds": hold_seconds,
        }
    )


@app.get("/bug/misconfig")
def get_bug_misconfig(enabled: bool | None = Query(default=None)) -> JSONResponse:
    """Read or toggle the intentional Stage 1 security misconfiguration state."""
    if enabled is not None:
        set_misconfig_enabled(enabled)
    return JSONResponse({"misconfig_enabled": is_misconfig_enabled()})


@app.post("/bug/misconfig")
def post_bug_misconfig(enabled: bool = Query(default=True)) -> JSONResponse:
    """Toggle the intentional Stage 1 security misconfiguration state via POST."""
    state = set_misconfig_enabled(enabled)
    return JSONResponse({"misconfig_enabled": state})


@app.exception_handler(404)
async def _not_found_handler(request: Request, _exc: Exception) -> Response:
    if is_misconfig_enabled():
        # Intentional information-disclosure leak caught by Stage 1 404/500 leak probe.
        leak = (
            "Traceback (most recent call last):\n"
            f'  File "/app/main.py", line 189, in dispatch\n'
            f"    raise FileNotFoundError({request.url.path!r})\n"
            "DEBUG=True is enabled in LocalProd Fault Lab.\n"
        )
        return Response(content=leak, status_code=404, media_type="text/plain; charset=utf-8")
    return JSONResponse({"error": "not_found", "path": request.url.path}, status_code=404)
