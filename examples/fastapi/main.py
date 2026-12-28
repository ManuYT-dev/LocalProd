"""LocalProd FastAPI Async Service demo with parity, slow, and CPU-burn routes."""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse

SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
STATIC_ROOT = Path("/srv/static")
MEDIA_ROOT = Path("/srv/media")
STATIC_FALLBACK = b"localprod-fastapi-static-asset\n"

app = FastAPI(title="LocalProd FastAPI Demo", docs_url=None, redoc_url=None)


def _media_dir() -> Path:
    if MEDIA_ROOT.is_dir():
        return MEDIA_ROOT
    fallback = Path("/tmp/media")
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _forwarded_proto(request: Request) -> str:
    raw = request.headers.get("x-forwarded-proto", request.url.scheme or "http")
    return raw.split(",", 1)[0].strip().lower() or "http"


@app.get("/")
async def index(request: Request) -> JSONResponse:
    return JSONResponse(
        {
            "service": "localprod-demo-fastapi",
            "framework": "fastapi",
            "status": "ok",
            "x_forwarded_proto": _forwarded_proto(request),
        }
    )


@app.get("/healthz")
@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@app.get("/headers")
async def headers(request: Request) -> JSONResponse:
    header_map = {key.lower(): val for key, val in request.headers.items()}
    return JSONResponse({"headers": header_map, "x_forwarded_proto": _forwarded_proto(request)})


@app.get("/set-cookie")
async def set_cookie(request: Request) -> JSONResponse:
    is_https = _forwarded_proto(request) == "https"
    resp = JSONResponse({"cookie_set": True, "secure": is_https})
    resp.set_cookie(
        key="session",
        value="localprod-demo",
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_https,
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


@app.get("/slow")
async def slow(ms: int = Query(default=200, ge=0, le=5000)) -> JSONResponse:
    if ms > 0:
        await asyncio.sleep(ms / 1000.0)
    return JSONResponse({"status": "ok", "slept_ms": ms})


@app.get("/cpu-burn")
async def cpu_burn(ms: int = Query(default=100, ge=0, le=2000)) -> JSONResponse:
    deadline = time.perf_counter() + (ms / 1000.0)
    digest = b"localprod"
    iterations = 0
    while time.perf_counter() < deadline:
        digest = hashlib.sha256(digest).digest()
        iterations += 1
    return JSONResponse({"status": "ok", "burned_ms": ms, "iterations": iterations})
