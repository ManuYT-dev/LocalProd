"""LocalProd Flask Storefront demo implementing TLS/ProxyFix and media parity probes."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from flask import Flask, Response, jsonify, make_response, request

SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
STATIC_ROOT = Path("/srv/static")
MEDIA_ROOT = Path("/srv/media")
STATIC_FALLBACK = b"localprod-flask-static-asset\n"

app = Flask(__name__)
app.config.update(
    DEBUG=False,
    SESSION_COOKIE_SECURE=True,
    PREFERRED_URL_SCHEME="https",
)


def _media_dir() -> Path:
    if MEDIA_ROOT.is_dir():
        return MEDIA_ROOT
    fallback = Path("/tmp/media")
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _forwarded_proto() -> str:
    raw = request.headers.get("X-Forwarded-Proto", request.scheme or "http")
    return raw.split(",", 1)[0].strip().lower() or "http"


@app.get("/")
def index() -> Response:
    return jsonify(
        {
            "service": "localprod-demo-flask",
            "framework": "flask",
            "status": "ok",
            "x_forwarded_proto": _forwarded_proto(),
        }
    )


@app.get("/health")
def health() -> Response:
    return jsonify({"status": "ok"})


@app.get("/headers")
def headers() -> Response:
    header_map = {key.lower(): val for key, val in request.headers.items()}
    return jsonify({"headers": header_map, "x_forwarded_proto": _forwarded_proto()})


@app.get("/set-cookie")
def set_cookie() -> Response:
    is_https = _forwarded_proto() == "https"
    resp = make_response(jsonify({"cookie_set": True, "secure": is_https}))
    resp.set_cookie(
        "session",
        "localprod-demo",
        path="/",
        httponly=True,
        samesite="Lax",
        secure=is_https,
    )
    return resp


@app.get("/static/app.txt")
def static_asset() -> Response:
    asset = STATIC_ROOT / "app.txt"
    data = asset.read_bytes() if asset.is_file() else STATIC_FALLBACK
    resp = make_response(data, 200)
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.get("/media/<path:filename>")
def media_file(filename: str) -> Response:
    clean = unquote(filename)
    if not SAFE_FILENAME_RE.fullmatch(clean):
        return make_response(jsonify({"error": "invalid_filename"}), 400)
    candidate = _media_dir() / clean
    if not candidate.is_file():
        return make_response(jsonify({"error": "not_found", "filename": clean}), 404)
    resp = make_response(candidate.read_bytes(), 200)
    resp.headers["Content-Type"] = "application/octet-stream"
    return resp


@app.post("/upload")
def upload() -> Response:
    raw_name = (
        request.args.get("name")
        or request.headers.get("X-Upload-Filename")
        or "upload.bin"
    )
    filename = unquote(raw_name).strip()
    if not SAFE_FILENAME_RE.fullmatch(filename):
        return make_response(jsonify({"error": "invalid_filename"}), 400)
    body = request.get_data(cache=False) or b""
    target = _media_dir() / filename
    target.write_bytes(body)
    return make_response(
        jsonify({"status": "uploaded", "filename": filename, "bytes": len(body)}),
        201,
    )
