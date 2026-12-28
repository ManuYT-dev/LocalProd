"""URL routes implementing LocalProd Stage 1 & Stage 2 parity probes."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt

SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
STATIC_FALLBACK = b"localprod-wagtail-static-asset\n"


def _forwarded_proto(request: HttpRequest) -> str:
    raw = request.META.get("HTTP_X_FORWARDED_PROTO", request.scheme or "http")
    return raw.split(",", 1)[0].strip().lower() or "http"


def _media_dir() -> Path:
    target = Path(settings.MEDIA_ROOT)
    if target.is_dir():
        return target
    fallback = Path("/tmp/media")
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def index(request: HttpRequest) -> JsonResponse:
    return JsonResponse(
        {
            "service": "localprod-demo-wagtail",
            "framework": "wagtail",
            "status": "ok",
            "x_forwarded_proto": _forwarded_proto(request),
        }
    )


def health(_request: HttpRequest) -> JsonResponse:
    return JsonResponse({"status": "ok"})


def headers(request: HttpRequest) -> JsonResponse:
    header_map = {key.lower(): val for key, val in request.headers.items()}
    return JsonResponse(
        {
            "headers": header_map,
            "x_forwarded_proto": _forwarded_proto(request),
        }
    )


def set_cookie(request: HttpRequest) -> JsonResponse:
    is_https = _forwarded_proto(request) == "https"
    response = JsonResponse({"cookie_set": True, "secure": is_https})
    response.set_cookie(
        "session",
        "localprod-demo",
        path="/",
        httponly=True,
        samesite="Lax",
        secure=is_https,
    )
    return response


def static_asset(_request: HttpRequest) -> HttpResponse:
    asset = Path(settings.STATIC_ROOT) / "app.txt"
    data = asset.read_bytes() if asset.is_file() else STATIC_FALLBACK
    resp = HttpResponse(data, content_type="text/plain; charset=utf-8")
    resp["Cache-Control"] = "public, max-age=3600"
    return resp


def media_file(_request: HttpRequest, filename: str) -> HttpResponse:
    clean = unquote(filename)
    if not SAFE_FILENAME_RE.fullmatch(clean):
        return JsonResponse({"error": "invalid_filename"}, status=400)
    candidate = _media_dir() / clean
    if not candidate.is_file():
        return JsonResponse({"error": "not_found", "filename": clean}, status=404)
    return HttpResponse(candidate.read_bytes(), content_type="application/octet-stream")


@csrf_exempt
def upload(request: HttpRequest) -> JsonResponse:
    if request.method != "POST":
        return JsonResponse({"error": "method_not_allowed"}, status=405)
    raw_name = (
        request.GET.get("name")
        or request.headers.get("X-Upload-Filename")
        or "upload.bin"
    )
    filename = unquote(raw_name).strip()
    if not SAFE_FILENAME_RE.fullmatch(filename):
        return JsonResponse({"error": "invalid_filename"}, status=400)
    body = request.body or b""
    target = _media_dir() / filename
    target.write_bytes(body)
    return JsonResponse(
        {"status": "uploaded", "filename": filename, "bytes": len(body)},
        status=201,
    )


urlpatterns = [
    path("", index),
    path("health", health),
    path("health/", health),
    path("headers", headers),
    path("headers/", headers),
    path("set-cookie", set_cookie),
    path("set-cookie/", set_cookie),
    path("static/app.txt", static_asset),
    path("media/<str:filename>", media_file),
    path("upload", upload),
    path("upload/", upload),
]
