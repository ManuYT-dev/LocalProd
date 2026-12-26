"""Stage 1 smoke test and healthcheck audit runner (zero OS CA or /etc/hosts mutations)."""

from __future__ import annotations

import re
import ssl
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import httpx

from localprod.audit.transport import build_loopback_client
from localprod.models import ProjectConfig, SmokeCheckItem

DEFAULT_SMOKE_UPLOAD_CONTENT: Final[bytes] = b"localprod-smoke-probe\n"
DEFAULT_MEDIA_CHECK_NAME: Final[str] = "localprod-smoke.txt"
HEALTH_SLOW_WARN_MS: Final[float] = 2000.0
SAFE_MEDIA_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z"
)

ClientFactory = Callable[[], httpx.Client]


def _format_origin(scheme: str, domain: str, port: int) -> str:
    """Format an HTTP/HTTPS origin, omitting default ports `80` and `443`."""
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{domain}"
    return f"{scheme}://{domain}:{port}"


def _normalize_path(raw_path: str, *, default: str) -> str:
    """Ensure a probe path begins with `/` and contains no CRLF or traversal segments."""
    clean = (raw_path or default).strip() or default
    if not clean.startswith("/"):
        clean = f"/{clean}"
    if any(ch in clean for ch in ("\r", "\n", "\x00")) or ".." in clean.split("/"):
        raise ValueError(f"Invalid smoke test path: {raw_path!r}")
    return clean


def _sanitize_media_name(name: str | None) -> str:
    """Validate the benign upload probe filename as a single safe segment."""
    candidate = (name or DEFAULT_MEDIA_CHECK_NAME).strip()
    if (
        not candidate
        or ".." in candidate
        or "/" in candidate
        or "\\" in candidate
        or not SAFE_MEDIA_NAME_PATTERN.fullmatch(candidate)
    ):
        raise ValueError(f"Invalid smoke media filename: {name!r}")
    return candidate


def _find_ssl_error(exc: BaseException) -> ssl.SSLError | None:
    """Walk exception causes/contexts to detect wrapped `ssl.SSLError` instances."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLError):
            return current
        current = current.__cause__ or current.__context__
    return None


def _elapsed_ms(start_perf: float) -> float:
    """Return elapsed milliseconds rounded to 2 decimal places."""
    return round(max(0.0, (time.perf_counter() - start_perf) * 1000.0), 2)


def _check_http_redirect(
    client: httpx.Client,
    domain: str,
    http_port: int,
    https_port: int,
) -> SmokeCheckItem:
    """Check 1: Verify HTTP root permanently redirects (`301`/`308`) to HTTPS."""
    url = f"{_format_origin('http', domain, http_port)}/"
    expected_prefix = f"https://{domain.lower()}"
    start = time.perf_counter()
    try:
        resp = client.get(url, follow_redirects=False)
    except (httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="http_redirect",
            category="TLS & Redirects",
            title="HTTP -> HTTPS Redirect",
            status="fail",
            detail=f"Failed to reach {url}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    location = resp.headers.get("location", "").strip()
    loc_lower = location.lower()
    valid_target = loc_lower == expected_prefix or loc_lower.startswith(
        (f"{expected_prefix}/", f"{expected_prefix}:")
    )

    if resp.status_code in {301, 308} and valid_target:
        return SmokeCheckItem(
            id="http_redirect",
            category="TLS & Redirects",
            title="HTTP -> HTTPS Redirect",
            status="pass",
            detail=f"HTTP {resp.status_code} -> {location}",
            duration_ms=duration,
        )

    if resp.status_code in {302, 303, 307}:
        return SmokeCheckItem(
            id="http_redirect",
            category="TLS & Redirects",
            title="HTTP -> HTTPS Redirect",
            status="fail",
            detail=(
                f"Expected permanent 301/308 redirect to {expected_prefix}, "
                f"got temporary HTTP {resp.status_code} (Location: {location or 'missing'})."
            ),
            duration_ms=duration,
        )

    if resp.status_code in {301, 308} and not valid_target:
        return SmokeCheckItem(
            id="http_redirect",
            category="TLS & Redirects",
            title="HTTP -> HTTPS Redirect",
            status="fail",
            detail=(
                f"HTTP {resp.status_code} redirected to unexpected target {location!r} "
                f"(expected https://{domain}"
                f"{'' if https_port == 443 else f':{https_port}'}/)."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="http_redirect",
        category="TLS & Redirects",
        title="HTTP -> HTTPS Redirect",
        status="fail",
        detail=f"Expected 301/308 redirect from {url}, got HTTP {resp.status_code}.",
        duration_ms=duration,
    )


def _check_tls_validity(
    client: httpx.Client,
    https_origin: str,
) -> tuple[SmokeCheckItem, httpx.Response | None]:
    """Check 2: Verify HTTPS handshake against extracted `root.crt` without OS CA edits."""
    url = f"{https_origin}/"
    start = time.perf_counter()
    try:
        resp = client.get(url, follow_redirects=False)
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        ssl_err = _find_ssl_error(exc)
        detail = (
            f"TLS certificate verification failed: {ssl_err}"
            if ssl_err is not None
            else f"HTTPS connection failed at {url}: {exc}"
        )
        return (
            SmokeCheckItem(
                id="tls_validity",
                category="TLS & Redirects",
                title="TLS Certificate Validity",
                status="fail",
                detail=detail,
                duration_ms=_elapsed_ms(start),
            ),
            None,
        )

    duration = _elapsed_ms(start)
    if resp.status_code >= 500:
        return (
            SmokeCheckItem(
                id="tls_validity",
                category="TLS & Redirects",
                title="TLS Certificate Validity",
                status="fail",
                detail=f"TLS succeeded, but upstream returned HTTP {resp.status_code} at {url}.",
                duration_ms=duration,
            ),
            resp,
        )

    return (
        SmokeCheckItem(
            id="tls_validity",
            category="TLS & Redirects",
            title="TLS Certificate Validity",
            status="pass",
            detail=f"TLS certificate verified for {url} (HTTP {resp.status_code}).",
            duration_ms=duration,
        ),
        resp,
    )


def _check_healthcheck(
    client: httpx.Client,
    https_origin: str,
    health_path: str,
) -> SmokeCheckItem:
    """Check 3: Verify health endpoint returns fast `200 OK` without auth or redirect loops."""
    url = f"{https_origin}{health_path}"
    start = time.perf_counter()
    try:
        resp = client.get(url, follow_redirects=False)
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="healthcheck",
            category="Healthcheck",
            title=f"Healthcheck ({health_path})",
            status="fail",
            detail=f"Healthcheck request failed at {url}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if resp.status_code in {301, 302, 303, 307, 308}:
        location = resp.headers.get("location", "")
        return SmokeCheckItem(
            id="healthcheck",
            category="Healthcheck",
            title=f"Healthcheck ({health_path})",
            status="fail",
            detail=(
                f"Redirect loop or HTTPS redirect detected on {health_path} "
                f"(HTTP {resp.status_code} -> {location or 'unknown'})."
            ),
            duration_ms=duration,
        )

    if resp.status_code in {401, 403}:
        return SmokeCheckItem(
            id="healthcheck",
            category="Healthcheck",
            title=f"Healthcheck ({health_path})",
            status="fail",
            detail=(
                f"Healthcheck blocked by authentication/authorization "
                f"(HTTP {resp.status_code}). Exempt {health_path} from login middleware."
            ),
            duration_ms=duration,
        )

    if resp.status_code == 200:
        if duration >= HEALTH_SLOW_WARN_MS:
            return SmokeCheckItem(
                id="healthcheck",
                category="Healthcheck",
                title=f"Healthcheck ({health_path})",
                status="warn",
                detail=(
                    f"HTTP 200 OK, but response took {duration:.1f}ms "
                    f"(threshold < {int(HEALTH_SLOW_WARN_MS)}ms)."
                ),
                duration_ms=duration,
            )
        return SmokeCheckItem(
            id="healthcheck",
            category="Healthcheck",
            title=f"Healthcheck ({health_path})",
            status="pass",
            detail=f"HTTP 200 OK in {duration:.1f}ms.",
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="healthcheck",
        category="Healthcheck",
        title=f"Healthcheck ({health_path})",
        status="fail",
        detail=f"Expected HTTP 200 OK on {health_path}, got HTTP {resp.status_code}.",
        duration_ms=duration,
    )


def _extract_forwarded_proto(resp: httpx.Response) -> str | None:
    """Extract normalized `x_forwarded_proto` from a JSON probe body or response header."""
    header_val = resp.headers.get("x-forwarded-proto")
    if header_val:
        token = header_val.split(",", 1)[0].strip().lower()
        if token:
            return token
    try:
        data = resp.json()
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    direct = data.get("x_forwarded_proto")
    if isinstance(direct, str) and direct.strip():
        return direct.split(",", 1)[0].strip().lower()
    nested = data.get("headers")
    if isinstance(nested, dict):
        for key, value in nested.items():
            if str(key).lower() == "x-forwarded-proto" and isinstance(value, str) and value.strip():
                return value.split(",", 1)[0].strip().lower()
    return None


def _check_forwarded_proto(
    client: httpx.Client,
    https_origin: str,
    root_resp: httpx.Response | None,
) -> SmokeCheckItem:
    """Check 4: Verify upstream sees `X-Forwarded-Proto: https` via `/headers` or `/`."""
    url = f"{https_origin}/headers"
    start = time.perf_counter()
    observed: str | None = None
    source = "/headers"

    try:
        resp = client.get(url, follow_redirects=False)
        if resp.status_code == 200:
            observed = _extract_forwarded_proto(resp)
    except (ssl.SSLError, httpx.HTTPError, OSError):
        observed = None

    if observed is None and root_resp is not None:
        source = "/"
        observed = _extract_forwarded_proto(root_resp)

    duration = _elapsed_ms(start)
    if observed == "https":
        return SmokeCheckItem(
            id="forwarded_proto",
            category="TLS & Redirects",
            title="X-Forwarded-Proto Header",
            status="pass",
            detail=f"Upstream received X-Forwarded-Proto: https (verified via {source}).",
            duration_ms=duration,
        )

    if observed is not None:
        return SmokeCheckItem(
            id="forwarded_proto",
            category="TLS & Redirects",
            title="X-Forwarded-Proto Header",
            status="warn",
            detail=(
                f"Expected X-Forwarded-Proto: https, observed {observed!r} via {source}. "
                "Verify proxy header forwarding and SECURE_PROXY_SSL_HEADER / ProxyFix."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="forwarded_proto",
        category="TLS & Redirects",
        title="X-Forwarded-Proto Header",
        status="warn",
        detail=(
            "Unable to confirm X-Forwarded-Proto upstream via /headers or /. "
            "Ensure reverse proxy sends `header_up X-Forwarded-Proto {scheme}`."
        ),
        duration_ms=duration,
    )


def _check_secure_cookie(
    client: httpx.Client,
    https_origin: str,
    root_resp: httpx.Response | None,
) -> SmokeCheckItem:
    """Check 5: Warn if any cookie returned by `/set-cookie` or `/` lacks the `Secure` flag."""
    url = f"{https_origin}/set-cookie"
    start = time.perf_counter()
    set_cookies: list[str] = []
    source = "/set-cookie"

    try:
        resp = client.get(url, follow_redirects=False)
        if resp.status_code < 400:
            set_cookies = resp.headers.get_list("set-cookie")
    except (ssl.SSLError, httpx.HTTPError, OSError):
        set_cookies = []

    if not set_cookies and root_resp is not None:
        source = "/"
        set_cookies = root_resp.headers.get_list("set-cookie")

    duration = _elapsed_ms(start)
    if not set_cookies:
        return SmokeCheckItem(
            id="secure_cookie",
            category="TLS & Redirects",
            title="Secure Cookie Flag",
            status="pass",
            detail="No Set-Cookie headers observed on /set-cookie or /.",
            duration_ms=duration,
        )

    insecure_names: list[str] = []
    for raw_cookie in set_cookies:
        parts = [segment.strip() for segment in raw_cookie.split(";") if segment.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip() or "unnamed"
        attrs_lower = {segment.lower() for segment in parts[1:]}
        if "secure" not in attrs_lower:
            insecure_names.append(cookie_name)

    if insecure_names:
        joined = ", ".join(insecure_names)
        return SmokeCheckItem(
            id="secure_cookie",
            category="TLS & Redirects",
            title="Secure Cookie Flag",
            status="warn",
            detail=(
                f"Cookie(s) missing Secure attribute over HTTPS on {source}: {joined}. "
                "Enable SESSION_COOKIE_SECURE=True / Secure cookie flags."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="secure_cookie",
        category="TLS & Redirects",
        title="Secure Cookie Flag",
        status="pass",
        detail=f"All {len(set_cookies)} cookie(s) on {source} include the Secure attribute.",
        duration_ms=duration,
    )


def _check_static_serving(
    client: httpx.Client,
    https_origin: str,
    static_path: str,
) -> SmokeCheckItem:
    """Check 6: Verify static asset serving returns `200 OK` and checks `Cache-Control`."""
    url = f"{https_origin}{static_path}"
    start = time.perf_counter()
    try:
        resp = client.get(url, follow_redirects=False)
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="static_serving",
            category="Static & Media",
            title=f"Static Serving ({static_path})",
            status="fail",
            detail=f"Failed to fetch {url}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if resp.status_code != 200:
        return SmokeCheckItem(
            id="static_serving",
            category="Static & Media",
            title=f"Static Serving ({static_path})",
            status="fail",
            detail=f"Expected HTTP 200 OK for {static_path}, got HTTP {resp.status_code}.",
            duration_ms=duration,
        )

    cache_control = resp.headers.get("cache-control", "").strip()
    if cache_control:
        return SmokeCheckItem(
            id="static_serving",
            category="Static & Media",
            title=f"Static Serving ({static_path})",
            status="pass",
            detail=f"HTTP 200 OK ({len(resp.content)} bytes; Cache-Control: {cache_control}).",
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="static_serving",
        category="Static & Media",
        title=f"Static Serving ({static_path})",
        status="warn",
        detail=(
            f"HTTP 200 OK ({len(resp.content)} bytes), but missing Cache-Control header "
            f"on {static_path}."
        ),
        duration_ms=duration,
    )


def _check_media_upload(
    client: httpx.Client,
    https_origin: str,
    upload_path: str,
    media_name: str,
) -> SmokeCheckItem:
    """Check 7: Upload a small benign probe to `upload_path` and verify `/media/<name>`."""
    upload_url = f"{https_origin}{upload_path}?name={media_name}"
    media_url = f"{https_origin}/media/{media_name}"
    start = time.perf_counter()

    try:
        upload_resp = client.post(
            upload_url,
            content=DEFAULT_SMOKE_UPLOAD_CONTENT,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Upload-Filename": media_name,
            },
            follow_redirects=False,
        )
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="media_upload",
            category="Static & Media",
            title="Media Upload & Serving",
            status="fail",
            detail=f"Upload probe failed at {upload_url}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    if upload_resp.status_code in {404, 405, 501}:
        return SmokeCheckItem(
            id="media_upload",
            category="Static & Media",
            title="Media Upload & Serving",
            status="warn",
            detail=(
                f"Target does not expose {upload_path} (HTTP {upload_resp.status_code}); "
                "skipping media write/read verification."
            ),
            duration_ms=_elapsed_ms(start),
        )

    if upload_resp.status_code not in {200, 201, 204}:
        return SmokeCheckItem(
            id="media_upload",
            category="Static & Media",
            title="Media Upload & Serving",
            status="fail",
            detail=(
                f"Upload POST {upload_path} returned HTTP {upload_resp.status_code} "
                f"(expected 200/201/204)."
            ),
            duration_ms=_elapsed_ms(start),
        )

    try:
        media_resp = client.get(media_url, follow_redirects=False)
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="media_upload",
            category="Static & Media",
            title="Media Upload & Serving",
            status="fail",
            detail=f"Upload succeeded, but GET {media_url} failed: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if media_resp.status_code != 200:
        return SmokeCheckItem(
            id="media_upload",
            category="Static & Media",
            title="Media Upload & Serving",
            status="fail",
            detail=(
                f"Uploaded probe was not readable at /media/{media_name} "
                f"(HTTP {media_resp.status_code}). Check shared media volume mount/permissions."
            ),
            duration_ms=duration,
        )

    if media_resp.content == DEFAULT_SMOKE_UPLOAD_CONTENT:
        return SmokeCheckItem(
            id="media_upload",
            category="Static & Media",
            title="Media Upload & Serving",
            status="pass",
            detail=(
                f"POST {upload_path} (HTTP {upload_resp.status_code}) and "
                f"GET /media/{media_name} (HTTP 200, {len(media_resp.content)} bytes) verified."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="media_upload",
        category="Static & Media",
        title="Media Upload & Serving",
        status="warn",
        detail=(
            f"GET /media/{media_name} returned HTTP 200, but body differed from uploaded "
            f"smoke probe ({len(media_resp.content)} bytes)."
        ),
        duration_ms=duration,
    )


def _check_mailpit(mailpit_client: Any | None) -> SmokeCheckItem:
    """Check 8: Verify Mailpit REST API health when Mailpit profile or client is active."""
    start = time.perf_counter()
    if mailpit_client is None:
        return SmokeCheckItem(
            id="mailpit_check",
            category="Mailpit",
            title="Mailpit SMTP Sink",
            status="warn",
            detail="Mailpit profile is enabled, but no reachable Mailpit API client was provided.",
            duration_ms=_elapsed_ms(start),
        )

    try:
        info = mailpit_client.health()
    except Exception as exc:  # noqa: BLE001 — surface arbitrary Mailpit/network failure cleanly
        return SmokeCheckItem(
            id="mailpit_check",
            category="Mailpit",
            title="Mailpit SMTP Sink",
            status="fail",
            detail=f"Mailpit API health check failed: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    version = ""
    if isinstance(info, dict):
        raw_ver = info.get("Version") or info.get("version") or ""
        version = f" (version {raw_ver})" if raw_ver else ""
    return SmokeCheckItem(
        id="mailpit_check",
        category="Mailpit",
        title="Mailpit SMTP Sink",
        status="pass",
        detail=f"Mailpit REST API responded healthy{version}.",
        duration_ms=_elapsed_ms(start),
    )


def _check_playwright_smoke(domain: str, https_port: int, timeout_s: float) -> SmokeCheckItem:
    """Check 9 (optional): Headless 1-user Playwright check with in-browser host mapping."""
    start = time.perf_counter()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return SmokeCheckItem(
            id="playwright_smoke",
            category="Browser Smoke",
            title="Playwright Browser Smoke",
            status="warn",
            detail="Playwright is not installed in this environment; skipping browser smoke check.",
            duration_ms=_elapsed_ms(start),
        )

    url = f"{_format_origin('https', domain, https_port)}/"
    page_errors: list[str] = []
    console_errors: list[str] = []

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                headless=True,
                args=[f"--host-resolver-rules=MAP {domain} 127.0.0.1"],
            )
            try:
                context = browser.new_context(ignore_https_errors=True)
                page = context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                response = page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=int(max(1.0, timeout_s) * 1000.0),
                )
                status_code = response.status if response is not None else 0
                context.close()
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 — optional browser check must never abort Stage 1
        return SmokeCheckItem(
            id="playwright_smoke",
            category="Browser Smoke",
            title="Playwright Browser Smoke",
            status="warn",
            detail=f"Optional Playwright check did not complete: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if page_errors or console_errors:
        issues = page_errors + console_errors
        return SmokeCheckItem(
            id="playwright_smoke",
            category="Browser Smoke",
            title="Playwright Browser Smoke",
            status="fail",
            detail=f"Browser errors detected at {url}: {'; '.join(issues[:3])}",
            duration_ms=duration,
        )

    if status_code >= 400 or status_code == 0:
        return SmokeCheckItem(
            id="playwright_smoke",
            category="Browser Smoke",
            title="Playwright Browser Smoke",
            status="fail",
            detail=f"Playwright loaded {url} with HTTP {status_code}.",
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="playwright_smoke",
        category="Browser Smoke",
        title="Playwright Browser Smoke",
        status="pass",
        detail=(
            f"Loaded {url} cleanly in headless Chromium "
            f"(HTTP {status_code}, 0 console/page errors)."
        ),
        duration_ms=duration,
    )


def summarize_smoke_checks(checks: list[SmokeCheckItem]) -> dict[str, int | float]:
    """Compute pass/warn/fail/pending counts and total elapsed duration in milliseconds."""
    return {
        "passed": sum(1 for item in checks if item.status == "pass"),
        "warned": sum(1 for item in checks if item.status == "warn"),
        "failed": sum(1 for item in checks if item.status == "fail"),
        "pending": sum(1 for item in checks if item.status == "pending"),
        "total_duration_ms": round(sum(item.duration_ms for item in checks), 2),
    }


def run_smoke_test(
    project: ProjectConfig,
    *,
    http_port: int = 80,
    https_port: int = 443,
    ca_cert_path: Path | str | None = None,
    client_factory: ClientFactory | None = None,
    mailpit_client: Any | None = None,
    run_playwright_check: bool = False,
    upload_path: str = "/upload",
    static_path: str = "/static/app.txt",
    media_check_name: str | None = None,
    timeout_s: float = 10.0,
) -> list[SmokeCheckItem]:
    """Execute the sequential Stage 1 smoke test and healthcheck audit against `project`."""
    domain = project.domain.strip().lower()
    health_path = _normalize_path(project.health_path, default="/health")
    norm_static_path = _normalize_path(static_path, default="/static/app.txt")
    norm_upload_path = _normalize_path(upload_path, default="/upload")
    safe_media_name = _sanitize_media_name(media_check_name)
    https_origin = _format_origin("https", domain, https_port)

    def _default_factory() -> httpx.Client:
        return build_loopback_client(
            domain,
            http_port=http_port,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=timeout_s,
            follow_redirects=False,
        )

    factory = client_factory if client_factory is not None else _default_factory
    checks: list[SmokeCheckItem] = []

    with factory() as client:
        checks.append(_check_http_redirect(client, domain, http_port, https_port))
        tls_item, root_resp = _check_tls_validity(client, https_origin)
        checks.append(tls_item)
        checks.append(_check_healthcheck(client, https_origin, health_path))
        checks.append(_check_forwarded_proto(client, https_origin, root_resp))
        checks.append(_check_secure_cookie(client, https_origin, root_resp))
        checks.append(_check_static_serving(client, https_origin, norm_static_path))
        checks.append(
            _check_media_upload(client, https_origin, norm_upload_path, safe_media_name)
        )

    if "mailpit" in project.profiles or mailpit_client is not None:
        checks.append(_check_mailpit(mailpit_client))

    if run_playwright_check:
        checks.append(_check_playwright_smoke(domain, https_port, timeout_s))

    return checks


__all__ = [
    "DEFAULT_MEDIA_CHECK_NAME",
    "DEFAULT_SMOKE_UPLOAD_CONTENT",
    "HEALTH_SLOW_WARN_MS",
    "ClientFactory",
    "run_smoke_test",
    "summarize_smoke_checks",
]
