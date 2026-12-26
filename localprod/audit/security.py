"""Stage 1 expanded security audit and SIGTERM/SIGKILL graceful shutdown probe."""

from __future__ import annotations

import concurrent.futures
import contextlib
import inspect
import re
import ssl
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

import httpx

from localprod.audit.smoke import (
    ClientFactory,
    _elapsed_ms,
    _find_ssl_error,
    _format_origin,
    _normalize_path,
)
from localprod.audit.transport import build_loopback_client
from localprod.docker.client import (
    CommandRunner,
    DockerError,
    _default_run_command,
    validate_compose_project_name,
)
from localprod.models import ProjectConfig, SmokeCheckItem

INTERNAL_PORTS_TO_CHECK: Final[tuple[int, ...]] = (8000, 5432, 6379, 1025)
TRUTHY_DEBUG_VALUES: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})
DEBUG_ENV_KEYS: Final[frozenset[str]] = frozenset({"DEBUG", "DJANGO_DEBUG", "FLASK_DEBUG"})
EVIL_CORS_ORIGIN: Final[str] = "https://evil.example"

ENV_ASSIGNMENT_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.MULTILINE)
DOCKER_PORT_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<cport>\d+)/(?:tcp|udp)\s*->\s*(?P<binding>\S+)$",
    re.IGNORECASE,
)

EXEC_FORM_CMD_TIP: Final[str] = (
    "In-flight requests were dropped during SIGTERM. Enable `init: true` in Docker Compose "
    'and use exec-form CMD (e.g. `CMD ["gunicorn", ...]`, not shell-form `CMD gunicorn ...`) '
    "so PID 1 forwards SIGTERM cleanly to your application workers."
)

ROOT_DEBUG_BODY_MARKERS: Final[tuple[str, ...]] = (
    "debug=true",
    "werkzeug debugger",
    "django-debug-toolbar",
    "you're seeing this error because you have <code>debug = true</code>",
)

ERROR_LEAK_SIGNATURES: Final[tuple[tuple[str, str], ...]] = (
    ("Python traceback", "traceback (most recent call last):"),
    ("Django debug page", "you're seeing this error because you have"),
    ("Django debug page", "django version:"),
    ("Django debug page", "exception value:"),
    ("Flask Werkzeug debugger", "werkzeug debugger"),
    ("Flask Werkzeug debugger", "the debugger caught an exception"),
    ("SQL stack leak", "operationalerror:"),
    ("SQL stack leak", "programmingerror:"),
    ("SQL stack leak", "integrityerror:"),
    ("SQL stack leak", "sqlalchemy.exc."),
    ("SQL stack leak", "psycopg2."),
    ("SQL stack leak", "sqlite3.operationalerror"),
    ("SQL stack leak", "syntax error at or near"),
    ("SQL stack leak", "you have an error in your sql syntax"),
)

PortChecker = Callable[..., Mapping[int, str] | Iterable[int]]
RestartFn = Callable[..., Any]


def _call_flexible(func: Callable[..., Any], *candidate_args: Any) -> Any:
    """Invoke a callback with as many positional arguments from `candidate_args` as it accepts."""
    try:
        sig = inspect.signature(func)
    except (TypeError, ValueError):
        return func(*candidate_args)

    positional_limit = 0
    has_varargs = False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_POSITIONAL:
            has_varargs = True
            break
        if param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional_limit += 1

    if has_varargs:
        return func(*candidate_args)
    return func(*candidate_args[:positional_limit])


def _is_wildcard_host_binding(binding: str) -> bool:
    """Return True when a Docker port binding exposes a port on all interfaces (`0.0.0.0`/`::`)."""
    lower = binding.strip().lower()
    return lower.startswith(("0.0.0.0:", "[::]:", ":::")) or lower in {"0.0.0.0", "::", "*"}


def _check_debug_env(
    project: ProjectConfig,
    root_resp: httpx.Response | None,
) -> SmokeCheckItem:
    """Audit `project.env_vars` and root response body for active `DEBUG=True` indicators."""
    start = time.perf_counter()
    findings: list[str] = []

    for item in project.env_vars:
        if item.is_secret or item.storage_target == ".env.secrets":
            continue
        key_upper = item.key.strip().upper()
        val_clean = (item.value or "").strip()
        if key_upper in DEBUG_ENV_KEYS and val_clean.lower() in TRUTHY_DEBUG_VALUES:
            findings.append(f"{item.key}={val_clean}")

    if root_resp is not None:
        try:
            body_json = root_resp.json()
        except ValueError:
            body_json = None
        if isinstance(body_json, dict):
            if body_json.get("debug") is True:
                findings.append("HTTPS / response reports debug=true")
            banner = body_json.get("debug_banner")
            if isinstance(banner, str) and banner.strip():
                findings.append("HTTPS / response exposes debug_banner")

        body_lower = root_resp.text[:16384].lower()
        for marker in ROOT_DEBUG_BODY_MARKERS:
            if marker in body_lower:
                if not any(marker in f.lower() for f in findings):
                    findings.append(f"HTTPS / body contains {marker!r}")
                break

    duration = _elapsed_ms(start)
    if findings:
        return SmokeCheckItem(
            id="debug_env_check",
            category="Security Audit",
            title="Production DEBUG Mode",
            status="fail",
            detail=(
                f"Debug mode appears enabled ({'; '.join(findings)}). "
                "Set DEBUG=False before deploying to production."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="debug_env_check",
        category="Security Audit",
        title="Production DEBUG Mode",
        status="pass",
        detail="DEBUG is disabled in project environment and root response shows no debug markers.",
        duration_ms=duration,
    )


def _parse_allowed_hosts_tokens(raw_value: str) -> list[str]:
    """Parse comma/space/list-formatted `ALLOWED_HOSTS` environment strings into host tokens."""
    stripped = raw_value.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1]
    tokens: list[str] = []
    for part in re.split(r"[,\s]+", stripped):
        cleaned = part.strip().strip("\"'").strip()
        if cleaned:
            tokens.append(cleaned)
    return tokens


def _check_allowed_hosts(project: ProjectConfig) -> SmokeCheckItem:
    """Flag wildcard `ALLOWED_HOSTS=*` configuration in non-secret project environment vars."""
    start = time.perf_counter()
    matched_raw: str | None = None
    for item in project.env_vars:
        if item.is_secret or item.storage_target == ".env.secrets":
            continue
        if item.key.strip().upper() == "ALLOWED_HOSTS":
            matched_raw = (item.value or "").strip()
            break

    duration = _elapsed_ms(start)
    if matched_raw is None or not matched_raw:
        return SmokeCheckItem(
            id="allowed_hosts_check",
            category="Security Audit",
            title="ALLOWED_HOSTS Restriction",
            status="pass",
            detail="No wildcard ALLOWED_HOSTS=* configured in project environment.",
            duration_ms=duration,
        )

    tokens = _parse_allowed_hosts_tokens(matched_raw)
    if "*" in tokens:
        return SmokeCheckItem(
            id="allowed_hosts_check",
            category="Security Audit",
            title="ALLOWED_HOSTS Restriction",
            status="fail",
            detail=(
                f"ALLOWED_HOSTS contains wildcard '*' ({matched_raw!r}), permitting Host header "
                f"poisoning. Restrict ALLOWED_HOSTS to [{project.domain!r}]."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="allowed_hosts_check",
        category="Security Audit",
        title="ALLOWED_HOSTS Restriction",
        status="pass",
        detail=f"ALLOWED_HOSTS is explicitly scoped ({matched_raw}).",
        duration_ms=duration,
    )


def _inspect_docker_published_ports(
    compose_project: str,
    target_ports: Sequence[int],
    runner: CommandRunner,
) -> tuple[dict[int, list[str]] | None, str | None]:
    """Query `docker ps` + `docker port` for all containers in `compose_project`."""
    valid_cp = validate_compose_project_name(compose_project)
    ps_cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--format",
        "{{.ID}}",
    ]
    try:
        ps_res = runner(ps_cmd, 15.0)
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
        return None, f"Docker CLI unavailable while checking ports: {exc}"

    if ps_res.returncode != 0:
        err_msg = (ps_res.stderr or ps_res.stdout or f"exit {ps_res.returncode}").strip()
        return None, f"Failed to list project containers: {err_msg}"

    cids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
    target_set = set(target_ports)
    exposed: dict[int, list[str]] = {}

    for cid in cids:
        try:
            port_res = runner(["docker", "port", cid], 10.0)
        except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
            return None, f"Failed to inspect published ports for {cid}: {exc}"
        if port_res.returncode != 0:
            continue
        for raw_line in port_res.stdout.splitlines():
            match = DOCKER_PORT_LINE_RE.match(raw_line.strip())
            if match is None:
                continue
            cport = int(match.group("cport"))
            binding = match.group("binding").strip()
            if cport in target_set:
                exposed.setdefault(cport, []).append(binding)

    return exposed, None


def _normalize_port_checker_result(
    raw_result: Mapping[int, str] | Iterable[int] | None,
    target_ports: Sequence[int],
) -> dict[int, list[str]]:
    """Normalize custom `port_checker` output into `{port: [binding, ...]}`."""
    if raw_result is None:
        return {}
    target_set = set(target_ports)
    normalized: dict[int, list[str]] = {}
    if isinstance(raw_result, Mapping):
        for raw_port, raw_binding in raw_result.items():
            port_int = int(raw_port)
            if port_int not in target_set:
                continue
            if isinstance(raw_binding, bool):
                if raw_binding:
                    normalized.setdefault(port_int, []).append(f"0.0.0.0:{port_int}")
            elif isinstance(raw_binding, (list, tuple, set)):
                vals = [str(item).strip() for item in raw_binding if str(item).strip()]
                if vals:
                    normalized.setdefault(port_int, []).extend(vals)
            elif raw_binding is not None and str(raw_binding).strip():
                normalized.setdefault(port_int, []).append(str(raw_binding).strip())
        return normalized

    for raw_port in raw_result:
        port_int = int(raw_port)
        if port_int in target_set:
            normalized.setdefault(port_int, []).append(f"0.0.0.0:{port_int}")
    return normalized


def _check_exposed_internal_ports(
    project: ProjectConfig,
    *,
    compose_project: str | None,
    inspect_runner: CommandRunner | None,
    port_checker: PortChecker | None,
) -> SmokeCheckItem:
    """Verify internal ports (`8000`, `5432`, `6379`, `1025`) are not published on host/0.0.0.0."""
    start = time.perf_counter()
    target_ports: list[int] = list(INTERNAL_PORTS_TO_CHECK)
    if project.app_port not in {80, 443} and project.app_port not in target_ports:
        target_ports.append(project.app_port)

    exposed: dict[int, list[str]] = {}
    if port_checker is not None:
        try:
            raw = _call_flexible(port_checker, target_ports, compose_project)
            exposed = _normalize_port_checker_result(raw, target_ports)
        except Exception as exc:  # noqa: BLE001 — report checker failures cleanly
            return SmokeCheckItem(
                id="exposed_internal_ports",
                category="Security Audit",
                title="Internal Port Isolation",
                status="warn",
                detail=f"Port exposure check errored: {exc}",
                duration_ms=_elapsed_ms(start),
            )
    elif compose_project is not None:
        runner = inspect_runner if inspect_runner is not None else _default_run_command
        inspected, err = _inspect_docker_published_ports(compose_project, target_ports, runner)
        if err is not None or inspected is None:
            return SmokeCheckItem(
                id="exposed_internal_ports",
                category="Security Audit",
                title="Internal Port Isolation",
                status="warn",
                detail=err or "Unable to inspect Docker port bindings.",
                duration_ms=_elapsed_ms(start),
            )
        exposed = inspected
    else:
        return SmokeCheckItem(
            id="exposed_internal_ports",
            category="Security Audit",
            title="Internal Port Isolation",
            status="pass",
            detail="No Compose project specified; internal Docker port check skipped.",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if not exposed:
        port_list = ", ".join(str(p) for p in target_ports)
        return SmokeCheckItem(
            id="exposed_internal_ports",
            category="Security Audit",
            title="Internal Port Isolation",
            status="pass",
            detail=(
                f"Internal ports ({port_list}) are isolated and not published on host interfaces."
            ),
            duration_ms=duration,
        )

    hard_fail_entries: list[str] = []
    warn_only_entries: list[str] = []
    for port in sorted(exposed):
        bindings = exposed[port]
        summary_entry = f"{port} ({', '.join(bindings)})"
        if (
            project.mode == "attach"
            and port == 1025
            and all(not _is_wildcard_host_binding(b) for b in bindings)
        ):
            warn_only_entries.append(summary_entry)
        else:
            hard_fail_entries.append(summary_entry)

    if hard_fail_entries:
        return SmokeCheckItem(
            id="exposed_internal_ports",
            category="Security Audit",
            title="Internal Port Isolation",
            status="fail",
            detail=(
                f"Internal service port(s) published on host interface: "
                f"{', '.join(hard_fail_entries)}. Use Compose `expose` instead of `ports`."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="exposed_internal_ports",
        category="Security Audit",
        title="Internal Port Isolation",
        status="warn",
        detail=(
            f"Loopback port publication detected for Attach Mode helper: "
            f"{', '.join(warn_only_entries)}."
        ),
        duration_ms=duration,
    )


def _check_security_headers(
    root_resp: httpx.Response | None,
    root_error: str | None,
) -> SmokeCheckItem:
    """Check HSTS, `X-Content-Type-Options: nosniff`, and `X-Frame-Options`/CSP on HTTPS `/`."""
    start = time.perf_counter()
    if root_resp is None:
        return SmokeCheckItem(
            id="security_headers",
            category="Security Audit",
            title="HTTP Security Headers",
            status="fail",
            detail=f"Unable to inspect security headers on HTTPS /: {root_error or 'no response'}.",
            duration_ms=_elapsed_ms(start),
        )

    missing: list[str] = []
    if not root_resp.headers.get("strict-transport-security", "").strip():
        missing.append("Strict-Transport-Security")
    if root_resp.headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    has_xfo = bool(root_resp.headers.get("x-frame-options", "").strip())
    has_csp = bool(root_resp.headers.get("content-security-policy", "").strip())
    if not (has_xfo or has_csp):
        missing.append("X-Frame-Options or Content-Security-Policy")

    duration = _elapsed_ms(start)
    if missing:
        return SmokeCheckItem(
            id="security_headers",
            category="Security Audit",
            title="HTTP Security Headers",
            status="warn",
            detail=f"Missing recommended header(s) on HTTPS /: {', '.join(missing)}.",
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="security_headers",
        category="Security Audit",
        title="HTTP Security Headers",
        status="pass",
        detail=(
            "HTTPS / includes Strict-Transport-Security, X-Content-Type-Options: nosniff, "
            "and clickjacking protection (X-Frame-Options/CSP)."
        ),
        duration_ms=duration,
    )


def _check_cors_policy(client: httpx.Client, https_origin: str) -> SmokeCheckItem:
    """Probe HTTPS `/` with `Origin: https://evil.example` and flag credentialed wildcards."""
    url = f"{https_origin}/"
    start = time.perf_counter()
    try:
        resp = client.get(
            url,
            headers={"Origin": EVIL_CORS_ORIGIN},
            follow_redirects=False,
        )
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="cors_policy",
            category="Security Audit",
            title="CORS Origin & Credentials Policy",
            status="warn",
            detail=f"CORS probe failed against {url}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    acao = resp.headers.get("access-control-allow-origin", "").strip()
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"

    if acao == "*" and acac:
        return SmokeCheckItem(
            id="cors_policy",
            category="Security Audit",
            title="CORS Origin & Credentials Policy",
            status="fail",
            detail=(
                "Unsafe CORS policy: Access-Control-Allow-Origin: * paired with "
                "Access-Control-Allow-Credentials: true."
            ),
            duration_ms=duration,
        )

    if acao.lower() == EVIL_CORS_ORIGIN and acac:
        return SmokeCheckItem(
            id="cors_policy",
            category="Security Audit",
            title="CORS Origin & Credentials Policy",
            status="fail",
            detail=(
                f"Unsafe CORS policy: reflected arbitrary Origin {EVIL_CORS_ORIGIN} with "
                "Access-Control-Allow-Credentials: true."
            ),
            duration_ms=duration,
        )

    if acao.lower() == EVIL_CORS_ORIGIN:
        return SmokeCheckItem(
            id="cors_policy",
            category="Security Audit",
            title="CORS Origin & Credentials Policy",
            status="warn",
            detail=(
                f"CORS reflected untrusted Origin {EVIL_CORS_ORIGIN} (without credentials); "
                "configure an explicit origin allowlist."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="cors_policy",
        category="Security Audit",
        title="CORS Origin & Credentials Policy",
        status="pass",
        detail="CORS policy rejected or ignored untrusted Origin https://evil.example.",
        duration_ms=duration,
    )


def _body_matches_sensitive_route(route: str, body: str) -> bool:
    """Return True if a `200 OK` body on `route` contains real secret/git/debug indicators."""
    sample = body[:16384]
    lower = sample.lower()
    if route == "/.env":
        if ENV_ASSIGNMENT_RE.search(sample) is not None:
            return True
        return any(
            token in lower
            for token in ("secret", "password", "database_url", "api_key", "token=", "debug=")
        )
    if route == "/.git/config":
        return any(
            token in lower
            for token in ("[core]", "[remote", "[branch", "repositoryformatversion", "bare =")
        )
    if route == "/__debug__/":
        return any(
            token in lower
            for token in (
                "djdt",
                "debug toolbar",
                "django-debug-toolbar",
                "debug_toolbar",
                "werkzeug",
                "debugger",
                "debug panel",
                "sql queries",
                "profiler",
                "debug",
            )
        )
    return False


def _check_sensitive_routes(client: httpx.Client, https_origin: str) -> SmokeCheckItem:
    """Probe `/.env`, `/.git/config`, and `/__debug__/` for `200 OK` sensitive leaks."""
    routes = ("/.env", "/.git/config", "/__debug__/")
    start = time.perf_counter()
    exposed: list[str] = []
    connection_errors: list[str] = []

    for route in routes:
        url = f"{https_origin}{route}"
        try:
            resp = client.get(url, follow_redirects=False)
        except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
            connection_errors.append(f"{route}: {exc}")
            continue
        if resp.status_code == 200 and _body_matches_sensitive_route(route, resp.text):
            exposed.append(f"{route} (HTTP 200)")

    duration = _elapsed_ms(start)
    if exposed:
        return SmokeCheckItem(
            id="sensitive_routes",
            category="Security Audit",
            title="Sensitive Route Exposure",
            status="fail",
            detail=(
                f"Sensitive route(s) exposed live data: {', '.join(exposed)}. "
                "Block dotfiles and disable debug toolbars in production."
            ),
            duration_ms=duration,
        )

    if len(connection_errors) == len(routes):
        return SmokeCheckItem(
            id="sensitive_routes",
            category="Security Audit",
            title="Sensitive Route Exposure",
            status="warn",
            detail=f"Unable to probe sensitive routes: {connection_errors[0]}",
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="sensitive_routes",
        category="Security Audit",
        title="Sensitive Route Exposure",
        status="pass",
        detail="Probed /.env, /.git/config, and /__debug__/; none exposed sensitive content.",
        duration_ms=duration,
    )


def _check_error_leak_probes(client: httpx.Client, https_origin: str) -> SmokeCheckItem:
    """Probe `/__localprod_nonexistent_404__` and `/500` for traceback, debugger, or SQL leaks."""
    probes = ("/__localprod_nonexistent_404__", "/500")
    start = time.perf_counter()
    leaks: list[str] = []
    connection_errors: list[str] = []

    for route in probes:
        url = f"{https_origin}{route}"
        try:
            resp = client.get(url, follow_redirects=False)
        except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
            connection_errors.append(f"{route}: {exc}")
            continue

        body_lower = resp.text[:32768].lower()
        for label, signature in ERROR_LEAK_SIGNATURES:
            if signature in body_lower:
                leaks.append(f"{route} ({label})")
                break

    duration = _elapsed_ms(start)
    if leaks:
        return SmokeCheckItem(
            id="error_leak_probes",
            category="Security Audit",
            title="404/500 Error & Stack Trace Leaks",
            status="fail",
            detail=(
                f"Verbose internal error details leaked on {', '.join(leaks)}. "
                "Disable debug error pages and return generic 404/500 responses."
            ),
            duration_ms=duration,
        )

    if len(connection_errors) == len(probes):
        return SmokeCheckItem(
            id="error_leak_probes",
            category="Security Audit",
            title="404/500 Error & Stack Trace Leaks",
            status="warn",
            detail=f"Unable to run 404/500 leak probes: {connection_errors[0]}",
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="error_leak_probes",
        category="Security Audit",
        title="404/500 Error & Stack Trace Leaks",
        status="pass",
        detail=(
            "Probed 404 and /500 routes; no Python tracebacks, debugger UIs, or SQL leaks found."
        ),
        duration_ms=duration,
    )


def _check_non_root_container(
    project: ProjectConfig,
    *,
    compose_project: str | None,
    inspect_runner: CommandRunner | None,
) -> SmokeCheckItem:
    """Inspect Managed Mode `app` container `Config.User` via `docker inspect`."""
    start = time.perf_counter()
    if project.mode == "attach":
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="pass",
            detail="Attach Mode runs outside a managed container; non-root check skipped.",
            duration_ms=_elapsed_ms(start),
        )

    if compose_project is None:
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="pass",
            detail="No Compose project specified; non-root container check skipped.",
            duration_ms=_elapsed_ms(start),
        )

    valid_cp = validate_compose_project_name(compose_project)
    runner = inspect_runner if inspect_runner is not None else _default_run_command
    ps_cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--filter",
        "label=com.docker.compose.service=app",
        "--format",
        "{{.ID}}",
    ]
    try:
        ps_res = runner(ps_cmd, 15.0)
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="warn",
            detail=f"Unable to query app container user: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    cids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
    if ps_res.returncode != 0 or not cids:
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="warn",
            detail=f"No running 'app' container found for Compose project {valid_cp!r}.",
            duration_ms=_elapsed_ms(start),
        )

    cid = cids[0]
    try:
        inspect_res = runner(["docker", "inspect", "--format", "{{.Config.User}}", cid], 15.0)
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="warn",
            detail=f"Failed to inspect Config.User for container {cid!r}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if inspect_res.returncode != 0:
        err_msg = (
            inspect_res.stderr or inspect_res.stdout or f"exit {inspect_res.returncode}"
        ).strip()
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="warn",
            detail=f"docker inspect Config.User failed for {cid!r}: {err_msg}",
            duration_ms=duration,
        )

    raw_user = inspect_res.stdout.strip()
    user_token = raw_user.split(":", 1)[0].strip().lower()
    if user_token in {"", "0", "root"}:
        return SmokeCheckItem(
            id="non_root_container",
            category="Security Audit",
            title="Non-Root App Container User",
            status="warn",
            detail=(
                f"App container runs as root (Config.User={raw_user or '<default root>'!r}). "
                "Add a non-root USER instruction in your Dockerfile."
            ),
            duration_ms=duration,
        )

    return SmokeCheckItem(
        id="non_root_container",
        category="Security Audit",
        title="Non-Root App Container User",
        status="pass",
        detail=f"App container runs as non-root user {raw_user!r}.",
        duration_ms=duration,
    )


def _check_static_cache_and_compression(
    client: httpx.Client,
    https_origin: str,
    static_path: str,
) -> SmokeCheckItem:
    """Request `static_path` with `Accept-Encoding: gzip, br` and check caching + compression."""
    url = f"{https_origin}{static_path}"
    start = time.perf_counter()
    try:
        resp = client.get(
            url,
            headers={"Accept-Encoding": "gzip, br"},
            follow_redirects=False,
        )
    except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
        return SmokeCheckItem(
            id="static_cache_and_compression",
            category="Static & Media",
            title=f"Static Compression & Cache-Control ({static_path})",
            status="warn",
            detail=f"Failed to fetch {url}: {exc}",
            duration_ms=_elapsed_ms(start),
        )

    duration = _elapsed_ms(start)
    if resp.status_code != 200:
        return SmokeCheckItem(
            id="static_cache_and_compression",
            category="Static & Media",
            title=f"Static Compression & Cache-Control ({static_path})",
            status="warn",
            detail=(
                f"GET {static_path} returned HTTP {resp.status_code}; "
                "unable to verify Cache-Control and gzip/br compression."
            ),
            duration_ms=duration,
        )

    cache_control = resp.headers.get("cache-control", "").strip()
    content_encoding = resp.headers.get("content-encoding", "").strip().lower()
    has_cache = bool(cache_control)
    has_compression = any(enc in content_encoding for enc in ("gzip", "br", "zstd"))

    if has_cache and has_compression:
        return SmokeCheckItem(
            id="static_cache_and_compression",
            category="Static & Media",
            title=f"Static Compression & Cache-Control ({static_path})",
            status="pass",
            detail=(
                f"HTTP 200 OK with Cache-Control ({cache_control}) "
                f"and Content-Encoding ({content_encoding})."
            ),
            duration_ms=duration,
        )

    missing: list[str] = []
    if not has_cache:
        missing.append("Cache-Control")
    if not has_compression:
        missing.append("Content-Encoding (gzip/br)")

    return SmokeCheckItem(
        id="static_cache_and_compression",
        category="Static & Media",
        title=f"Static Compression & Cache-Control ({static_path})",
        status="warn",
        detail=f"HTTP 200 OK on {static_path}, missing {', '.join(missing)}.",
        duration_ms=duration,
    )


def run_security_audit(
    project: ProjectConfig,
    *,
    http_port: int = 80,
    https_port: int = 443,
    ca_cert_path: Path | str | None = None,
    compose_project: str | None = None,
    client_factory: ClientFactory | None = None,
    inspect_runner: CommandRunner | None = None,
    port_checker: PortChecker | None = None,
    static_path: str = "/static/app.txt",
    timeout_s: float = 10.0,
) -> list[SmokeCheckItem]:
    """Run the expanded Stage 1 security audit against `project` with zero host mutations."""
    domain = project.domain.strip().lower()
    norm_static_path = _normalize_path(static_path, default="/static/app.txt")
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
    root_resp: httpx.Response | None = None
    root_error: str | None = None

    with factory() as client:
        try:
            root_resp = client.get(f"{https_origin}/", follow_redirects=False)
        except (ssl.SSLError, httpx.HTTPError, OSError) as exc:
            ssl_err = _find_ssl_error(exc)
            root_error = str(ssl_err) if ssl_err is not None else str(exc)

        checks: list[SmokeCheckItem] = [
            _check_debug_env(project, root_resp),
            _check_allowed_hosts(project),
            _check_exposed_internal_ports(
                project,
                compose_project=compose_project,
                inspect_runner=inspect_runner,
                port_checker=port_checker,
            ),
            _check_security_headers(root_resp, root_error),
            _check_cors_policy(client, https_origin),
            _check_sensitive_routes(client, https_origin),
            _check_error_leak_probes(client, https_origin),
            _check_non_root_container(
                project,
                compose_project=compose_project,
                inspect_runner=inspect_runner,
            ),
            _check_static_cache_and_compression(client, https_origin, norm_static_path),
        ]

    return checks


def _restart_app_container_direct(
    compose_project: str,
    signal_name: str,
    grace_period_s: int,
    runner: CommandRunner,
) -> None:
    """Restart the `app` container via Docker Engine CLI using `SIGTERM` or `SIGKILL`."""
    valid_cp = validate_compose_project_name(compose_project)
    ps_cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--filter",
        "label=com.docker.compose.service=app",
        "--format",
        "{{.ID}}",
    ]
    ps_res = runner(ps_cmd, 15.0)
    cids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
    if ps_res.returncode != 0 or not cids:
        detail = (ps_res.stderr or ps_res.stdout or "no running app container").strip()
        raise DockerError(
            f"Unable to find running 'app' container for {valid_cp!r}: {detail}",
            cmd=ps_cmd,
            returncode=ps_res.returncode,
        )
    cid = cids[0]

    if signal_name == "SIGTERM":
        restart_cmd = ["docker", "restart", "--time", str(grace_period_s), cid]
        res = runner(restart_cmd, float(grace_period_s) + 30.0)
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
            raise DockerError(
                f"docker restart failed for {cid!r}: {detail}",
                cmd=restart_cmd,
                returncode=res.returncode,
            )
        return

    kill_cmd = ["docker", "kill", "--signal=SIGKILL", cid]
    kill_res = runner(kill_cmd, 15.0)
    if kill_res.returncode != 0:
        detail = (kill_res.stderr or kill_res.stdout or f"exit {kill_res.returncode}").strip()
        raise DockerError(
            f"docker kill SIGKILL failed for {cid!r}: {detail}",
            cmd=kill_cmd,
            returncode=kill_res.returncode,
        )

    start_cmd = ["docker", "start", cid]
    start_res = runner(start_cmd, 30.0)
    if start_res.returncode != 0:
        detail = (start_res.stderr or start_res.stdout or f"exit {start_res.returncode}").strip()
        raise DockerError(
            f"docker start after SIGKILL failed for {cid!r}: {detail}",
            cmd=start_cmd,
            returncode=start_res.returncode,
        )


def run_shutdown_probe(
    project: ProjectConfig,
    *,
    signal: str = "SIGTERM",
    https_port: int = 443,
    ca_cert_path: Path | str | None = None,
    compose_project: str | None = None,
    concurrency: int = 4,
    request_delay_ms: int = 400,
    grace_period_s: int = 10,
    client_factory: ClientFactory | None = None,
    restart_fn: RestartFn | None = None,
    command_runner: CommandRunner | None = None,
    timeout_s: float | None = None,
) -> dict[str, Any]:
    """Run concurrent `/slow` requests while triggering a mid-flight `SIGTERM` or `SIGKILL`."""
    normalized_signal = str(signal).strip().upper()
    if normalized_signal not in {"SIGTERM", "SIGKILL"}:
        raise ValueError(f"Unsupported signal {signal!r}; expected 'SIGTERM' or 'SIGKILL'.")
    if (
        isinstance(concurrency, bool)
        or not isinstance(concurrency, int)
        or not (1 <= concurrency <= 32)
    ):
        raise ValueError(f"Invalid concurrency {concurrency!r}; expected integer 1..32.")
    if (
        isinstance(request_delay_ms, bool)
        or not isinstance(request_delay_ms, int)
        or not (0 <= request_delay_ms <= 5000)
    ):
        raise ValueError(
            f"Invalid request_delay_ms {request_delay_ms!r}; expected integer 0..5000."
        )
    if (
        isinstance(grace_period_s, bool)
        or not isinstance(grace_period_s, int)
        or not (1 <= grace_period_s <= 120)
    ):
        raise ValueError(
            f"Invalid grace_period_s {grace_period_s!r}; expected integer 1..120."
        )
    if project.mode == "attach" and restart_fn is None:
        raise ValueError("Shutdown probe is only supported in Managed Mode.")
    if restart_fn is None and not compose_project:
        raise ValueError("Either compose_project or restart_fn must be provided.")

    domain = project.domain.strip().lower()
    https_origin = _format_origin("https", domain, https_port)
    slow_url = f"{https_origin}/slow?ms={request_delay_ms}"
    effective_timeout = (
        float(timeout_s)
        if timeout_s is not None
        else max(10.0, float(grace_period_s) + (request_delay_ms / 1000.0) + 5.0)
    )

    def _default_factory() -> httpx.Client:
        return build_loopback_client(
            domain,
            https_port=https_port,
            ca_cert_path=ca_cert_path,
            timeout=effective_timeout,
            follow_redirects=False,
        )

    factory = client_factory if client_factory is not None else _default_factory
    active_runner = command_runner if command_runner is not None else _default_run_command

    if restart_fn is None:
        health_url = f"{https_origin}/health"
        with contextlib.suppress(Exception):
            with factory() as warmup_client:
                warmup_client.get(
                    health_url,
                    follow_redirects=False,
                    timeout=min(3.0, effective_timeout),
                )

    started_lock = threading.Lock()
    started_count = 0
    all_started = threading.Event()
    restart_error: list[str] = []

    def _send_one() -> tuple[int | None, str | None]:
        nonlocal started_count
        with started_lock:
            started_count += 1
            if started_count >= concurrency:
                all_started.set()
        try:
            with factory() as client:
                resp = client.get(slow_url, follow_redirects=False)
            return resp.status_code, None
        except Exception as exc:  # noqa: BLE001 — expected under SIGKILL/connection drop
            return None, str(exc)

    def _run_restart() -> None:
        try:
            if restart_fn is not None:
                _call_flexible(restart_fn, normalized_signal, grace_period_s)
            elif compose_project is not None:
                _restart_app_container_direct(
                    compose_project,
                    normalized_signal,
                    grace_period_s,
                    active_runner,
                )
        except Exception as exc:  # noqa: BLE001 — record restart error without crashing probe
            restart_error.append(str(exc))

    if request_delay_ms > 0:
        if restart_fn is None:
            trigger_delay_s = min(0.35, (request_delay_ms / 1000.0) * 0.35)
        else:
            trigger_delay_s = min(0.15, (request_delay_ms / 1000.0) * 0.25)
    else:
        trigger_delay_s = 0.0

    start_perf = time.perf_counter()
    restart_thread = threading.Thread(
        target=_run_restart,
        name=f"localprod-shutdown-probe-{normalized_signal.lower()}",
        daemon=True,
    )

    results: list[tuple[int | None, str | None]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(_send_one) for _ in range(concurrency)]
        all_started.wait(timeout=2.0)
        if trigger_delay_s > 0:
            time.sleep(trigger_delay_s)
        restart_thread.start()

        for future in concurrent.futures.as_completed(futures):
            try:
                results.append(future.result())
            except Exception as exc:  # noqa: BLE001 — capture unexpected worker error cleanly
                results.append((None, str(exc)))

    restart_thread.join(timeout=float(grace_period_s) + 35.0)
    duration_ms = _elapsed_ms(start_perf)

    completed_200 = sum(1 for code, _ in results if code == 200)
    dropped_or_error = concurrency - completed_200
    restart_err_msg = restart_error[0] if restart_error else None
    drained_cleanly = dropped_or_error == 0 and restart_err_msg is None

    if restart_err_msg is not None:
        summary = (
            f"{normalized_signal} probe completed {completed_200}/{concurrency} requests "
            f"({dropped_or_error} dropped/errored) in {duration_ms:.1f}ms; "
            f"restart error: {restart_err_msg}"
        )
    elif drained_cleanly:
        summary = (
            f"{normalized_signal} probe drained cleanly: {completed_200}/{concurrency} in-flight "
            f"requests returned HTTP 200 (0 dropped) in {duration_ms:.1f}ms."
        )
    elif normalized_signal == "SIGKILL":
        summary = (
            f"SIGKILL probe completed {completed_200}/{concurrency} requests with "
            f"{dropped_or_error} dropped/errored in {duration_ms:.1f}ms "
            "(expected abrupt termination)."
        )
    else:
        summary = (
            f"SIGTERM probe dropped {dropped_or_error}/{concurrency} in-flight requests "
            f"({completed_200} returned HTTP 200) in {duration_ms:.1f}ms."
        )

    tip = EXEC_FORM_CMD_TIP if (normalized_signal == "SIGTERM" and dropped_or_error > 0) else ""

    return {
        "signal": normalized_signal,
        "total_requests": concurrency,
        "completed_200": completed_200,
        "dropped_or_error": dropped_or_error,
        "duration_ms": duration_ms,
        "drained_cleanly": drained_cleanly,
        "grace_period_s": grace_period_s,
        "summary": summary,
        "exec_form_cmd_tip": tip,
    }


__all__ = [
    "EXEC_FORM_CMD_TIP",
    "INTERNAL_PORTS_TO_CHECK",
    "PortChecker",
    "RestartFn",
    "run_security_audit",
    "run_shutdown_probe",
]
