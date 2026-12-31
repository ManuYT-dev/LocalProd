"""In-memory, allowlisted, pre-scrubbed debug `.zip` support bundle builder."""

from __future__ import annotations

import io
import json
import os
import re
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

import yaml

from localprod import __version__
from localprod.config.caddy import render_caddyfile
from localprod.config.compose import render_compose_yaml
from localprod.config.paths import safe_join, validate_slug
from localprod.config.store import MASKED_SECRET_PLACEHOLDER
from localprod.docker.client import DockerError, DockerManager
from localprod.models import EnvVarItem, ProjectConfig, RunHistoryEntry
from localprod.recorder.scrubber import CSRF_PLACEHOLDER, REDACTED, FlowScrubber

USER_HOME_PLACEHOLDER: Final[str] = "<USER_HOME>"
SAFE_LOG_SERVICE_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")

EXCLUDED_BUNDLE_PATTERNS: Final[tuple[str, ...]] = (
    ".env.secrets",
    "session.token",
    "auth.token",
    "recordings/files/*",
    "*.dump",
    "*.media.tar",
)

# Header redaction patterns for unstructured logs, YAML, JSON, and text blobs.
_AUTH_HEADER_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)((?:["']?(?:proxy-)?authorization["']?)\s*[:=]\s*)(?:["']([^"'\r\n]+)["']|([^\r\n;,}"']+))"""
)
_COOKIE_HEADER_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)((?:["']?(?:set-)?cookie["']?)\s*[:=]\s*)(?:["']([^"'\r\n]+)["']|([^\r\n}"']+))"""
)
_CSRF_HEADER_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)((?:["']?(?:x-csrf-?token|x-xsrf-?token|x-xsrf|csrfmiddlewaretoken)["']?)\s*[:=]\s*)(?:["']([^"'\r\n]+)["']|([^\s\r\n;,&'"}\]]+))"""
)
_SENSITIVE_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)((?:["']?(?:password|passwd|pwd|client_?secret|private_?key|api_?key|apikey|access_?token|refresh_?token|auth_?token|session_?token|secret_?key|x-localprod-token|x-localprod-csrf|x-api-key|x-api-secret|x-auth-token|secret)["']?)\s*[:=]\s*)(?:["']([^"'\r\n]+)["']|([^\s\r\n;,&'"}\]]+))"""
)
_SAFE_LITERAL_VALUES: Final[frozenset[str]] = frozenset(
    {
        REDACTED.lower(),
        CSRF_PLACEHOLDER.lower(),
        "null",
        "none",
        "true",
        "false",
        "",
    }
)


@dataclass
class SupportBundleResult:
    """In-memory debug support `.zip` archive metadata and bytes."""

    zip_bytes: bytes
    filename: str
    entries: list[str] = field(default_factory=list)
    redaction_counts: dict[str, int] = field(default_factory=dict)


def _utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 (`Z`)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _collect_home_variants(extra_home_dirs: Iterable[str | Path] = ()) -> list[str]:
    """Collect native, POSIX, JSON-escaped, and URL-encoded host home-dir variants."""
    raw_candidates: list[str] = []
    for source in (
        Path.home(),
        Path.home().resolve(strict=False),
        os.environ.get("USERPROFILE", ""),
        os.environ.get("HOME", ""),
        *extra_home_dirs,
    ):
        text = str(source or "").strip().rstrip("\\/")
        if not text:
            continue
        # Reject root-only paths such as "/" or "C:" so normal slashes are not destroyed.
        if text in {"/", "\\"} or re.fullmatch(r"[A-Za-z]:", text):
            continue
        raw_candidates.append(text)

    variants: set[str] = set()
    for base in raw_candidates:
        posix = base.replace("\\", "/")
        native = (
            base.replace("/", "\\")
            if ("\\" in base or re.match(r"^[A-Za-z]:", base))
            else base
        )
        json_escaped = native.replace("\\", "\\\\")

        for item in (base, posix, native, json_escaped):
            if len(item) >= 3:
                variants.add(item)

        for enc_src in (base, posix, native):
            encoded = quote(enc_src, safe="")
            if len(encoded) >= 3:
                variants.add(encoded)
                variants.add(encoded.lower())

    return sorted(variants, key=len, reverse=True)


def redact_home_paths(
    text: str,
    *,
    extra_home_dirs: Iterable[str | Path] = (),
) -> tuple[str, int]:
    """Replace all host user-home directory variants with `<USER_HOME>`."""
    if not text:
        return text, 0
    variants = _collect_home_variants(extra_home_dirs)
    if not variants:
        return text, 0
    pattern = re.compile("|".join(re.escape(v) for v in variants), re.IGNORECASE)
    return pattern.subn(USER_HOME_PLACEHOLDER, text)


def _is_already_redacted(raw_val: str) -> bool:
    """Return True if a matched header/kv value is empty, boolean/null, or already masked."""
    stripped = raw_val.strip().strip('"').strip("'")
    if stripped.lower() in _SAFE_LITERAL_VALUES:
        return True
    if stripped == MASKED_SECRET_PLACEHOLDER or set(stripped) == {"•"}:
        return True
    return False


def _mask_kv_match(
    match: re.Match[str],
    replacement_token: str,
    counter_key: str,
    counts: dict[str, int],
) -> str:
    prefix = match.group(1)
    quoted_val = match.group(2)
    bare_val = match.group(3)
    raw_val = quoted_val if quoted_val is not None else (bare_val or "")
    if _is_already_redacted(raw_val):
        return match.group(0)
    counts[counter_key] = counts.get(counter_key, 0) + 1
    if quoted_val is not None:
        quote_char = '"' if f'"{quoted_val}"' in match.group(0) else "'"
        return f"{prefix}{quote_char}{replacement_token}{quote_char}"
    return f"{prefix}{replacement_token}"


def _scrub_bundle_text(
    text: str,
    *,
    scrubber: FlowScrubber,
    home_pattern: re.Pattern[str] | None,
    extra_counts: dict[str, int],
    field_label: str,
) -> str:
    """Apply secret, header/cookie/CSRF/kv, and home-directory redaction strictly in memory."""
    if not text:
        return text

    # 1. Exact, URL-encoded, Base64, Basic-Auth, and discovered CSRF secret scrubbing.
    cleaned, _ = scrubber.scrub_text(text, field_label=field_label)

    # 2. Structured/unstructured header and sensitive key-value scrubbing.
    cleaned = _AUTH_HEADER_KV_RE.sub(
        lambda m: _mask_kv_match(m, REDACTED, "authorization", extra_counts),
        cleaned,
    )
    cleaned = _COOKIE_HEADER_KV_RE.sub(
        lambda m: _mask_kv_match(m, REDACTED, "cookies", extra_counts),
        cleaned,
    )
    cleaned = _CSRF_HEADER_KV_RE.sub(
        lambda m: _mask_kv_match(m, CSRF_PLACEHOLDER, "csrf_tokens", extra_counts),
        cleaned,
    )
    cleaned = _SENSITIVE_KV_RE.sub(
        lambda m: _mask_kv_match(m, REDACTED, "passwords", extra_counts),
        cleaned,
    )

    # 3. Host home directory redaction across native/POSIX/JSON-escaped/URL-encoded variants.
    if home_pattern is not None:
        cleaned, n_home = home_pattern.subn(USER_HOME_PLACEHOLDER, cleaned)
        if n_home:
            extra_counts["home_paths"] = extra_counts.get("home_paths", 0) + n_home

    return cleaned


def _scrub_json_value(
    obj: Any,
    *,
    scrubber: FlowScrubber,
    home_pattern: re.Pattern[str] | None,
    extra_counts: dict[str, int],
    field_label: str,
) -> Any:
    """Recursively scrub JSON-compatible structures without ever breaking JSON syntax."""
    if isinstance(obj, dict):
        cleaned_dict: dict[str, Any] = {}
        for raw_key, raw_val in obj.items():
            key_str = str(raw_key)
            low_key = key_str.strip().lower()
            if low_key in {"authorization", "proxy-authorization"}:
                extra_counts["authorization"] = extra_counts.get("authorization", 0) + 1
                cleaned_dict[key_str] = REDACTED
            elif low_key in {"cookie", "set-cookie"}:
                extra_counts["cookies"] = extra_counts.get("cookies", 0) + 1
                cleaned_dict[key_str] = REDACTED
            else:
                cleaned_dict[key_str] = _scrub_json_value(
                    raw_val,
                    scrubber=scrubber,
                    home_pattern=home_pattern,
                    extra_counts=extra_counts,
                    field_label=f"{field_label}.{key_str}",
                )
        return cleaned_dict
    if isinstance(obj, list):
        return [
            _scrub_json_value(
                item,
                scrubber=scrubber,
                home_pattern=home_pattern,
                extra_counts=extra_counts,
                field_label=field_label,
            )
            for item in obj
        ]
    if isinstance(obj, str):
        return _scrub_bundle_text(
            obj,
            scrubber=scrubber,
            home_pattern=home_pattern,
            extra_counts=extra_counts,
            field_label=field_label,
        )
    return obj


def _mask_project_config(project: ProjectConfig) -> ProjectConfig:
    """Return a copy of `project` with all secret env var values strictly masked."""
    masked_env: list[EnvVarItem] = []
    for item in project.env_vars:
        if item.is_secret or item.storage_target == ".env.secrets":
            masked_env.append(
                EnvVarItem(
                    key=item.key,
                    value=None,
                    is_secret=True,
                    masked_value=MASKED_SECRET_PLACEHOLDER,
                    storage_target=".env.secrets",
                )
            )
        else:
            masked_env.append(item.model_copy(deep=True))
    return project.model_copy(update={"env_vars": masked_env})


def _sanitize_log_service_name(raw_name: str) -> str:
    """Validate and normalize a log service identifier for `logs/<service>.log`."""
    candidate = str(raw_name or "").strip().lower()
    if not SAFE_LOG_SERVICE_RE.fullmatch(candidate) or ".." in candidate:
        raise ValueError(f"Unsafe log service name for support bundle: {raw_name!r}")
    return candidate


def _normalize_json_payload(payload: Any) -> Any:
    """Convert Pydantic models (`RunHistoryEntry`, etc.) or plain objects to JSON-safe data."""
    if isinstance(payload, RunHistoryEntry):
        return payload.model_dump(mode="json")
    if hasattr(payload, "model_dump"):
        return payload.model_dump(mode="json")
    return payload


def _read_runtime_file(runtime_dir: Path | None, filename: str) -> str | None:
    """Safely read an allowlisted runtime config file if it exists as a regular file."""
    if runtime_dir is None:
        return None
    if filename not in {"Caddyfile", "docker-compose.yml"}:
        return None
    try:
        candidate = safe_join(runtime_dir, filename)
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    return None


def _find_latest_flamegraph_svg(config_dir: Path | None) -> str | None:
    """Read the newest `.svg` file strictly inside `<config_dir>/history/artifacts/`."""
    if config_dir is None:
        return None
    try:
        artifacts_dir = safe_join(config_dir, "history", "artifacts")
        if not artifacts_dir.is_dir():
            return None
        svg_files = [
            p
            for p in artifacts_dir.iterdir()
            if p.is_file() and p.suffix.lower() == ".svg"
        ]
        if not svg_files:
            return None
        newest = max(svg_files, key=lambda p: p.stat().st_mtime)
        return newest.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def _collect_docker_logs(
    docker_manager: DockerManager,
    project: ProjectConfig,
    *,
    runtime_dir: Path | None,
    tail: int = 200,
) -> dict[str, str]:
    """Fetch bounded log tails per known service, failing gracefully when stopped/offline."""
    services: list[str] = ["proxy"]
    if project.mode == "managed":
        services.append("app")
    for profile in project.profiles:
        low = str(profile).strip().lower()
        if low == "postgres":
            services.append("db")
        elif low in {"redis", "worker", "mailpit", "toxiproxy"}:
            services.append(low)

    collected: dict[str, str] = {}
    try:
        compose_project = docker_manager.resolve_compose_project(project.slug)
    except (DockerError, ValueError, OSError):
        return collected

    seen: set[str] = set()
    for svc in services:
        if svc in seen:
            continue
        seen.add(svc)
        try:
            lines = docker_manager.get_logs(
                compose_project,
                svc,
                tail=tail,
                runtime_dir=runtime_dir,
            )
        except (DockerError, ValueError, OSError):
            continue
        if lines:
            collected[svc] = "\n".join(lines) + "\n"
    return collected


def build_support_bundle(
    project: ProjectConfig,
    *,
    secret_values: Sequence[str] = (),
    secret_keys: Sequence[str] = (),
    extra_secret_values: Sequence[str] = (),
    extra_home_dirs: Iterable[str | Path] = (),
    config_dir: Path | None = None,
    runtime_dir: Path | None = None,
    logs_by_service: Mapping[str, str | Sequence[str]] | None = None,
    docker_manager: DockerManager | None = None,
    log_tail: int = 200,
    stage1_audit: Any | None = None,
    stage2_load_summary: Any | None = None,
    flamegraph_svg: str | None = None,
) -> SupportBundleResult:
    """Build an allowlisted, pre-scrubbed debug support `.zip` entirely in memory."""
    valid_slug = validate_slug(project.slug)
    masked_project = _mask_project_config(project)
    resolved_runtime_dir = runtime_dir
    if resolved_runtime_dir is None and config_dir is not None:
        try:
            resolved_runtime_dir = safe_join(config_dir, "runtime")
        except ValueError:
            resolved_runtime_dir = None

    combined_secrets: list[str] = [
        str(val) for val in (*secret_values, *extra_secret_values) if isinstance(val, str) and val
    ]
    scrubber = FlowScrubber(
        secret_values=combined_secrets,
        secret_keys=list(secret_keys),
        max_examples=1,
    )
    home_variants = _collect_home_variants(extra_home_dirs)
    home_pattern = (
        re.compile("|".join(re.escape(v) for v in home_variants), re.IGNORECASE)
        if home_variants
        else None
    )
    extra_counts: dict[str, int] = {
        "authorization": 0,
        "cookies": 0,
        "csrf_tokens": 0,
        "passwords": 0,
        "home_paths": 0,
    }

    staged_members: list[tuple[str, str]] = []

    # 1. config/project.yaml (strictly masked & safe_dump)
    project_yaml_raw = yaml.safe_dump(
        masked_project.model_dump(mode="json"),
        sort_keys=False,
        allow_unicode=True,
    )
    project_yaml_clean = _scrub_bundle_text(
        project_yaml_raw.replace("\r\n", "\n"),
        scrubber=scrubber,
        home_pattern=home_pattern,
        extra_counts=extra_counts,
        field_label="config/project.yaml",
    )
    staged_members.append(("config/project.yaml", project_yaml_clean))

    # 2. config/Caddyfile
    caddy_raw = _read_runtime_file(resolved_runtime_dir, "Caddyfile")
    if caddy_raw is None:
        try:
            caddy_raw = render_caddyfile(masked_project)
        except ValueError:
            caddy_raw = "# Caddyfile could not be rendered for this project configuration.\n"
    caddy_clean = _scrub_bundle_text(
        caddy_raw.replace("\r\n", "\n"),
        scrubber=scrubber,
        home_pattern=home_pattern,
        extra_counts=extra_counts,
        field_label="config/Caddyfile",
    )
    staged_members.append(("config/Caddyfile", caddy_clean))

    # 3. config/docker-compose.yml
    compose_raw = _read_runtime_file(resolved_runtime_dir, "docker-compose.yml")
    if compose_raw is None:
        try:
            compose_raw = render_compose_yaml(masked_project)
        except ValueError:
            compose_raw = "# docker-compose.yml could not be rendered for this configuration.\n"
    compose_clean = _scrub_bundle_text(
        compose_raw.replace("\r\n", "\n"),
        scrubber=scrubber,
        home_pattern=home_pattern,
        extra_counts=extra_counts,
        field_label="config/docker-compose.yml",
    )
    staged_members.append(("config/docker-compose.yml", compose_clean))

    # 4. logs/<service>.log (allowlisted service identifiers only)
    effective_logs: dict[str, str] = {}
    if logs_by_service is not None:
        for raw_svc, content in logs_by_service.items():
            svc_name = _sanitize_log_service_name(raw_svc)
            if isinstance(content, str):
                effective_logs[svc_name] = content
            else:
                effective_logs[svc_name] = "\n".join(str(line) for line in content)
    elif docker_manager is not None:
        effective_logs = _collect_docker_logs(
            docker_manager,
            masked_project,
            runtime_dir=resolved_runtime_dir,
            tail=log_tail,
        )

    for svc_name in sorted(effective_logs):
        raw_log = effective_logs[svc_name].replace("\r\n", "\n")
        clean_log = _scrub_bundle_text(
            raw_log,
            scrubber=scrubber,
            home_pattern=home_pattern,
            extra_counts=extra_counts,
            field_label=f"logs/{svc_name}.log",
        )
        staged_members.append((f"logs/{svc_name}.log", clean_log))

    # 5. diagnostics/stage1_audit.json (if present)
    if stage1_audit is not None:
        norm_audit = _normalize_json_payload(stage1_audit)
        scrubbed_obj, _ = scrubber.scrub_json_data(norm_audit, prefix="stage1_audit")
        scrubbed_obj = _scrub_json_value(
            scrubbed_obj,
            scrubber=scrubber,
            home_pattern=home_pattern,
            extra_counts=extra_counts,
            field_label="diagnostics/stage1_audit.json",
        )
        audit_text = json.dumps(scrubbed_obj, indent=2, ensure_ascii=False) + "\n"
        staged_members.append(("diagnostics/stage1_audit.json", audit_text))

    # 6. diagnostics/stage2_load_summary.json (if present)
    if stage2_load_summary is not None:
        norm_load = _normalize_json_payload(stage2_load_summary)
        scrubbed_obj, _ = scrubber.scrub_json_data(norm_load, prefix="stage2_load_summary")
        scrubbed_obj = _scrub_json_value(
            scrubbed_obj,
            scrubber=scrubber,
            home_pattern=home_pattern,
            extra_counts=extra_counts,
            field_label="diagnostics/stage2_load_summary.json",
        )
        load_text = json.dumps(scrubbed_obj, indent=2, ensure_ascii=False) + "\n"
        staged_members.append(("diagnostics/stage2_load_summary.json", load_text))

    # 7. diagnostics/spark_flamegraph.svg (if present)
    svg_raw = flamegraph_svg if flamegraph_svg else _find_latest_flamegraph_svg(config_dir)
    if svg_raw:
        svg_clean = _scrub_bundle_text(
            svg_raw.replace("\r\n", "\n"),
            scrubber=scrubber,
            home_pattern=home_pattern,
            extra_counts=extra_counts,
            field_label="diagnostics/spark_flamegraph.svg",
        )
        staged_members.append(("diagnostics/spark_flamegraph.svg", svg_clean))

    # Aggregate redaction counts across FlowScrubber + header/kv/home redactors.
    redaction_counts: dict[str, int] = {
        "authorization": scrubber.counts["authorization"] + extra_counts["authorization"],
        "cookies": scrubber.counts["cookies"] + extra_counts["cookies"],
        "csrf_tokens": scrubber.counts["csrf_tokens"] + extra_counts["csrf_tokens"],
        "passwords": scrubber.counts["passwords"] + extra_counts["passwords"],
        "env_secrets": scrubber.counts["env_secrets"],
        "home_paths": extra_counts["home_paths"],
    }

    included_entries = ["manifest.json", *[member_name for member_name, _ in staged_members]]
    manifest = {
        "schema_version": "1",
        "project_slug": valid_slug,
        "mode": masked_project.mode,
        "framework": masked_project.framework,
        "domain": masked_project.domain,
        "generated_at": _utc_now_iso(),
        "localprod_version": __version__,
        "included_entries": included_entries,
        "excluded_patterns": list(EXCLUDED_BUNDLE_PATTERNS),
        "redaction_counts": redaction_counts,
    }
    manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    # Scrub any accidental secret/home-path echo in metadata without mangling
    # numeric redaction_counts keys such as "authorization": 2.
    manifest_clean, _ = scrubber.scrub_text(manifest_text, field_label="manifest.json")
    if home_pattern is not None:
        manifest_clean = home_pattern.sub(USER_HOME_PLACEHOLDER, manifest_clean)

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_clean.encode("utf-8"))
        for member_name, member_content in staged_members:
            zf.writestr(member_name, member_content.encode("utf-8"))

    return SupportBundleResult(
        zip_bytes=buffer.getvalue(),
        filename=f"localprod-support-{valid_slug}.zip",
        entries=included_entries,
        redaction_counts=redaction_counts,
    )


__all__ = [
    "EXCLUDED_BUNDLE_PATTERNS",
    "SupportBundleResult",
    "USER_HOME_PLACEHOLDER",
    "build_support_bundle",
    "redact_home_paths",
]
