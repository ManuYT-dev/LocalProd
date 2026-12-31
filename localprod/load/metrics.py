"""Latency percentiles, worker-starvation heuristics, and pre-disk failure scrubbing."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final

from localprod.models import LoadFailureSample
from localprod.recorder.scrubber import CSRF_PLACEHOLDER, REDACTED, FlowScrubber

_MAX_SNIPPET_LEN: Final[int] = 500
_INLINE_AUTH_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(authorization|proxy-authorization)\s*:\s*([^\r\n;,]+)"
)
_INLINE_COOKIE_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(cookie|set-cookie)\s*:\s*([^\r\n]+)"
)
_INLINE_CSRF_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(x-csrftoken|x-csrf-token|x-xsrf-token|x-xsrf)\s*:\s*([^\r\n;,]+)"
)
_INLINE_SECRET_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(x-api-key|x-api-secret|x-auth-token|x-access-token|api-key)\s*:\s*([^\r\n;,]+)"
)
_INLINE_SENSITIVE_KV_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api_?key|apikey|access_?token|"
    r"refresh_?token|client_?secret|private_?key|auth_?token)\s*([=:])\s*([^\s&;,\"'\}]+)"
)


def percentile(values: Sequence[float], pct: float) -> float:
    """Compute a linear-interpolated percentile in `[0, 100]` rounded to 2 decimals."""
    if not values:
        return 0.0
    clamped = max(0.0, min(100.0, float(pct)))
    ordered = sorted(float(v) for v in values)
    count = len(ordered)
    if count == 1:
        return round(ordered[0], 2)

    rank = (clamped / 100.0) * (count - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return round(ordered[low], 2)
    frac = rank - low
    return round(ordered[low] + (ordered[high] - ordered[low]) * frac, 2)


def detect_worker_starvation(
    *,
    p50_ms: float,
    p95_ms: float,
    gateway_502_504_pct: float,
    cpu_pct: float,
    cpu_cap_pct: float | None,
    ram_mb: float,
    ram_cap_mb: float | None,
) -> bool:
    """Return True when tail latency or 502/504 spikes occur with ample CPU and RAM headroom."""
    latency_or_gateway = (p50_ms > 0.0 and (p95_ms / p50_ms) >= 5.0) or (
        gateway_502_504_pct > 1.0
    )
    if not latency_or_gateway:
        return False

    cpu_limit = (
        0.40 * cpu_cap_pct if (cpu_cap_pct is not None and cpu_cap_pct > 0.0) else 40.0
    )
    cpu_ok = cpu_pct < cpu_limit
    ram_ok = (
        ram_mb < 0.80 * ram_cap_mb if (ram_cap_mb is not None and ram_cap_mb > 0.0) else True
    )
    return bool(cpu_ok and ram_ok)


def compute_rss_leak_slope(
    samples: Sequence[tuple[float, float]],
    *,
    warmup_s: float = 5.0,
    ram_cap_mb: float | None = None,
    slope_threshold_mb_per_min: float = 5.0,
    min_r_squared: float = 0.70,
    min_points: int = 4,
) -> dict[str, Any]:
    """Fit post-warmup OLS linear regression to `(elapsed_s, ram_mb)` RSS samples."""
    min_elapsed = max(0.0, float(warmup_s))
    filtered: list[tuple[float, float]] = []
    for raw_t, raw_ram in samples:
        t_val = float(raw_t)
        ram_val = float(raw_ram)
        if not (math.isfinite(t_val) and math.isfinite(ram_val)):
            continue
        if t_val < min_elapsed or ram_val <= 0.0:
            continue
        filtered.append((t_val, ram_val))

    count = len(filtered)
    if count < 2:
        return {
            "sample_count": count,
            "rss_slope_mb_per_min": 0.0,
            "rss_r_squared": 0.0,
            "rss_eta_oom_s": None,
            "memory_leak_suspected": False,
        }

    mean_x = sum(x for x, _ in filtered) / count
    mean_y = sum(y for _, y in filtered) / count
    var_x = sum((x - mean_x) ** 2 for x, _ in filtered)
    if var_x <= 0.0:
        return {
            "sample_count": count,
            "rss_slope_mb_per_min": 0.0,
            "rss_r_squared": 0.0,
            "rss_eta_oom_s": None,
            "memory_leak_suspected": False,
        }

    cov_xy = sum((x - mean_x) * (y - mean_y) for x, y in filtered)
    var_y = sum((y - mean_y) ** 2 for _, y in filtered)
    slope_s = cov_xy / var_x
    slope_mb_per_min = round(slope_s * 60.0, 2)
    if slope_mb_per_min == 0.0:
        slope_mb_per_min = 0.0

    if var_y <= 0.0:
        r_squared = 0.0
    else:
        raw_r2 = (cov_xy * cov_xy) / (var_x * var_y)
        r_squared = round(max(0.0, min(1.0, raw_r2)), 4)
        if r_squared == 0.0:
            r_squared = 0.0

    eta_oom_s: float | None = None
    if slope_s > (0.01 / 60.0) and ram_cap_mb is not None and float(ram_cap_mb) > 0.0:
        cap = float(ram_cap_mb)
        current_ram = filtered[-1][1]
        if current_ram >= cap:
            eta_oom_s = 0.0
        else:
            eta_oom_s = round((cap - current_ram) / slope_s, 1)

    memory_leak_suspected = bool(
        count >= int(min_points)
        and slope_mb_per_min >= float(slope_threshold_mb_per_min)
        and r_squared >= float(min_r_squared)
    )
    return {
        "sample_count": count,
        "rss_slope_mb_per_min": slope_mb_per_min,
        "rss_r_squared": r_squared,
        "rss_eta_oom_s": eta_oom_s,
        "memory_leak_suspected": memory_leak_suspected,
    }


def _scrub_inline_sensitive(text: str, scrubber: FlowScrubber) -> str:
    """Apply `FlowScrubber` plus inline header/key-value redaction in memory."""
    if not text:
        return ""
    scrubbed, _ = scrubber.scrub_body(text)
    scrubbed, _ = scrubber.scrub_text(scrubbed, field_label="Failure snippet")
    scrubbed = _INLINE_AUTH_HEADER_RE.sub(rf"\1: {REDACTED}", scrubbed)
    scrubbed = _INLINE_COOKIE_HEADER_RE.sub(rf"\1: {REDACTED}", scrubbed)
    scrubbed = _INLINE_CSRF_HEADER_RE.sub(rf"\1: {CSRF_PLACEHOLDER}", scrubbed)
    scrubbed = _INLINE_SECRET_HEADER_RE.sub(rf"\1: {REDACTED}", scrubbed)
    scrubbed = _INLINE_SENSITIVE_KV_RE.sub(rf"\1\2{REDACTED}", scrubbed)
    return scrubbed


def build_scrubbed_failure_sample(
    *,
    sample_id: str,
    method: str,
    path: str,
    status_code: int,
    latency_ms: float,
    error: str,
    raw_snippet: str,
    scrubber: FlowScrubber,
    timestamp: str | None = None,
) -> LoadFailureSample:
    """Scrub path, error, and response snippet in memory before constructing a sample model."""
    safe_path, _ = scrubber.scrub_query_and_path(path or "/")
    safe_error = _scrub_inline_sensitive(error or "", scrubber)[:200]
    safe_snippet = _scrub_inline_sensitive((raw_snippet or "")[:1024], scrubber)[:_MAX_SNIPPET_LEN]

    valid_status = int(status_code)
    if not (100 <= valid_status <= 599):
        valid_status = 504 if "timeout" in safe_error.lower() else 502

    iso_ts = timestamp or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    clean_method = (method or "GET").strip().upper() or "GET"

    return LoadFailureSample(
        id=sample_id,
        timestamp=iso_ts,
        method=clean_method,
        path=safe_path or "/",
        status_code=valid_status,
        latency_ms=max(0.0, round(float(latency_ms), 2)),
        error=safe_error,
        redacted_snippet=safe_snippet,
    )


def _summarize_group(
    samples: Sequence[Mapping[str, Any]],
    *,
    elapsed_s: float,
) -> dict[str, Any]:
    """Summarize latency percentiles, RPS, error rate, and 502/504 ratio for one sample group."""
    total = len(samples)
    if total == 0:
        return {
            "total_requests": 0,
            "error_count": 0,
            "gateway_502_504_count": 0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "rps": 0.0,
            "error_rate_pct": 0.0,
            "gateway_502_504_pct": 0.0,
        }

    latencies: list[float] = []
    error_count = 0
    gateway_count = 0
    for item in samples:
        latencies.append(max(0.0, float(item.get("latency_ms", 0.0))))
        if not bool(item.get("ok", True)):
            error_count += 1
        code = int(item.get("status_code", 0) or 0)
        if bool(item.get("is_gateway_502_504", False)) or code in (502, 504):
            gateway_count += 1

    safe_elapsed = max(float(elapsed_s), 0.001)
    return {
        "total_requests": total,
        "error_count": error_count,
        "gateway_502_504_count": gateway_count,
        "p50_ms": percentile(latencies, 50.0),
        "p95_ms": percentile(latencies, 95.0),
        "p99_ms": percentile(latencies, 99.0),
        "rps": round(total / safe_elapsed, 2),
        "error_rate_pct": round((error_count / total) * 100.0, 2),
        "gateway_502_504_pct": round((gateway_count / total) * 100.0, 2),
    }


def summarize_samples(
    samples: Sequence[Mapping[str, Any]],
    *,
    elapsed_s: float,
) -> dict[str, Any]:
    """Compute overall and per-persona load test statistics from raw sample dicts."""
    overall = _summarize_group(samples, elapsed_s=elapsed_s)
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for item in samples:
        persona_key = str(item.get("persona_id") or "default")
        grouped.setdefault(persona_key, []).append(item)

    per_persona = {
        persona_id: _summarize_group(group_samples, elapsed_s=elapsed_s)
        for persona_id, group_samples in grouped.items()
    }
    overall["per_persona"] = per_persona
    return overall


__all__ = [
    "build_scrubbed_failure_sample",
    "compute_rss_leak_slope",
    "detect_worker_starvation",
    "percentile",
    "summarize_samples",
]
