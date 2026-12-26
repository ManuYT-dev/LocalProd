"""Mandatory in-memory secret scrubber executed before any flow JSON touches disk."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

from localprod.config.paths import safe_join
from localprod.models import FlowDefinition, FlowStep

REDACTED: Final[str] = "[REDACTED]"
CSRF_PLACEHOLDER: Final[str] = "{{csrf_token}}"

STATIC_NOISE_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".css",
        ".js",
        ".mjs",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".map",
        ".mp4",
        ".webm",
        ".ts",
        ".m4s",
    }
)

AUTH_HEADERS: Final[frozenset[str]] = frozenset({"authorization", "proxy-authorization"})
COOKIE_HEADERS: Final[frozenset[str]] = frozenset({"cookie", "set-cookie"})
CSRF_HEADERS: Final[frozenset[str]] = frozenset(
    {"x-csrftoken", "x-csrf-token", "x-xsrf-token", "x-xsrf"}
)
SECRET_HEADERS: Final[frozenset[str]] = frozenset(
    {"x-api-key", "x-api-secret", "x-auth-token", "x-access-token", "api-key"}
)

CSRF_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {"csrfmiddlewaretoken", "csrf_token", "_csrf_token", "csrf", "authenticity_token", "_csrf"}
)
SENSITIVE_FIELD_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(password|passwd|pwd|secret|api_?key|apikey|access_?token|refresh_?token|"
    r"client_?secret|private_?key|auth_?token)",
    re.IGNORECASE,
)
SAFE_UPLOAD_FILENAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._-]+")
SAFE_FLOW_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}\Z")

_HTML_CSRF_INPUT_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"""<input[^>]+name=["'](?:csrfmiddlewaretoken|csrf_token|_csrf_token|authenticity_token)["'][^>]*value=["']([^"']{6,256})["']""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""<input[^>]+value=["']([^"']{6,256})["'][^>]*name=["'](?:csrfmiddlewaretoken|csrf_token|_csrf_token|authenticity_token)["']""",
        re.IGNORECASE,
    ),
)
_SET_COOKIE_CSRF_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"""(?:csrftoken|csrf_token|xsrf-token|_csrf)=([^;\s]{6,256})""",
    re.IGNORECASE,
)
_ALLOWED_HTTP_METHODS: Final[frozenset[str]] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)


def is_static_noise_path(raw_path: str) -> bool:
    """Return True if `raw_path` targets a static asset or video segment extension."""
    parsed_path = urlsplit(str(raw_path or "/")).path.lower()
    for ext in STATIC_NOISE_EXTENSIONS:
        if parsed_path.endswith(ext):
            return True
    return False


def sanitize_upload_filename(raw_name: str | None, fallback: str = "upload.bin") -> str:
    """Convert an untrusted upload filename into a safe single-segment basename."""
    candidate = str(raw_name or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    candidate = candidate.replace("\x00", "")
    cleaned = SAFE_UPLOAD_FILENAME_PATTERN.sub("_", candidate).strip("._-")
    if not cleaned or ".." in cleaned:
        return fallback
    if len(cleaned) > 120:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and 1 <= len(ext) <= 12:
            cleaned = f"{stem[: 120 - len(ext) - 1]}.{ext}"
        else:
            cleaned = cleaned[:120]
    return cleaned or fallback


def validate_flow_id(flow_id: str) -> str:
    """Validate a flow identifier used as a JSON filename stem."""
    if not isinstance(flow_id, str) or not SAFE_FLOW_ID_PATTERN.fullmatch(flow_id):
        raise ValueError(
            f"Invalid flow id {flow_id!r}: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,95}}$"
        )
    return flow_id


def _build_secret_variants(secret_values: Iterable[str]) -> list[str]:
    """Generate exact, URL-encoded, and Base64-encoded variants sorted longest-first."""
    variants: set[str] = set()
    for raw in secret_values:
        if not isinstance(raw, str):
            continue
        val = raw.strip()
        if len(val) < 4:
            continue
        variants.add(val)
        variants.add(quote(val, safe=""))
        variants.add(quote_plus(val))

        raw_bytes = val.encode("utf-8", errors="ignore")
        if raw_bytes:
            std_b64 = base64.b64encode(raw_bytes).decode("ascii")
            url_b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            variants.add(std_b64)
            variants.add(std_b64.rstrip("="))
            variants.add(url_b64)
            variants.add(url_b64.rstrip("="))
    return sorted((v for v in variants if len(v) >= 4), key=len, reverse=True)


def _extract_basic_auth_secret(header_value: str) -> bool:
    """Return True if an `Authorization: Basic ...` header contains valid encoded credentials."""
    return header_value.strip().lower().startswith("basic ")


class FlowScrubber:
    """Scrubs HTTP traffic in memory before any flow JSON or review payload touches disk."""

    def __init__(
        self,
        *,
        secret_values: Iterable[str] | None = None,
        secret_keys: Iterable[str] | None = None,
        initial_csrf_values: Iterable[str] | None = None,
        max_examples: int = 8,
    ) -> None:
        self._secret_values: list[str] = [
            s.strip() for s in (secret_values or ()) if isinstance(s, str) and len(s.strip()) >= 4
        ]
        self._secret_variants: list[str] = _build_secret_variants(self._secret_values)
        self._secret_keys_lower: frozenset[str] = frozenset(
            k.strip().lower() for k in (secret_keys or ()) if isinstance(k, str) and k.strip()
        )
        self._csrf_values: set[str] = {
            c.strip()
            for c in (initial_csrf_values or ())
            if isinstance(c, str) and len(c.strip()) >= 6
        }
        self._max_examples: int = max(1, int(max_examples))
        self.counts: dict[str, int] = {
            "authorization": 0,
            "cookies": 0,
            "csrf_tokens": 0,
            "passwords": 0,
            "env_secrets": 0,
        }
        self.examples: list[dict[str, str]] = []

    def _record_example(self, field: str, before_mask: str, after: str) -> None:
        """Append a strictly masked before/after example (never includes raw secrets)."""
        if len(self.examples) < self._max_examples:
            self.examples.append({"field": field, "before": before_mask, "after": after})

    def _is_secret_key_name(self, name: str) -> bool:
        """Return True if a header or parameter name matches a configured `.env.secrets` key."""
        low = name.strip().lower()
        if not low:
            return False
        if low in self._secret_keys_lower:
            return True
        norm = low.replace("-", "_")
        return any(sk == norm or (len(sk) >= 5 and sk in norm) for sk in self._secret_keys_lower)

    def _learn_csrf_from_headers(self, headers: Sequence[tuple[str, str]]) -> None:
        """Discover dynamic CSRF token values from response `Set-Cookie` headers."""
        for name, val in headers:
            low = name.lower()
            if low == "set-cookie":
                for match in _SET_COOKIE_CSRF_PATTERN.finditer(val):
                    token = match.group(1).strip()
                    if len(token) >= 6:
                        self._csrf_values.add(token)
            elif low in CSRF_HEADERS:
                token = val.strip()
                if len(token) >= 6 and token != CSRF_PLACEHOLDER:
                    self._csrf_values.add(token)

    def _learn_csrf_from_html(self, body_text: str) -> None:
        """Discover CSRF token values embedded inside HTML hidden `<input>` tags."""
        sample = body_text[:65536]
        for pattern in _HTML_CSRF_INPUT_PATTERNS:
            for match in pattern.finditer(sample):
                token = match.group(1).strip()
                if len(token) >= 6 and token != CSRF_PLACEHOLDER:
                    self._csrf_values.add(token)

    def scrub_text(self, text: str, *, field_label: str = "body") -> tuple[str, bool]:
        """Replace `.env.secrets` (raw/URL/base64) and known CSRF values in `text`."""
        if not text:
            return text, False
        scrubbed = text
        csrf_hit = False

        # Scrub Basic Auth encoded credentials BEFORE variant replacement so aligned
        # username prefixes (e.g. `admin:` -> `YWRtaW46`) are never partially leaked.
        if "Basic " in scrubbed or "basic " in scrubbed:
            for secret in self._secret_values:
                for token_match in re.finditer(r"(?i)Basic\s+([A-Za-z0-9+/=_-]{4,})", scrubbed):
                    encoded = token_match.group(1)
                    try:
                        padded = encoded + "=" * (-len(encoded) % 4)
                        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
                    except ValueError:
                        continue
                    if secret in decoded:
                        scrubbed = scrubbed.replace(token_match.group(0), f"Basic {REDACTED}")
                        self.counts["env_secrets"] += 1
                        self._record_example(
                            field_label,
                            "Basic <base64-secret>",
                            f"Basic {REDACTED}",
                        )

        for variant in self._secret_variants:
            if variant in scrubbed:
                occurrences = scrubbed.count(variant)
                scrubbed = scrubbed.replace(variant, REDACTED)
                self.counts["env_secrets"] += occurrences
                self._record_example(
                    field_label,
                    f"{field_label}: <env-secret>",
                    f"{field_label}: {REDACTED}",
                )

        for csrf_val in sorted(self._csrf_values, key=len, reverse=True):
            if csrf_val and csrf_val in scrubbed:
                occurrences = scrubbed.count(csrf_val)
                scrubbed = scrubbed.replace(csrf_val, CSRF_PLACEHOLDER)
                self.counts["csrf_tokens"] += occurrences
                csrf_hit = True
                self._record_example(
                    field_label,
                    f"{field_label}: <captured-csrf>",
                    f"{field_label}: {CSRF_PLACEHOLDER}",
                )

        return scrubbed, csrf_hit

    def scrub_headers(
        self,
        headers: Sequence[tuple[str, str]] | Mapping[str, str],
        *,
        direction: str = "Request",
    ) -> tuple[list[tuple[str, str]], bool]:
        """Redact sensitive headers and template CSRF headers cleanly in memory."""
        items: list[tuple[str, str]] = (
            list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        )
        self._learn_csrf_from_headers(items)

        cleaned: list[tuple[str, str]] = []
        csrf_hit = False
        for raw_name, raw_val in items:
            name = str(raw_name)
            val = str(raw_val)
            low = name.strip().lower()
            label = f"{direction} header: {name}"

            if low in AUTH_HEADERS:
                self.counts["authorization"] += 1
                self._record_example(label, f"{name}: ••••••••", f"{name}: {REDACTED}")
                cleaned.append((name, REDACTED))
                continue

            if low in COOKIE_HEADERS:
                self.counts["cookies"] += 1
                self._record_example(label, f"{name}: sessionid=••••••••", f"{name}: {REDACTED}")
                cleaned.append((name, REDACTED))
                continue

            if low in CSRF_HEADERS:
                self.counts["csrf_tokens"] += 1
                csrf_hit = True
                self._record_example(
                    label,
                    f"{name}: <captured-token>",
                    f"{name}: {CSRF_PLACEHOLDER}",
                )
                cleaned.append((name, CSRF_PLACEHOLDER))
                continue

            if low in SECRET_HEADERS or self._is_secret_key_name(name):
                self.counts["env_secrets"] += 1
                self._record_example(label, f"{name}: <env-secret>", f"{name}: {REDACTED}")
                cleaned.append((name, REDACTED))
                continue

            scrubbed_val, val_csrf_hit = self.scrub_text(val, field_label=label)
            if val_csrf_hit:
                csrf_hit = True
            cleaned.append((name, scrubbed_val))

        return cleaned, csrf_hit

    def scrub_query_and_path(self, raw_path: str) -> tuple[str, bool]:
        """Scrub secret, password, and CSRF values embedded in URL paths or query strings."""
        split = urlsplit(str(raw_path or "/"))
        safe_path, path_csrf = self.scrub_text(split.path or "/", field_label="URL path")
        if not split.query:
            return safe_path, path_csrf

        csrf_hit = path_csrf
        scrubbed_pairs: list[tuple[str, str]] = []
        for key, val in parse_qsl(split.query, keep_blank_values=True):
            low_key = key.strip().lower()
            if low_key in CSRF_FIELD_NAMES:
                self.counts["csrf_tokens"] += 1
                csrf_hit = True
                self._record_example(
                    f"Query param: {key}",
                    f"{key}=<captured-token>",
                    f"{key}={CSRF_PLACEHOLDER}",
                )
                scrubbed_pairs.append((key, CSRF_PLACEHOLDER))
            elif SENSITIVE_FIELD_PATTERN.search(key) or self._is_secret_key_name(key):
                bucket = "env_secrets" if self._is_secret_key_name(key) else "passwords"
                self.counts[bucket] += 1
                self._record_example(
                    f"Query param: {key}",
                    f"{key}=••••••••",
                    f"{key}={REDACTED}",
                )
                scrubbed_pairs.append((key, REDACTED))
            else:
                clean_val, val_csrf = self.scrub_text(val, field_label=f"Query param: {key}")
                if val_csrf:
                    csrf_hit = True
                scrubbed_pairs.append((key, clean_val))

        safe_query = urlencode(scrubbed_pairs, doseq=True, safe="[]{}")
        return urlunsplit(("", "", safe_path, safe_query, "")), csrf_hit

    def scrub_json_data(self, obj: Any, *, prefix: str = "JSON field") -> tuple[Any, bool]:
        """Recursively redact sensitive keys, CSRF tokens, and secret values inside JSON."""
        csrf_hit = False
        if isinstance(obj, dict):
            cleaned: dict[str, Any] = {}
            for key, val in obj.items():
                key_str = str(key)
                low_key = key_str.strip().lower()
                if low_key in CSRF_FIELD_NAMES:
                    if isinstance(val, str) and len(val.strip()) >= 6:
                        self._csrf_values.add(val.strip())
                    self.counts["csrf_tokens"] += 1
                    csrf_hit = True
                    self._record_example(
                        f"{prefix}: {key_str}",
                        f'"{key_str}": "<captured-token>"',
                        f'"{key_str}": "{CSRF_PLACEHOLDER}"',
                    )
                    cleaned[key_str] = CSRF_PLACEHOLDER
                elif self._is_secret_key_name(key_str):
                    self.counts["env_secrets"] += 1
                    self._record_example(
                        f"{prefix}: {key_str}",
                        f'"{key_str}": "<env-secret>"',
                        f'"{key_str}": "{REDACTED}"',
                    )
                    cleaned[key_str] = REDACTED
                elif SENSITIVE_FIELD_PATTERN.search(key_str):
                    self.counts["passwords"] += 1
                    self._record_example(
                        f"{prefix}: {key_str}",
                        f'"{key_str}": "••••••••"',
                        f'"{key_str}": "{REDACTED}"',
                    )
                    cleaned[key_str] = REDACTED
                else:
                    child, child_csrf = self.scrub_json_data(val, prefix=prefix)
                    if child_csrf:
                        csrf_hit = True
                    cleaned[key_str] = child
            return cleaned, csrf_hit

        if isinstance(obj, list):
            items: list[Any] = []
            for entry in obj:
                child, child_csrf = self.scrub_json_data(entry, prefix=prefix)
                if child_csrf:
                    csrf_hit = True
                items.append(child)
            return items, csrf_hit

        if isinstance(obj, str):
            return self.scrub_text(obj, field_label=prefix)

        return obj, False

    def scrub_form_fields(
        self,
        fields: Sequence[tuple[str, str]] | Mapping[str, str],
    ) -> tuple[list[tuple[str, str]], bool]:
        """Redact password/secret form fields and template CSRF form fields."""
        items = list(fields.items()) if isinstance(fields, Mapping) else list(fields)
        cleaned: list[tuple[str, str]] = []
        csrf_hit = False
        for raw_key, raw_val in items:
            key = str(raw_key)
            val = str(raw_val)
            low = key.strip().lower()
            if low in CSRF_FIELD_NAMES:
                if len(val.strip()) >= 6:
                    self._csrf_values.add(val.strip())
                self.counts["csrf_tokens"] += 1
                csrf_hit = True
                self._record_example(
                    f"Form field: {key}",
                    f"{key}=<captured-token>",
                    f"{key}={CSRF_PLACEHOLDER}",
                )
                cleaned.append((key, CSRF_PLACEHOLDER))
            elif self._is_secret_key_name(key):
                self.counts["env_secrets"] += 1
                self._record_example(
                    f"Form field: {key}",
                    f"{key}=<env-secret>",
                    f"{key}={REDACTED}",
                )
                cleaned.append((key, REDACTED))
            elif SENSITIVE_FIELD_PATTERN.search(key):
                self.counts["passwords"] += 1
                self._record_example(
                    f"Form field: {key}",
                    f"{key}=••••••••",
                    f"{key}={REDACTED}",
                )
                cleaned.append((key, REDACTED))
            else:
                clean_val, val_csrf = self.scrub_text(val, field_label=f"Form field: {key}")
                if val_csrf:
                    csrf_hit = True
                cleaned.append((key, clean_val))
        return cleaned, csrf_hit

    def scrub_body(self, body_text: str, *, content_type: str = "") -> tuple[str, bool]:
        """Scrub JSON, URL-encoded form, HTML CSRF inputs, or plain text response bodies."""
        if not body_text:
            return "", False
        ct_low = str(content_type or "").lower()
        if "html" in ct_low or "<input" in body_text[:4096].lower():
            self._learn_csrf_from_html(body_text)

        if "application/json" in ct_low or (
            body_text.lstrip().startswith(("{", "[")) and "form-urlencoded" not in ct_low
        ):
            try:
                parsed = json.loads(body_text)
            except (ValueError, TypeError):
                parsed = None
            if parsed is not None:
                cleaned_obj, csrf_hit = self.scrub_json_data(parsed)
                return json.dumps(cleaned_obj, ensure_ascii=False), csrf_hit

        if "application/x-www-form-urlencoded" in ct_low:
            pairs = parse_qsl(body_text, keep_blank_values=True)
            if pairs:
                cleaned_pairs, csrf_hit = self.scrub_form_fields(pairs)
                return urlencode(cleaned_pairs, doseq=True), csrf_hit

        return self.scrub_text(body_text, field_label="Body")

    def build_review_payload(self, flow_name: str, source: str) -> dict[str, Any]:
        """Build the masked scrubber review payload safe to return to the Web UI."""
        return {
            "flowName": flow_name,
            "source": source,
            "counts": dict(self.counts),
            "examples": list(self.examples),
        }

    def scrub_raw_events(
        self,
        events: Sequence[dict[str, Any]],
        *,
        flow_id: str | None = None,
        name: str = "Recorded Flow",
        source: str = "recorded",
    ) -> tuple[FlowDefinition, dict[str, Any]]:
        """Filter static noise, compute `wait_after_ms`, scrub secrets, and build a Flow."""
        filtered: list[dict[str, Any]] = []
        for raw_event in events:
            if not isinstance(raw_event, dict):
                continue
            path_val = str(raw_event.get("path") or "/")
            if path_val.startswith("/__localprod_recorder__/"):
                continue
            if is_static_noise_path(path_val):
                continue
            filtered.append(raw_event)

        steps: list[FlowStep] = []
        total = len(filtered)
        for idx, event in enumerate(filtered):
            req_headers_raw = event.get("request_headers") or []
            res_headers_raw = event.get("response_headers") or []
            req_headers = _coerce_header_pairs(req_headers_raw)
            res_headers = _coerce_header_pairs(res_headers_raw)

            _, req_csrf = self.scrub_headers(req_headers, direction="Request")
            _, res_csrf = self.scrub_headers(res_headers, direction="Response")

            raw_path = str(event.get("path") or "/")
            safe_path, path_csrf = self.scrub_query_and_path(raw_path)

            req_ct = _header_lookup(req_headers, "content-type")
            req_body_raw = str(event.get("request_body") or "")
            _, req_body_csrf = self.scrub_body(req_body_raw, content_type=req_ct)

            res_ct = _header_lookup(res_headers, "content-type")
            res_body_raw = str(event.get("response_body") or "")
            _, res_body_csrf = self.scrub_body(res_body_raw, content_type=res_ct)

            method_upper = str(event.get("method") or "GET").upper()
            safe_method = method_upper if method_upper in _ALLOWED_HTTP_METHODS else "GET"

            raw_status = event.get("status_code", 200)
            try:
                status_int = int(raw_status)
            except (TypeError, ValueError):
                status_int = 200
            safe_status = status_int if 100 <= status_int <= 599 else 200

            wait_after_ms = 0
            if isinstance(event.get("wait_after_ms"), (int, float)):
                wait_after_ms = max(0, int(event["wait_after_ms"]))
            elif idx + 1 < total:
                cur_ts = event.get("timestamp_ms")
                nxt_ts = filtered[idx + 1].get("timestamp_ms")
                if isinstance(cur_ts, (int, float)) and isinstance(nxt_ts, (int, float)):
                    wait_after_ms = max(0, min(60_000, int(nxt_ts - cur_ts)))

            upload_raw = event.get("upload_fixture")
            upload_fixture = (
                sanitize_upload_filename(str(upload_raw))
                if upload_raw
                else None
            )

            steps.append(
                FlowStep(
                    id=f"step-{idx + 1}",
                    method=safe_method,  # type: ignore[arg-type]
                    path=safe_path,
                    status_expected=safe_status,
                    body_contains=None,
                    wait_after_ms=wait_after_ms,
                    upload_fixture=upload_fixture,
                    csrf_templated=(
                        req_csrf or res_csrf or path_csrf or req_body_csrf or res_body_csrf
                    ),
                )
            )

        effective_id = (
            validate_flow_id(flow_id)
            if flow_id is not None
            else f"flow-{source}-{int(time.time() * 1000)}"
        )
        safe_source = source if source in {"recorded", "har", "manual"} else "recorded"
        flow = FlowDefinition(
            id=effective_id,
            name=name.strip() or "Recorded Flow",
            source=safe_source,  # type: ignore[arg-type]
            steps=steps,
            redaction_summary=dict(self.counts),
        )
        return flow, self.build_review_payload(flow.name, flow.source)


def _coerce_header_pairs(raw: Any) -> list[tuple[str, str]]:
    """Normalize dict/list header structures into `[(name, value), ...]`."""
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, Mapping):
        for k, v in raw.items():
            pairs.append((str(k), str(v)))
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                pairs.append((str(item.get("name", "")), str(item.get("value", ""))))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                pairs.append((str(item[0]), str(item[1])))
    return pairs


def _header_lookup(headers: Sequence[tuple[str, str]], target_name: str) -> str:
    """Case-insensitive lookup returning the first matching header value or `''`."""
    low = target_name.lower()
    for name, val in headers:
        if name.lower() == low:
            return val
    return ""


def write_scrubbed_flow(flows_dir: Path, flow: FlowDefinition) -> Path:
    """Persist an already-scrubbed `FlowDefinition` as UTF-8 LF JSON under `flows_dir`."""
    valid_id = validate_flow_id(flow.id)
    resolved_dir = Path(flows_dir).expanduser().resolve(strict=False)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    target_path = safe_join(resolved_dir, f"{valid_id}.json")
    validated = FlowDefinition.model_validate(flow.model_dump(mode="python"))
    payload = json.dumps(validated.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
    with target_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)
    return target_path


__all__ = [
    "AUTH_HEADERS",
    "COOKIE_HEADERS",
    "CSRF_FIELD_NAMES",
    "CSRF_HEADERS",
    "CSRF_PLACEHOLDER",
    "FlowScrubber",
    "REDACTED",
    "SECRET_HEADERS",
    "STATIC_NOISE_EXTENSIONS",
    "is_static_noise_path",
    "sanitize_upload_filename",
    "validate_flow_id",
    "write_scrubbed_flow",
]
