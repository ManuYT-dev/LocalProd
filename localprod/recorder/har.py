"""HAR archive parser feeding entries strictly through in-memory pre-disk secret scrubbing."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode, urlsplit

from localprod.models import FlowDefinition
from localprod.recorder.scrubber import FlowScrubber


def _normalize_headers(raw_headers: Any) -> list[tuple[str, str]]:
    """Convert HAR header entry objects into `[(name, value), ...]` tuples."""
    pairs: list[tuple[str, str]] = []
    if not isinstance(raw_headers, list):
        return pairs
    for item in raw_headers:
        if isinstance(item, dict) and item.get("name") is not None:
            pairs.append((str(item["name"]), str(item.get("value", ""))))
    return pairs


def _has_header(headers: list[tuple[str, str]], target_name: str) -> bool:
    """Return True if a header matching `target_name` is already present (case-insensitive)."""
    low = target_name.lower()
    return any(name.lower() == low for name, _ in headers)


def _extract_path_and_query(request_obj: dict[str, Any]) -> str:
    """Extract relative `/path?query` from a HAR request object."""
    raw_url = str(request_obj.get("url") or "/").strip() or "/"
    split = urlsplit(raw_url)
    path_part = split.path or "/"
    if not path_part.startswith("/"):
        path_part = f"/{path_part}"

    if split.query:
        return f"{path_part}?{split.query}"

    query_list = request_obj.get("queryString")
    if isinstance(query_list, list) and query_list:
        pairs: list[tuple[str, str]] = []
        for item in query_list:
            if isinstance(item, dict) and item.get("name") is not None:
                pairs.append((str(item["name"]), str(item.get("value", ""))))
        if pairs:
            return f"{path_part}?{urlencode(pairs, doseq=True)}"
    return path_part


def _extract_post_body(
    request_obj: dict[str, Any],
    req_headers: list[tuple[str, str]],
) -> str:
    """Extract request body text or form-encoded `postData.params` from a HAR request."""
    post_data = request_obj.get("postData")
    if not isinstance(post_data, dict):
        return ""

    mime_type = str(post_data.get("mimeType") or "").strip()
    raw_text = post_data.get("text")
    raw_params = post_data.get("params")

    body_text = ""
    if isinstance(raw_text, str) and raw_text:
        body_text = raw_text
    elif isinstance(raw_params, list) and raw_params:
        pairs: list[tuple[str, str]] = []
        for item in raw_params:
            if isinstance(item, dict) and item.get("name") is not None:
                pairs.append((str(item["name"]), str(item.get("value", ""))))
        if pairs:
            body_text = urlencode(pairs, doseq=True)
            if not mime_type:
                mime_type = "application/x-www-form-urlencoded"

    if mime_type and not _has_header(req_headers, "content-type"):
        req_headers.append(("Content-Type", mime_type))
    return body_text


def _extract_response_body(
    response_obj: dict[str, Any],
    res_headers: list[tuple[str, str]],
) -> str:
    """Extract response body text and preserve MIME metadata for CSRF/secret scanning."""
    content = response_obj.get("content")
    if not isinstance(content, dict):
        return ""
    mime_type = str(content.get("mimeType") or "").strip()
    if mime_type and not _has_header(res_headers, "content-type"):
        res_headers.append(("Content-Type", mime_type))
    return str(content.get("text") or "")


def parse_and_scrub_har(
    har_data: dict[str, Any],
    *,
    scrubber: FlowScrubber,
    name: str = "Imported HAR Flow",
    flow_id: str | None = None,
) -> tuple[FlowDefinition, dict[str, Any]]:
    """Parse HAR JSON and scrub all entries strictly in memory before any disk write."""
    if not isinstance(har_data, dict):
        raise ValueError("HAR payload must be a JSON object with log.entries.")

    log_obj = har_data.get("log")
    if not isinstance(log_obj, dict):
        raise ValueError("HAR payload is missing required 'log' object.")

    entries = log_obj.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("HAR payload contains no 'log.entries' to import.")

    raw_events: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req_obj = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        res_obj = entry.get("response") if isinstance(entry.get("response"), dict) else {}

        req_headers = _normalize_headers(req_obj.get("headers"))
        res_headers = _normalize_headers(res_obj.get("headers"))
        req_body = _extract_post_body(req_obj, req_headers)
        res_body = _extract_response_body(res_obj, res_headers)

        raw_time = entry.get("time")
        wait_after_ms = 0
        if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool):
            wait_after_ms = max(0, int(round(raw_time)))

        raw_events.append(
            {
                "method": str(req_obj.get("method") or "GET").upper(),
                "path": _extract_path_and_query(req_obj),
                "status_code": res_obj.get("status", 200),
                "request_headers": req_headers,
                "response_headers": res_headers,
                "request_body": req_body,
                "response_body": res_body,
                "wait_after_ms": wait_after_ms,
            }
        )

    if not raw_events:
        raise ValueError("HAR payload contains no valid entry objects.")

    clean_name, _ = scrubber.scrub_text(str(name or "Imported HAR Flow"), field_label="Flow name")
    # `scrub_raw_events` keeps `body_contains=None` so secret response snippets never persist.
    flow, review = scrubber.scrub_raw_events(
        raw_events,
        flow_id=flow_id,
        name=clean_name,
        source="har",
    )
    if not flow.steps:
        raise ValueError("All HAR entries were filtered out as static noise or recorder traffic.")
    return flow, review


__all__ = ["parse_and_scrub_har"]
