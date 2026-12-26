"""Flow step assertion evaluation, placeholder templating, and CSV account fixtures."""

from __future__ import annotations

import csv
import io
import re
import uuid
from collections.abc import Mapping
from typing import Final

from localprod.models import FlowStep, LocalProdModel

_PLACEHOLDER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\{\{(random_email|uuid|csrf_token|csv\.([A-Za-z0-9_.-]+))\}\}"
)


class AssertionResult(LocalProdModel):
    """Evaluation outcome for a single `FlowStep` status and body assertion."""

    passed: bool
    status_ok: bool
    body_ok: bool
    expected_status: int
    actual_status: int
    body_contains: str | None = None
    detail: str


def evaluate_step_assertion(
    step: FlowStep,
    status_code: int,
    body_text: str = "",
) -> AssertionResult:
    """Evaluate expected HTTP status and optional `body_contains` substring assertion."""
    actual = int(status_code)
    expected = int(step.status_expected)
    status_ok = actual == expected

    expected_body = step.body_contains if step.body_contains else None
    body_ok = True if expected_body is None else expected_body in (body_text or "")
    passed = status_ok and body_ok

    if passed:
        if expected_body is not None:
            detail = f"Status {actual} matched and body contained {expected_body!r}."
        else:
            detail = f"Status {actual} matched expected {expected}."
    else:
        reasons: list[str] = []
        if not status_ok:
            reasons.append(f"expected status {expected}, got {actual}")
        if not body_ok:
            reasons.append(f"response body missing {expected_body!r}")
        detail = "; ".join(reasons)

    return AssertionResult(
        passed=passed,
        status_ok=status_ok,
        body_ok=body_ok,
        expected_status=expected,
        actual_status=actual,
        body_contains=expected_body,
        detail=detail,
    )


def expand_placeholders(
    template: str,
    *,
    csrf_token: str = "",
    csv_row: Mapping[str, str] | None = None,
    random_email: str | None = None,
    uuid_value: str | None = None,
) -> str:
    """Expand `{{random_email}}`, `{{uuid}}`, `{{csrf_token}}`, and `{{csv.<col>}}` once."""
    if not template or "{{" not in template:
        return template

    generated_uuid: str | None = uuid_value
    generated_email: str | None = random_email

    def _replace(match: re.Match[str]) -> str:
        nonlocal generated_uuid, generated_email
        token = match.group(1)
        csv_col = match.group(2)

        if token == "csrf_token":
            return csrf_token

        if token == "uuid":
            if generated_uuid is None:
                generated_uuid = str(uuid.uuid4())
            return generated_uuid

        if token == "random_email":
            if generated_email is None:
                generated_email = f"user-{uuid.uuid4().hex[:8]}@localprod.test"
            return generated_email

        if csv_col is not None and csv_row is not None and csv_col in csv_row:
            return str(csv_row[csv_col])

        return match.group(0)

    return _PLACEHOLDER_PATTERN.sub(_replace, template)


def parse_csv_accounts(raw_csv: str) -> list[dict[str, str]]:
    """Parse CSV account fixture rows cleanly via `csv.DictReader`."""
    cleaned_input = (raw_csv or "").lstrip("\ufeff")
    if not cleaned_input.strip():
        return []

    reader = csv.DictReader(io.StringIO(cleaned_input))
    if not reader.fieldnames:
        return []

    rows: list[dict[str, str]] = []
    for raw_row in reader:
        normalized: dict[str, str] = {}
        for key, value in raw_row.items():
            if key is None:
                continue
            col_name = key.strip()
            if not col_name:
                continue
            normalized[col_name] = "" if value is None else str(value).strip()
        if any(val for val in normalized.values()):
            rows.append(normalized)
    return rows


__all__ = [
    "AssertionResult",
    "evaluate_step_assertion",
    "expand_placeholders",
    "parse_csv_accounts",
]
