"""Offline HTML, Markdown, JSON, and JUnit XML report exporters."""

from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any, Literal

from localprod.history.store import compare_runs
from localprod.models import RunHistoryEntry, SmokeCheckItem


def _format_delta(delta: float | None) -> str:
    """Format a numeric diff value with explicit leading sign."""
    if delta is None:
        return "—"
    if delta == 0:
        return "0"
    return f"+{delta:g}" if delta > 0 else f"{delta:g}"


def _format_cell(val: Any) -> str:
    """Format an optional scalar metric cell."""
    return "—" if val is None else str(val)


def export_report(
    slug: str,
    run_a: RunHistoryEntry | None,
    run_b: RunHistoryEntry | None,
    fmt: Literal["html", "markdown", "json"],
) -> dict[str, str]:
    """Render an offline-safe, XSS-escaped comparison report payload."""
    normalized = fmt if fmt in {"html", "markdown", "json"} else "json"
    safe_slug = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in slug) or "project"
    run_id = run_a.id if run_a is not None else "snapshot"
    safe_run_id = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in run_id) or "run"
    ext = "md" if normalized == "markdown" else normalized
    filename = f"localprod-{safe_slug}-{safe_run_id}.{ext}"
    exported_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    diff_rows = compare_runs(run_a, run_b)

    if normalized == "json":
        payload = {
            "project_slug": slug,
            "exported_at": exported_at,
            "run_a": run_a.model_dump(mode="json") if run_a is not None else None,
            "run_b": run_b.model_dump(mode="json") if run_b is not None else None,
            "diff": diff_rows,
        }
        return {
            "slug": slug,
            "run_id": run_id,
            "format": "json",
            "filename": filename,
            "mime_type": "application/json",
            "content": json.dumps(payload, indent=2) + "\n",
        }

    if normalized == "markdown":
        lines = [
            "# LocalProd Run Comparison Report",
            "",
            f"- **Project:** `{safe_slug}`",
            f"- **Exported:** `{exported_at}`",
            f"- **Run A:** {run_a.label if run_a is not None else '—'}",
            f"- **Run B:** {run_b.label if run_b is not None else '—'}",
            "",
            "| Metric | Run A | Run B | Delta (B - A) |",
            "| :--- | ---: | ---: | ---: |",
        ]
        for row in diff_rows:
            lines.append(
                f"| `{row['label']}` | {_format_cell(row['val_a'])} | "
                f"{_format_cell(row['val_b'])} | {_format_delta(row['delta'])} |"
            )
        return {
            "slug": slug,
            "run_id": run_id,
            "format": "markdown",
            "filename": filename,
            "mime_type": "text/markdown;charset=utf-8",
            "content": "\n".join(lines) + "\n",
        }

    html_rows: list[str] = []
    for row in diff_rows:
        improved = row.get("improved")
        color = "#10B981" if improved is True else ("#F43F5E" if improved is False else "#94A3B8")
        html_rows.append(
            "<tr>"
            f"<td>{html.escape(str(row['label']))}</td>"
            f"<td class=\"num\">{html.escape(_format_cell(row['val_a']))}</td>"
            f"<td class=\"num\">{html.escape(_format_cell(row['val_b']))}</td>"
            f"<td class=\"num\" style=\"color:{color}\">"
            f"{html.escape(_format_delta(row['delta']))}</td>"
            "</tr>"
        )

    label_a = html.escape(run_a.label if run_a is not None else "—")
    label_b = html.escape(run_b.label if run_b is not None else "—")
    html_doc = (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f"<title>LocalProd Report — {html.escape(safe_slug)}</title>"
        "<style>"
        "body{font-family:ui-monospace,Consolas,monospace;background:#0B0F17;"
        "color:#F1F5F9;padding:24px;margin:0;}"
        "h1{color:#22D3EE;margin:0 0 8px 0;font-size:20px;}"
        "p{color:#CBD5E1;font-size:13px;margin:4px 0;}"
        "table{border-collapse:collapse;width:100%;max-width:820px;margin-top:16px;}"
        "th,td{border:1px solid #1E293B;padding:8px 12px;text-align:left;font-size:13px;}"
        "th{background:#121826;color:#22D3EE;}"
        ".num{text-align:right;font-variant-numeric:tabular-nums;}"
        "</style></head><body>"
        "<h1>LocalProd Run Report</h1>"
        f"<p>Project: <strong>{html.escape(safe_slug)}</strong> · "
        f"Exported: {html.escape(exported_at)}</p>"
        f"<p><strong>Run A:</strong> {label_a} &nbsp;|&nbsp; "
        f"<strong>Run B:</strong> {label_b}</p>"
        "<table><thead><tr>"
        "<th>Metric</th><th class=\"num\">Run A</th><th class=\"num\">Run B</th>"
        "<th class=\"num\">Delta (B - A)</th>"
        "</tr></thead><tbody>"
        + "\n".join(html_rows)
        + "</tbody></table></body></html>\n"
    )
    return {
        "slug": slug,
        "run_id": run_id,
        "format": "html",
        "filename": filename,
        "mime_type": "text/html;charset=utf-8",
        "content": html_doc,
    }


def format_junit_xml(suite_name: str, checks: list[SmokeCheckItem]) -> str:
    """Serialize a list of `SmokeCheckItem` verdicts into standard JUnit XML."""
    failures = sum(1 for item in checks if item.status == "fail")
    total_time_s = sum(max(0.0, float(item.duration_ms)) for item in checks) / 1000.0
    testsuite = ET.Element(
        "testsuite",
        attrib={
            "name": suite_name,
            "tests": str(len(checks)),
            "failures": str(failures),
            "errors": "0",
            "time": f"{total_time_s:.3f}",
        },
    )
    for item in checks:
        tc = ET.SubElement(
            testsuite,
            "testcase",
            attrib={
                "classname": item.category,
                "name": item.title,
                "time": f"{max(0.0, float(item.duration_ms)) / 1000.0:.3f}",
            },
        )
        if item.status == "fail":
            failure_el = ET.SubElement(tc, "failure", attrib={"message": item.detail[:240]})
            failure_el.text = item.detail
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(
        testsuite, encoding="unicode"
    ) + "\n"


__all__ = ["export_report", "format_junit_xml"]
