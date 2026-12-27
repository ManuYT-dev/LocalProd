"""Project-scoped run history persistence, Run A vs B diffing, and report exporters."""

from __future__ import annotations

from localprod.history.exporter import (
    export_report,
    format_junit_xml,
)
from localprod.history.store import (
    HistoryStore,
    compare_runs,
    validate_run_id,
)

__all__ = [
    "HistoryStore",
    "compare_runs",
    "export_report",
    "format_junit_xml",
    "validate_run_id",
]
