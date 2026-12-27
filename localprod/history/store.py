"""Pre-disk-scrubbed project-scoped run history store and Run A vs B diff engine."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

from localprod.config.paths import safe_join, validate_slug
from localprod.config.store import ProjectStore
from localprod.models import RunHistoryEntry
from localprod.recorder.scrubber import FlowScrubber

SAFE_RUN_ID_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}\Z")
LOWER_IS_BETTER_METRICS: Final[frozenset[str]] = frozenset(
    {"p50_ms", "p95_ms", "p99_ms", "error_rate_pct", "failed", "warnings"}
)
HIGHER_IS_BETTER_METRICS: Final[frozenset[str]] = frozenset({"rps", "passed"})


def validate_run_id(run_id: str) -> str:
    """Validate a run history identifier against path traversal and unsafe filename characters."""
    if not isinstance(run_id, str) or not SAFE_RUN_ID_RE.fullmatch(run_id):
        raise ValueError(
            f"Invalid run id {run_id!r}: must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,95}}$"
        )
    return run_id


def _utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 (`Z`)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scrub_entry_in_memory(
    entry: RunHistoryEntry,
    *,
    secret_values: Sequence[str] = (),
    secret_keys: Sequence[str] = (),
) -> RunHistoryEntry:
    """Scrub secret values from label, summary, and string metrics strictly before disk write."""
    scrubber = FlowScrubber(secret_values=secret_values, secret_keys=secret_keys)
    clean_label, _ = scrubber.scrub_text(entry.label, field_label="Run label")
    clean_summary, _ = scrubber.scrub_text(entry.summary, field_label="Run summary")
    clean_metrics: dict[str, float | int | str] = {}
    for key, val in entry.metrics.items():
        if isinstance(val, str):
            scrubbed_val, _ = scrubber.scrub_text(val, field_label=f"Metric {key}")
            clean_metrics[key] = scrubbed_val
        else:
            clean_metrics[key] = val
    return entry.model_copy(
        update={
            "label": clean_label,
            "summary": clean_summary,
            "metrics": clean_metrics,
        }
    )


def compare_runs(
    run_a: RunHistoryEntry | None,
    run_b: RunHistoryEntry | None,
) -> list[dict[str, Any]]:
    """Compute side-by-side metric comparison rows and semantic improvement flags."""
    metrics_a = run_a.metrics if run_a is not None else {}
    metrics_b = run_b.metrics if run_b is not None else {}
    ordered_keys = list(dict.fromkeys([*metrics_a.keys(), *metrics_b.keys()]))
    rows: list[dict[str, Any]] = []

    for key in ordered_keys:
        val_a = metrics_a.get(key)
        val_b = metrics_b.get(key)
        delta: float | None = None
        improved: bool | None = None
        if (
            isinstance(val_a, (int, float))
            and not isinstance(val_a, bool)
            and isinstance(val_b, (int, float))
            and not isinstance(val_b, bool)
        ):
            delta = round(float(val_b) - float(val_a), 2)
            if delta != 0.0:
                if key in LOWER_IS_BETTER_METRICS:
                    improved = delta < 0.0
                elif key in HIGHER_IS_BETTER_METRICS:
                    improved = delta > 0.0

        rows.append(
            {
                "key": key,
                "label": key.replace("_", " "),
                "val_a": val_a,
                "val_b": val_b,
                "delta": delta,
                "improved": improved,
            }
        )
    return rows


class HistoryStore:
    """Stores scrubbed `RunHistoryEntry` snapshots and artifacts in git-ignored `history/`."""

    def __init__(self, project_store: ProjectStore) -> None:
        self._project_store = project_store

    def _history_dir(self, slug: str) -> Path:
        valid_slug = validate_slug(slug)
        entry = self._project_store._get_registry_entry(valid_slug)
        config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
        return safe_join(config_dir, "history")

    def _collect_secrets(self, slug: str) -> tuple[list[str], list[str]]:
        try:
            keys = self._project_store.read_secret_keys(slug)
        except (KeyError, ValueError, OSError):
            return [], []
        values: list[str] = []
        for key in keys:
            try:
                val = self._project_store.reveal_secret(slug, key)
                if val:
                    values.append(val)
            except (KeyError, ValueError, OSError):
                continue
        return keys, values

    def save_entry(
        self,
        slug: str,
        *,
        kind: Literal["smoke", "load", "profile"],
        label: str,
        summary: str = "",
        metrics: dict[str, float | int | str] | None = None,
        run_id: str | None = None,
        created_at: str | None = None,
    ) -> RunHistoryEntry:
        """Persist a scrubbed `RunHistoryEntry` JSON snapshot into git-ignored `history/`."""
        valid_slug = validate_slug(slug)
        valid_id = validate_run_id(run_id or f"{kind}-{secrets.token_hex(4)}")
        entry = RunHistoryEntry(
            id=valid_id,
            label=label.strip() or f"{kind.title()} Run",
            kind=kind,
            created_at=created_at or _utc_now_iso(),
            project_slug=valid_slug,
            summary=summary,
            metrics=dict(metrics or {}),
        )
        secret_keys, secret_values = self._collect_secrets(valid_slug)
        scrubbed = _scrub_entry_in_memory(
            entry,
            secret_values=secret_values,
            secret_keys=secret_keys,
        )

        hist_dir = self._history_dir(valid_slug)
        hist_dir.mkdir(parents=True, exist_ok=True)
        out_path = safe_join(hist_dir, f"{valid_id}.json")
        payload = json.dumps(scrubbed.model_dump(mode="json"), indent=2) + "\n"
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        return scrubbed

    def save_artifact(
        self,
        slug: str,
        run_id: str,
        extension: str,
        content: str,
    ) -> Path:
        """Persist an auxiliary artifact (SVG / Speedscope JSON) under `history/artifacts/`."""
        valid_slug = validate_slug(slug)
        valid_id = validate_run_id(run_id)
        clean_ext = extension.strip().lstrip(".").lower()
        if not re.fullmatch(r"[a-z0-9]{1,16}(?:\.[a-z0-9]{1,16})?", clean_ext):
            raise ValueError(f"Invalid artifact extension: {extension!r}")

        secret_keys, secret_values = self._collect_secrets(valid_slug)
        scrubber = FlowScrubber(secret_values=secret_values, secret_keys=secret_keys)
        scrubbed_content, _ = scrubber.scrub_text(content, field_label="Artifact")

        artifacts_dir = safe_join(self._history_dir(valid_slug), "artifacts")
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        out_path = safe_join(artifacts_dir, f"{valid_id}.{clean_ext}")
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(scrubbed_content.replace("\r\n", "\n"))
        return out_path

    def list_entries(self, slug: str) -> list[RunHistoryEntry]:
        """Return all saved `RunHistoryEntry` snapshots for `slug`, sorted newest-first."""
        hist_dir = self._history_dir(slug)
        if not hist_dir.is_dir():
            return []
        items: list[tuple[float, RunHistoryEntry]] = []
        for path in hist_dir.glob("*.json"):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                parsed = RunHistoryEntry.model_validate(raw)
                items.append((path.stat().st_mtime, parsed))
            except (OSError, ValueError, TypeError):
                continue
        items.sort(key=lambda pair: (pair[1].created_at, pair[0]), reverse=True)
        return [pair[1] for pair in items]

    def get_entry(self, slug: str, run_id: str) -> RunHistoryEntry:
        """Load a single `RunHistoryEntry` by validated `run_id`, rejecting traversal."""
        valid_id = validate_run_id(run_id)
        target = safe_join(self._history_dir(slug), f"{valid_id}.json")
        if not target.is_file():
            raise KeyError(f"Unknown run history entry: {valid_id}")
        raw = json.loads(target.read_text(encoding="utf-8"))
        return RunHistoryEntry.model_validate(raw)


__all__ = [
    "HIGHER_IS_BETTER_METRICS",
    "LOWER_IS_BETTER_METRICS",
    "HistoryStore",
    "compare_runs",
    "validate_run_id",
]
