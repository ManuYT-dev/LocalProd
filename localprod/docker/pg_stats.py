"""DB-side Postgres `pg_stat_statements` slow-query and probable N+1 collector."""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final

from localprod.docker.client import (
    CommandRunner,
    DockerError,
    _default_run_command,
    validate_compose_project_name,
)
from localprod.docker.db_ops import validate_pg_ident
from localprod.models import PgQueryStatItem, PgStatSummary
from localprod.recorder.scrubber import REDACTED, FlowScrubber

INTERNAL_QUERY_MARKERS: Final[tuple[str, ...]] = (
    "pg_stat_statements",
    "pg_catalog",
    "pg_database",
    "pg_terminate_backend",
    "create extension",
)

_SENSITIVE_IDENT_FRAG: Final[str] = (
    r"(?:secret|token|api_?key|password|passwd|auth_?token|access_?token|"
    r"refresh_?token|client_?secret|private_?key)"
)

_SQL_PASSWORD_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b((?:(?:UN)?ENCRYPTED\s+)?PASSWORD\s+)'((?:''|[^'])*)'"
)
_SQL_BEARER_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(Bearer)\s+(?!\[REDACTED\])([A-Za-z0-9._~+/=-]{4,})"
)
_SQL_SENSITIVE_ASSIGN_SQ_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"(?i)(\b[a-z0-9_.]*{_SENSITIVE_IDENT_FRAG}[a-z0-9_]*\s*"
    r"(?::=|=|!=|<>|LIKE|ILIKE)\s*)'((?:''|[^'])*)'"
)
_SQL_SENSITIVE_KV_QUOTED_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"""(?i)(["']?[a-z0-9_]*{_SENSITIVE_IDENT_FRAG}[a-z0-9_]*["']?\s*[:=]\s*)"""
    r"""(["'])((?:\\.|(?!\2).)*?)\2"""
)
_SQL_SENSITIVE_KV_UNQUOTED_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"(?i)(\b[a-z0-9_]*{_SENSITIVE_IDENT_FRAG}[a-z0-9_]*\s*[:=]\s*)"
    r"(?!['\"$?\[]|NULL\b)([^\s'\",;)\}&]+)"
)

_SINGLE_QUOTED_LITERAL_PATTERN: Final[re.Pattern[str]] = re.compile(r"'((?:''|[^'])*)'")
_PG_PARAM_PATTERN: Final[re.Pattern[str]] = re.compile(r"\$\d+\b")
_NUMERIC_LITERAL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_$])\d+(?:\.\d+)?\b"
)
_WHITESPACE_PATTERN: Final[re.Pattern[str]] = re.compile(r"\s+")


def _utc_now_iso() -> str:
    """Return current UTC timestamp formatted with trailing `Z`."""
    return datetime.now(tz=UTC).isoformat().replace("+00:00", "Z")


def scrub_sql_literals(sql: str, *, scrubber: FlowScrubber) -> str:
    """Redact `.env.secrets` matches and sensitive SQL literals strictly in memory."""
    if not sql:
        return ""

    # 1. Catch exact, URL-encoded, base64-encoded, and Basic Auth matches from `.env.secrets`.
    scrubbed, _ = scrubber.scrub_text(sql, field_label="SQL query")

    # 2. Catch SQL PASSWORD / ENCRYPTED PASSWORD clauses.
    scrubbed = _SQL_PASSWORD_PATTERN.sub(rf"\1'{REDACTED}'", scrubbed)

    # 3. Catch Bearer tokens embedded in SQL strings or comments.
    scrubbed = _SQL_BEARER_PATTERN.sub(rf"\1 {REDACTED}", scrubbed)

    # 4. Catch sensitive SQL comparisons/assignments (`api_key = '...'`, `password = '...'`).
    scrubbed = _SQL_SENSITIVE_ASSIGN_SQ_PATTERN.sub(rf"\1'{REDACTED}'", scrubbed)

    # 5. Catch quoted key/value pairs inside JSON or SQL strings (`"token": "..."`).
    scrubbed = _SQL_SENSITIVE_KV_QUOTED_PATTERN.sub(rf"\1\2{REDACTED}\2", scrubbed)

    # 6. Catch unquoted key=value secrets in SQL comments or embedded query strings.
    scrubbed = _SQL_SENSITIVE_KV_UNQUOTED_PATTERN.sub(rf"\1{REDACTED}", scrubbed)

    return scrubbed


def normalize_sql_fingerprint(sql: str) -> str:
    """Normalize SQL literals, `$N` placeholders, and whitespace for N+1 grouping."""
    if not sql:
        return ""

    def _replace_sq_literal(match: re.Match[str]) -> str:
        inner = match.group(1)
        if REDACTED in inner:
            return f"'{REDACTED}'"
        return "?"

    normalized = _SINGLE_QUOTED_LITERAL_PATTERN.sub(_replace_sq_literal, sql)
    normalized = _PG_PARAM_PATTERN.sub("?", normalized)
    normalized = _NUMERIC_LITERAL_PATTERN.sub("?", normalized)
    normalized = _WHITESPACE_PATTERN.sub(" ", normalized).strip()
    if normalized.endswith(";"):
        normalized = normalized.rstrip(";").strip()
    return normalized


def _is_internal_pg_query(sql: str) -> bool:
    """Return True if a SQL statement targets internal Postgres catalog or stats queries."""
    lowered = sql.lower()
    return any(marker in lowered for marker in INTERNAL_QUERY_MARKERS)


def _extract_float(row: Mapping[str, Any], *keys: str) -> float | None:
    """Extract the first present numeric field from `row` as a non-negative float."""
    for key in keys:
        val = row.get(key)
        if val is not None:
            try:
                return max(0.0, float(val))
            except (TypeError, ValueError):
                return None
    return None


def summarize_pg_stat_rows(
    raw_rows: Sequence[Mapping[str, Any]],
    *,
    secret_values: Iterable[str] = (),
    secret_keys: Iterable[str] = (),
    slow_query_ms: float = 50.0,
    n_plus_one_calls: int = 20,
    top_n: int = 25,
) -> PgStatSummary:
    """Scrub, filter, group, and flag `pg_stat_statements` rows for slow & N+1 queries."""
    effective_slow_ms = max(0.1, float(slow_query_ms))
    effective_n1_calls = max(1, int(n_plus_one_calls))
    effective_top_n = max(1, int(top_n))

    scrubber = FlowScrubber(secret_values=secret_values, secret_keys=secret_keys)
    grouped: dict[str, dict[str, Any]] = {}

    for row in raw_rows:
        if not isinstance(row, Mapping):
            continue
        raw_query = str(row.get("query") or "")
        if not raw_query.strip():
            continue

        # Scrub strictly BEFORE internal filtering, normalization, or grouping.
        scrubbed_sql = scrub_sql_literals(raw_query, scrubber=scrubber)
        if _is_internal_pg_query(scrubbed_sql):
            continue

        fingerprint = normalize_sql_fingerprint(scrubbed_sql)
        if not fingerprint:
            continue

        try:
            calls = max(0, int(row.get("calls") or 0))
        except (TypeError, ValueError):
            calls = 0
        if calls <= 0:
            continue

        try:
            rows_count = max(0, int(row.get("rows") or 0))
        except (TypeError, ValueError):
            rows_count = 0

        mean_val = _extract_float(row, "mean_exec_time", "mean_ms", "mean_time")
        total_val = _extract_float(row, "total_exec_time", "total_ms", "total_time")
        max_val = _extract_float(row, "max_exec_time", "max_ms", "max_time")

        if total_val is None:
            total_val = (mean_val * calls) if mean_val is not None else 0.0
        if max_val is None:
            max_val = mean_val if mean_val is not None else (total_val / max(calls, 1))

        bucket = grouped.get(fingerprint)
        if bucket is None:
            grouped[fingerprint] = {
                "calls": calls,
                "total_ms": total_val,
                "max_ms": max_val,
                "rows": rows_count,
            }
        else:
            bucket["calls"] += calls
            bucket["total_ms"] += total_val
            bucket["max_ms"] = max(bucket["max_ms"], max_val)
            bucket["rows"] += rows_count

    items: list[PgQueryStatItem] = []
    for fingerprint, bucket in grouped.items():
        calls = int(bucket["calls"])
        total_ms = round(float(bucket["total_ms"]), 3)
        mean_ms = round(float(bucket["total_ms"]) / max(calls, 1), 3)
        max_ms = round(max(float(bucket["max_ms"]), mean_ms), 3)
        rows_count = int(bucket["rows"])

        is_slow = bool(mean_ms >= effective_slow_ms or max_ms >= effective_slow_ms * 4.0)
        is_select_query = fingerprint.lstrip().upper().startswith("SELECT")
        probable_n_plus_one = bool(
            calls >= effective_n1_calls
            and is_select_query
            and (rows_count / max(calls, 1)) <= 2.0
        )

        items.append(
            PgQueryStatItem(
                query_fingerprint=fingerprint,
                calls=calls,
                total_ms=total_ms,
                mean_ms=mean_ms,
                max_ms=max_ms,
                rows=rows_count,
                is_slow=is_slow,
                probable_n_plus_one=probable_n_plus_one,
            )
        )

    items.sort(
        key=lambda item: (
            not (item.probable_n_plus_one or item.is_slow),
            not item.probable_n_plus_one,
            not item.is_slow,
            -item.total_ms,
            -item.calls,
            item.query_fingerprint,
        )
    )
    capped = items[:effective_top_n]

    return PgStatSummary(
        extension_enabled=True,
        slow_query_count=sum(1 for item in capped if item.is_slow),
        n_plus_one_count=sum(1 for item in capped if item.probable_n_plus_one),
        queries=capped,
        collected_at=_utc_now_iso(),
    )


def _run_docker_text(
    cmd: list[str],
    *,
    command_runner: CommandRunner | None = None,
    timeout_s: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    """Execute a Docker CLI command safely and raise `DockerError` on non-zero exit."""
    runner = command_runner if command_runner is not None else _default_run_command
    try:
        completed = runner(cmd, timeout_s)
    except FileNotFoundError as exc:
        raise DockerError(
            f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
            cmd=cmd,
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise DockerError(
            f"Docker command timed out after {timeout_s:g}s: {' '.join(cmd[:4])}",
            cmd=cmd,
        ) from exc
    except OSError as exc:
        raise DockerError(
            f"OS error while invoking Docker CLI ({cmd[0]!r}): {exc}",
            cmd=cmd,
        ) from exc

    if completed.returncode != 0:
        detail = (
            (completed.stderr or "").strip()
            or (completed.stdout or "").strip()
            or f"exit {completed.returncode}"
        )
        raise DockerError(
            f"Docker command failed (exit {completed.returncode}): {detail}",
            cmd=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
    return completed


def _find_running_postgres_container(
    compose_project: str,
    *,
    command_runner: CommandRunner | None = None,
) -> str:
    """Return the running `postgres` container ID for `compose_project`."""
    valid_cp = validate_compose_project_name(compose_project)
    cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--filter",
        "label=com.docker.compose.service=postgres",
        "--format",
        "{{.ID}}",
    ]
    completed = _run_docker_text(cmd, command_runner=command_runner, timeout_s=15.0)
    lines = [line.strip() for line in (completed.stdout or "").splitlines() if line.strip()]
    if not lines:
        raise DockerError(
            f"No running container found for service 'postgres' "
            f"in Compose project {valid_cp!r}.",
            cmd=cmd,
        )
    return lines[0]


def _psql_exec_cmd(
    container_id: str,
    *,
    db_user: str,
    db_name: str,
    sql: str,
) -> list[str]:
    """Build a safe `docker exec <cid> psql ... -c <sql>` argument vector."""
    return [
        "docker",
        "exec",
        container_id,
        "psql",
        "-U",
        db_user,
        "-d",
        db_name,
        "-X",
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
    ]


def collect_pg_stat_summary(
    compose_project: str,
    *,
    db_name: str = "localprod",
    db_user: str = "localprod",
    secret_values: Iterable[str] = (),
    secret_keys: Iterable[str] = (),
    slow_query_ms: float = 50.0,
    n_plus_one_calls: int = 20,
    top_n: int = 25,
    command_runner: CommandRunner | None = None,
) -> PgStatSummary:
    """Collect, scrub, and summarize `pg_stat_statements` from a running Postgres container."""
    valid_cp = validate_compose_project_name(compose_project)
    valid_db = validate_pg_ident(db_name, label="db_name")
    valid_user = validate_pg_ident(db_user, label="db_user")

    cid = _find_running_postgres_container(valid_cp, command_runner=command_runner)

    ext_cmd = _psql_exec_cmd(
        cid,
        db_user=valid_user,
        db_name=valid_db,
        sql="CREATE EXTENSION IF NOT EXISTS pg_stat_statements;",
    )
    try:
        _run_docker_text(ext_cmd, command_runner=command_runner, timeout_s=20.0)
    except DockerError as exc:
        if "shared_preload_libraries" in str(exc).lower():
            return PgStatSummary(
                extension_enabled=False,
                slow_query_count=0,
                n_plus_one_count=0,
                queries=[],
                collected_at=_utc_now_iso(),
            )
        raise

    query_sql = (
        "SELECT COALESCE(json_agg(t), '[]'::json) FROM ("
        "SELECT s.query, s.calls, s.total_exec_time, s.mean_exec_time, "
        "s.max_exec_time, s.rows "
        "FROM pg_stat_statements AS s "
        "JOIN pg_database AS d ON d.oid = s.dbid "
        f"WHERE d.datname = '{valid_db}' "
        "ORDER BY s.total_exec_time DESC "
        "LIMIT 250"
        ") AS t;"
    )
    query_cmd = _psql_exec_cmd(cid, db_user=valid_user, db_name=valid_db, sql=query_sql)
    try:
        completed = _run_docker_text(query_cmd, command_runner=command_runner, timeout_s=25.0)
    except DockerError as exc:
        if "shared_preload_libraries" in str(exc).lower():
            return PgStatSummary(
                extension_enabled=False,
                slow_query_count=0,
                n_plus_one_count=0,
                queries=[],
                collected_at=_utc_now_iso(),
            )
        raise

    raw_output = (completed.stdout or "").strip()
    if not raw_output:
        parsed_rows: list[Mapping[str, Any]] = []
    else:
        try:
            decoded = json.loads(raw_output)
        except ValueError as exc:
            raise DockerError(
                f"Failed to parse JSON output from pg_stat_statements: {exc}",
                cmd=query_cmd,
                stdout=raw_output,
            ) from exc
        if not isinstance(decoded, list):
            raise DockerError(
                "Unexpected non-list JSON payload returned from pg_stat_statements.",
                cmd=query_cmd,
                stdout=raw_output,
            )
        parsed_rows = [entry for entry in decoded if isinstance(entry, Mapping)]

    return summarize_pg_stat_rows(
        parsed_rows,
        secret_values=secret_values,
        secret_keys=secret_keys,
        slow_query_ms=slow_query_ms,
        n_plus_one_calls=n_plus_one_calls,
        top_n=top_n,
    )


def reset_pg_stat_statements(
    compose_project: str,
    *,
    db_name: str = "localprod",
    db_user: str = "localprod",
    command_runner: CommandRunner | None = None,
) -> None:
    """Reset Postgres `pg_stat_statements` counters inside the running container."""
    valid_cp = validate_compose_project_name(compose_project)
    valid_db = validate_pg_ident(db_name, label="db_name")
    valid_user = validate_pg_ident(db_user, label="db_user")

    cid = _find_running_postgres_container(valid_cp, command_runner=command_runner)
    cmd = _psql_exec_cmd(
        cid,
        db_user=valid_user,
        db_name=valid_db,
        sql="SELECT pg_stat_statements_reset();",
    )
    _run_docker_text(cmd, command_runner=command_runner, timeout_s=20.0)


__all__ = [
    "INTERNAL_QUERY_MARKERS",
    "collect_pg_stat_summary",
    "normalize_sql_fingerprint",
    "reset_pg_stat_statements",
    "scrub_sql_literals",
    "summarize_pg_stat_rows",
]
