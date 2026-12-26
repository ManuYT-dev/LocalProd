"""Optional profile integrations: Celery/RQ worker inspection and Mailpit REST/Chaos client."""

from __future__ import annotations

import json
import re
from types import TracebackType
from typing import Any, Final, Literal

import httpx

from localprod.docker.client import (
    CommandRunner,
    DockerError,
    _default_run_command,
    validate_compose_project_name,
)

WorkerKind = Literal["celery", "rq", "unknown"]
WorkerInspectMode = Literal["auto", "celery", "rq"]

DEFAULT_MAILPIT_WEB_URL: Final[str] = "http://127.0.0.1:8025"
DEFAULT_REDIS_BROKER_URL: Final[str] = "redis://redis:6379/0"
DEFAULT_REDIS_RESULT_BACKEND: Final[str] = "redis://redis:6379/1"
CELERY_BEAT_TODO: Final[str] = "TODO: Celery Beat scheduler not yet implemented"

WORKER_RECOMMENDATIONS: Final[dict[str, Any]] = {
    "task_serializer": "json",
    "result_serializer": "json",
    "accept_content": ["json"],
    "worker_max_tasks_per_child": 200,
    "broker_url": DEFAULT_REDIS_BROKER_URL,
    "result_backend": DEFAULT_REDIS_RESULT_BACKEND,
    "celery_beat_todo": CELERY_BEAT_TODO,
}

CELERY_APP_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.:-]{0,127}\Z")
REDIS_URL_PATTERN: Final[re.Pattern[str]] = re.compile(r"\Arediss?://[A-Za-z0-9._:@/-]{1,256}\Z")


class MailpitError(DockerError):
    """Typed error raised when communicating with the Mailpit REST API fails."""


def validate_chaos_code(code: int, *, label: str = "error_code") -> int:
    """Validate a Mailpit SMTP chaos error code (`0` to disable, or `400..599`)."""
    if isinstance(code, bool) or not isinstance(code, int):
        raise ValueError(f"Invalid Mailpit chaos {label} {code!r}: expected int 0 or 400..599.")
    if code != 0 and not (400 <= code <= 599):
        raise ValueError(
            f"Invalid Mailpit chaos {label} {code!r}: expected 0 (disabled) or 400..599."
        )
    return code


def validate_chaos_probability(probability: int, *, label: str = "probability") -> int:
    """Validate a Mailpit SMTP chaos probability percentage (`0..100`)."""
    if isinstance(probability, bool) or not isinstance(probability, int):
        raise ValueError(
            f"Invalid Mailpit chaos {label} {probability!r}: expected int 0..100."
        )
    if not (0 <= probability <= 100):
        raise ValueError(
            f"Invalid Mailpit chaos {label} {probability!r}: expected integer in 0..100."
        )
    return probability


def validate_celery_app(app_name: str) -> str:
    """Validate a Celery app import path against shell or option injection."""
    if not isinstance(app_name, str) or not CELERY_APP_PATTERN.fullmatch(app_name.strip()):
        raise ValueError(f"Invalid Celery app identifier: {app_name!r}")
    return app_name.strip()


def validate_redis_url(redis_url: str) -> str:
    """Validate a Redis connection URL passed to `rq info --url`."""
    if not isinstance(redis_url, str) or not REDIS_URL_PATTERN.fullmatch(redis_url.strip()):
        raise ValueError(f"Invalid Redis URL: {redis_url!r}")
    return redis_url.strip()


def resolve_mailpit_web_url(
    compose_project: str,
    *,
    command_runner: CommandRunner | None = None,
    timeout_s: float = 10.0,
) -> str | None:
    """Discover the mapped `http://127.0.0.1:<port>` Web/REST URL for a running `mailpit`."""
    valid_cp = validate_compose_project_name(compose_project)
    runner = command_runner if command_runner is not None else _default_run_command

    ps_cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--filter",
        "label=com.docker.compose.service=mailpit",
        "--format",
        "{{.ID}}",
    ]
    try:
        ps_res = runner(ps_cmd, timeout_s)
    except OSError:
        return None
    if ps_res.returncode != 0 or not (ps_res.stdout or "").strip():
        return None

    container_id = ps_res.stdout.strip().splitlines()[0].strip()
    if not container_id:
        return None

    port_cmd = ["docker", "port", container_id, "8025/tcp"]
    try:
        port_res = runner(port_cmd, timeout_s)
    except OSError:
        return None
    if port_res.returncode != 0 or not (port_res.stdout or "").strip():
        return None

    for raw_line in port_res.stdout.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        _, raw_port = line.rsplit(":", 1)
        if raw_port.isdigit():
            port_num = int(raw_port)
            if 1 <= port_num <= 65535:
                return f"http://127.0.0.1:{port_num}"
    return None


def _chaos_payload_is_enabled(payload: dict[str, Any]) -> bool:
    """Return True when any Mailpit chaos trigger (`Sender`/`Recipient`/`Authentication`) is on."""
    for section in ("Sender", "Recipient", "Authentication"):
        block = payload.get(section)
        if not isinstance(block, dict):
            continue
        code = int(block.get("ErrorCode") or 0)
        prob = int(block.get("Probability") or 0)
        if code >= 400 and prob > 0:
            return True
    return False


class WorkerInspector:
    """Inspects active Celery or RQ tasks inside a project's running `worker` container."""

    def __init__(
        self,
        *,
        command_runner: CommandRunner | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        """Initialize `WorkerInspector` with an optional injectable subprocess runner."""
        self._runner: CommandRunner = (
            command_runner if command_runner is not None else _default_run_command
        )
        self.timeout_s: float = float(timeout_s)

    def recommendations(self) -> dict[str, Any]:
        """Return recommended production settings and the explicit Celery Beat TODO marker."""
        return {
            **WORKER_RECOMMENDATIONS,
            "accept_content": list(WORKER_RECOMMENDATIONS["accept_content"]),
        }

    def _find_worker_container(self, compose_project: str) -> str | None:
        """Locate the running `worker` container ID for `compose_project` via Compose labels."""
        valid_cp = validate_compose_project_name(compose_project)
        cmd = [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={valid_cp}",
            "--filter",
            "label=com.docker.compose.service=worker",
            "--format",
            "{{.ID}}",
        ]
        try:
            res = self._runner(cmd, self.timeout_s)
        except OSError:
            return None
        if res.returncode != 0 or not (res.stdout or "").strip():
            return None
        return res.stdout.strip().splitlines()[0].strip() or None

    def _parse_celery_active(self, stdout: str) -> list[dict[str, Any]]:
        """Parse `celery inspect active --json` output into normalized task dictionaries."""
        text = stdout.strip()
        if not text:
            return []
        parsed = json.loads(text)
        tasks: list[dict[str, Any]] = []
        if isinstance(parsed, dict):
            for worker_name, worker_tasks in parsed.items():
                if not isinstance(worker_tasks, list):
                    continue
                for entry in worker_tasks:
                    if not isinstance(entry, dict):
                        continue
                    tasks.append(
                        {
                            "worker": str(worker_name),
                            "id": str(entry.get("id") or ""),
                            "name": str(entry.get("name") or ""),
                            "state": "active",
                            "args": entry.get("args"),
                            "kwargs": entry.get("kwargs"),
                            "time_start": entry.get("time_start"),
                        }
                    )
        elif isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, dict):
                    tasks.append(
                        {
                            "worker": str(entry.get("worker") or "celery"),
                            "id": str(entry.get("id") or ""),
                            "name": str(entry.get("name") or ""),
                            "state": str(entry.get("state") or "active"),
                        }
                    )
        return tasks

    def _parse_rq_summary(self, stdout: str) -> list[dict[str, Any]]:
        """Parse `rq info --url <redis_url>` text output into normalized worker/queue entries."""
        entries: list[dict[str, Any]] = []
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            queue_match = re.match(r"^([A-Za-z0-9_.:-]+)\s+\|.*?\s+(\d+)\s*$", line)
            if queue_match:
                entries.append(
                    {
                        "name": queue_match.group(1),
                        "state": "queued",
                        "count": int(queue_match.group(2)),
                    }
                )
                continue
            worker_match = re.match(
                r"^([A-Za-z0-9_.:-]+)\s+(busy|idle|suspended)(?:\s+\(([^)]*)\))?",
                line,
                re.IGNORECASE,
            )
            if worker_match:
                entries.append(
                    {
                        "worker": worker_match.group(1),
                        "name": worker_match.group(3) or worker_match.group(1),
                        "state": worker_match.group(2).lower(),
                    }
                )
        return entries

    def inspect_active(
        self,
        compose_project: str,
        *,
        kind: WorkerInspectMode = "auto",
        celery_app: str | None = None,
        redis_url: str = DEFAULT_REDIS_BROKER_URL,
        container_id: str | None = None,
    ) -> dict[str, Any]:
        """Inspect active Celery or RQ tasks via `docker exec` on the running `worker`."""
        valid_cp = validate_compose_project_name(compose_project)
        valid_redis = validate_redis_url(redis_url)
        valid_celery_app = validate_celery_app(celery_app) if celery_app else None

        recs = self.recommendations()
        cid = container_id or self._find_worker_container(valid_cp)
        if not cid:
            return {
                "kind": "unknown",
                "active_tasks": [],
                "raw_summary": f"No running worker container found for {valid_cp}.",
                "recommendations": recs,
            }

        errors: list[str] = []

        if kind in ("auto", "celery"):
            celery_cmd = ["docker", "exec", cid, "celery"]
            if valid_celery_app is not None:
                celery_cmd.extend(["-A", valid_celery_app])
            celery_cmd.extend(["inspect", "active", "--json"])
            try:
                celery_res = self._runner(celery_cmd, self.timeout_s)
            except OSError as exc:
                errors.append(f"celery exec error: {exc}")
                celery_res = None

            if celery_res is not None and celery_res.returncode == 0:
                try:
                    tasks = self._parse_celery_active(celery_res.stdout or "")
                except json.JSONDecodeError as exc:
                    errors.append(f"celery JSON parse error: {exc}")
                else:
                    summary = (
                        f"Celery reported {len(tasks)} active task(s)."
                        if tasks
                        else "Celery worker online; 0 active tasks."
                    )
                    return {
                        "kind": "celery",
                        "active_tasks": tasks,
                        "raw_summary": summary,
                        "recommendations": recs,
                    }
            elif celery_res is not None:
                detail = (celery_res.stderr or celery_res.stdout or "").strip()
                errors.append(
                    f"celery exited {celery_res.returncode}"
                    + (f": {detail}" if detail else "")
                )

        if kind in ("auto", "rq"):
            rq_cmd = ["docker", "exec", cid, "rq", "info", "--url", valid_redis]
            try:
                rq_res = self._runner(rq_cmd, self.timeout_s)
            except OSError as exc:
                errors.append(f"rq exec error: {exc}")
                rq_res = None

            if rq_res is not None and rq_res.returncode == 0:
                raw_out = (rq_res.stdout or "").strip()
                tasks = self._parse_rq_summary(raw_out)
                return {
                    "kind": "rq",
                    "active_tasks": tasks,
                    "raw_summary": raw_out or "RQ worker online; no summary output.",
                    "recommendations": recs,
                }
            if rq_res is not None:
                detail = (rq_res.stderr or rq_res.stdout or "").strip()
                errors.append(
                    f"rq exited {rq_res.returncode}" + (f": {detail}" if detail else "")
                )

        fallback_summary = "; ".join(errors) if errors else "Unable to inspect worker container."
        return {
            "kind": "unknown",
            "active_tasks": [],
            "raw_summary": fallback_summary,
            "recommendations": recs,
        }


class MailpitClient:
    """REST client for Mailpit inbox inspection and dynamic SMTP Chaos fault injection."""

    def __init__(
        self,
        base_url: str = DEFAULT_MAILPIT_WEB_URL,
        *,
        http_client: httpx.Client | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        """Initialize `MailpitClient` with optional injectable `httpx.Client`."""
        self.base_url: str = base_url.rstrip("/")
        self.timeout_s: float = float(timeout_s)
        self._owns_client: bool = http_client is None
        self._client: httpx.Client = (
            http_client
            if http_client is not None
            else httpx.Client(base_url=self.base_url, timeout=self.timeout_s)
        )

    def close(self) -> None:
        """Close the internally created `httpx.Client` if owned by this instance."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> MailpitClient:
        """Enter context manager returning `self`."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Close owned HTTP resources cleanly on context exit."""
        _ = (exc_type, exc_val, exc_tb)
        self.close()

    def _url(self, path: str) -> str:
        """Build a relative or absolute URL compatible with injected `httpx.Client`s."""
        clean_path = path if path.startswith("/") else f"/{path}"
        if str(self._client.base_url):
            return clean_path
        return f"{self.base_url}{clean_path}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Execute an HTTP request against Mailpit and wrap transport/status errors."""
        target = self._url(path)
        try:
            response = self._client.request(method, target, json=json_body, params=params)
        except httpx.HTTPError as exc:
            raise MailpitError(
                f"Failed to contact Mailpit API ({method} {path}): {exc}"
            ) from exc

        if response.status_code >= 400:
            detail = response.text.strip() or f"HTTP {response.status_code}"
            raise MailpitError(
                f"Mailpit API error on {method} {path} (HTTP {response.status_code}): {detail}"
            )
        return response

    def health(self) -> dict[str, Any]:
        """Probe Mailpit API readiness via `GET /api/v1/info`."""
        resp = self._request("GET", "/api/v1/info")
        data = resp.json()
        return dict(data) if isinstance(data, dict) else {"status": "ok"}

    def list_messages(self, limit: int = 50) -> dict[str, Any]:
        """Fetch captured messages via `GET /api/v1/messages?limit=<limit>`."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 500):
            raise ValueError(f"Invalid Mailpit message limit {limit!r}: expected 1..500.")
        resp = self._request("GET", "/api/v1/messages", params={"limit": limit})
        data = resp.json()
        return dict(data) if isinstance(data, dict) else {"messages": [], "total": 0, "count": 0}

    def delete_all_messages(self) -> None:
        """Delete all captured messages via `DELETE /api/v1/messages`."""
        self._request("DELETE", "/api/v1/messages")

    def get_chaos(self) -> dict[str, Any]:
        """Return Mailpit's active SMTP Chaos configuration via `GET /api/v1/chaos`."""
        resp = self._request("GET", "/api/v1/chaos")
        data = resp.json()
        return dict(data) if isinstance(data, dict) else {}

    def set_chaos(
        self,
        *,
        enabled: bool,
        sender_code: int = 451,
        sender_probability: int = 100,
        recipient_code: int = 0,
        recipient_probability: int = 0,
        auth_code: int = 0,
        auth_probability: int = 0,
    ) -> dict[str, Any]:
        """Dynamically configure Mailpit SMTP Chaos via `PUT /api/v1/chaos` (no restart)."""
        valid_sender_code = validate_chaos_code(sender_code, label="sender_code")
        valid_sender_prob = validate_chaos_probability(
            sender_probability, label="sender_probability"
        )
        valid_recipient_code = validate_chaos_code(recipient_code, label="recipient_code")
        valid_recipient_prob = validate_chaos_probability(
            recipient_probability, label="recipient_probability"
        )
        valid_auth_code = validate_chaos_code(auth_code, label="auth_code")
        valid_auth_prob = validate_chaos_probability(auth_probability, label="auth_probability")

        if enabled:
            payload: dict[str, Any] = {
                "Sender": {
                    "ErrorCode": valid_sender_code,
                    "Probability": valid_sender_prob,
                },
                "Recipient": {
                    "ErrorCode": valid_recipient_code,
                    "Probability": valid_recipient_prob,
                },
                "Authentication": {
                    "ErrorCode": valid_auth_code,
                    "Probability": valid_auth_prob,
                },
            }
        else:
            payload = {
                "Sender": {"ErrorCode": 0, "Probability": 0},
                "Recipient": {"ErrorCode": 0, "Probability": 0},
                "Authentication": {"ErrorCode": 0, "Probability": 0},
            }

        resp = self._request("PUT", "/api/v1/chaos", json_body=payload)
        if not resp.text.strip():
            return payload
        data = resp.json()
        return dict(data) if isinstance(data, dict) else payload


__all__ = [
    "CELERY_BEAT_TODO",
    "DEFAULT_MAILPIT_WEB_URL",
    "DEFAULT_REDIS_BROKER_URL",
    "DEFAULT_REDIS_RESULT_BACKEND",
    "WORKER_RECOMMENDATIONS",
    "MailpitClient",
    "MailpitError",
    "WorkerInspectMode",
    "WorkerInspector",
    "WorkerKind",
    "_chaos_payload_is_enabled",
    "resolve_mailpit_web_url",
    "validate_celery_app",
    "validate_chaos_code",
    "validate_chaos_probability",
    "validate_redis_url",
]
