"""Docker Compose v2 lifecycle, cgroup telemetry, SSE log streaming, and live resource updates."""

from __future__ import annotations

from localprod.docker.client import (
    WINDOWS_COMPOSE_FALLBACK,
    DockerError,
    DockerManager,
    compose_project_name,
    resolve_compose_cmd,
)

__all__ = [
    "DockerError",
    "DockerManager",
    "WINDOWS_COMPOSE_FALLBACK",
    "compose_project_name",
    "resolve_compose_cmd",
]
