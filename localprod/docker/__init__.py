"""Docker Compose v2 lifecycle, cgroup telemetry, SSE log streaming, and live resource updates."""

from __future__ import annotations

from localprod.docker.client import (
    WINDOWS_COMPOSE_FALLBACK,
    DockerError,
    DockerManager,
    compose_project_name,
    resolve_compose_cmd,
)
from localprod.docker.pty_exec import (
    DockerPtyExecClient,
    PtyExecError,
    RawExecStream,
    clamp_pty_dimensions,
    resolve_docker_endpoint,
)

__all__ = [
    "DockerError",
    "DockerManager",
    "DockerPtyExecClient",
    "PtyExecError",
    "RawExecStream",
    "WINDOWS_COMPOSE_FALLBACK",
    "clamp_pty_dimensions",
    "compose_project_name",
    "resolve_compose_cmd",
    "resolve_docker_endpoint",
]
