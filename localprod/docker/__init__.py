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
from localprod.docker.ssl_ca import (
    CADDY_ROOT_CA_CONTAINER_PATH,
    build_sslip_url,
    build_trust_helpers,
    check_linux_attach_loopback,
    detect_lan_ip,
    extract_root_ca,
    render_qr_svg,
)

__all__ = [
    "CADDY_ROOT_CA_CONTAINER_PATH",
    "DockerError",
    "DockerManager",
    "DockerPtyExecClient",
    "PtyExecError",
    "RawExecStream",
    "WINDOWS_COMPOSE_FALLBACK",
    "build_sslip_url",
    "build_trust_helpers",
    "check_linux_attach_loopback",
    "clamp_pty_dimensions",
    "compose_project_name",
    "detect_lan_ip",
    "extract_root_ca",
    "render_qr_svg",
    "resolve_compose_cmd",
    "resolve_docker_endpoint",
]
