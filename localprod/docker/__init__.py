"""Docker Compose v2 lifecycle, cgroup telemetry, SSE log streaming, and live resource updates."""

from __future__ import annotations

from localprod.docker.client import (
    WINDOWS_COMPOSE_FALLBACK,
    DockerError,
    DockerManager,
    compose_project_name,
    resolve_compose_cmd,
)
from localprod.docker.db_ops import (
    MEDIA_TAR_SUFFIX,
    POSTGRES_DUMP_SUFFIX,
    BinaryCommandRunner,
    DbAndMediaOps,
    validate_container_media_path,
    validate_pg_ident,
    validate_snapshot_name,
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
from localprod.docker.toxiproxy import (
    DEFAULT_PROXY_LISTEN,
    DEFAULT_PROXY_NAME,
    DEFAULT_PROXY_UPSTREAM,
    DEFAULT_TOXIPROXY_ADMIN_URL,
    THROTTLING_PROFILES,
    ThrottlingMode,
    ToxiproxyClient,
    ToxiproxyError,
    resolve_toxiproxy_admin_url,
)

__all__ = [
    "BinaryCommandRunner",
    "CADDY_ROOT_CA_CONTAINER_PATH",
    "DEFAULT_PROXY_LISTEN",
    "DEFAULT_PROXY_NAME",
    "DEFAULT_PROXY_UPSTREAM",
    "DEFAULT_TOXIPROXY_ADMIN_URL",
    "DbAndMediaOps",
    "DockerError",
    "DockerManager",
    "DockerPtyExecClient",
    "MEDIA_TAR_SUFFIX",
    "POSTGRES_DUMP_SUFFIX",
    "PtyExecError",
    "RawExecStream",
    "THROTTLING_PROFILES",
    "ThrottlingMode",
    "ToxiproxyClient",
    "ToxiproxyError",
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
    "resolve_toxiproxy_admin_url",
    "validate_container_media_path",
    "validate_pg_ident",
    "validate_snapshot_name",
]
