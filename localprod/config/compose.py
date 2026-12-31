"""Docker Compose v2 generator serialized strictly via `yaml.safe_dump`."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Final

import yaml

from localprod.config.caddy import render_caddyfile, validate_fake_domain
from localprod.config.paths import safe_join, validate_slug
from localprod.config.store import validate_env_key, validate_env_value
from localprod.models import ProjectConfig, ResourceLimits
from localprod.recorder.sidecar_script import (
    RECORDER_SIDECAR_FILENAME,
    write_recorder_sidecar_script,
)

CADDY_IMAGE: Final[str] = "caddy:2.9-alpine"
POSTGRES_IMAGE: Final[str] = "postgres:16-alpine"
REDIS_IMAGE: Final[str] = "redis:7-alpine"
MAILPIT_IMAGE: Final[str] = "axllent/mailpit:latest"
TOXIPROXY_IMAGE: Final[str] = "ghcr.io/shopify/toxiproxy:2.9.0"
RECORDER_IMAGE: Final[str] = "python:3.12-slim"

DEFAULT_PKI_VOLUME: Final[str] = "localprod_caddy_pki"
DEFAULT_NETWORK_NAME: Final[str] = "localprod_net"
HOST_GATEWAY_ENTRY: Final[str] = "host.docker.internal:host-gateway"

SUPPORTED_PROFILES: Final[frozenset[str]] = frozenset(
    {"postgres", "redis", "worker", "mailpit", "toxiproxy", "recorder"}
)
SAFE_VOLUME_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]*\Z")


def _validate_port(port: int, name: str) -> int:
    """Validate a TCP port number in `[1, 65535]`."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid {name}: {port!r} (expected 1..65535)")
    return port


def _validate_bind_host(bind_host: str) -> str:
    """Validate a host bind IP address (e.g. `127.0.0.1` or `0.0.0.0`)."""
    if not isinstance(bind_host, str) or not bind_host.strip():
        raise ValueError(f"Invalid bind_host: {bind_host!r}")
    try:
        parsed = ipaddress.ip_address(bind_host.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid bind_host IP address: {bind_host!r}") from exc
    return str(parsed)


def _validate_volume_name(volume_name: str) -> str:
    """Validate a Docker named volume identifier."""
    if not isinstance(volume_name, str) or not SAFE_VOLUME_NAME_PATTERN.fullmatch(volume_name):
        raise ValueError(f"Invalid Docker volume name: {volume_name!r}")
    return volume_name


def _validate_profiles(profiles: list[str]) -> list[str]:
    """Validate and deduplicate optional Compose profile identifiers."""
    seen: list[str] = []
    for raw in profiles:
        name = str(raw).strip().lower()
        if name not in SUPPORTED_PROFILES:
            raise ValueError(
                f"Unsupported Compose profile {raw!r}; allowed: {sorted(SUPPORTED_PROFILES)}"
            )
        if name not in seen:
            seen.append(name)
    return seen


def _extract_non_secret_env(project: ProjectConfig) -> dict[str, str]:
    """Return strictly non-secret environment variables (never embeds `.env.secrets` values)."""
    env_map: dict[str, str] = {}
    for item in project.env_vars:
        if item.is_secret or item.storage_target == ".env.secrets":
            continue
        key = validate_env_key(item.key)
        val = validate_env_value(item.value if item.value is not None else "")
        env_map[key] = val
    return env_map


def _apply_resource_limits(service_def: dict[str, Any], resources: ResourceLimits) -> None:
    """Attach cgroup limits and service-root Swap-Lock parity, omitting keys when Unlimited."""
    is_unlimited = resources.preset == "unlimited" or (
        resources.cpus is None and resources.memory_mb is None
    )
    if is_unlimited:
        return

    limits: dict[str, Any] = {}
    if resources.cpus is not None:
        limits["cpus"] = f"{resources.cpus:g}"
    if resources.memory_mb is not None:
        limits["memory"] = f"{resources.memory_mb}M"
    if resources.pids_limit is not None:
        limits["pids"] = int(resources.pids_limit)

    if limits:
        service_def["deploy"] = {"resources": {"limits": limits}}

    # Swap-Lock MUST be emitted at service root (never inside deploy.resources.limits).
    if resources.swap_lock and resources.memory_mb is not None:
        mem_value = f"{resources.memory_mb}M"
        service_def["mem_limit"] = mem_value
        service_def["memswap_limit"] = mem_value


def _build_app_build_spec(project: ProjectConfig, project_dir: Path | None) -> dict[str, str]:
    """Build the Docker Compose `build` block for Managed Mode app/worker services."""
    if project_dir is None:
        context = "."
    else:
        raw_dir = str(project_dir)
        # Preserve Windows UNC paths (`\\server\share\...`); `.as_posix()` turns `\\` into `//`
        # which Docker Compose's Go path cleaner collapses into a broken `/server/share/...`.
        context = raw_dir if raw_dir.startswith("\\\\") else project_dir.as_posix()
    dockerfile = "Dockerfile" if project.use_custom_dockerfile else "Dockerfile.prod"
    return {
        "context": context,
        "dockerfile": dockerfile,
    }


def build_compose_dict(
    project: ProjectConfig,
    *,
    project_dir: Path | None = None,
    http_port: int = 80,
    https_port: int = 443,
    caddyfile_path: str = "./Caddyfile",
    pki_volume: str = DEFAULT_PKI_VOLUME,
    bind_host: str | None = None,
    include_env_file: bool = False,
    env_secrets_path: str = "../.env.secrets",
    toxiproxy_admin_port: int | None = None,
    mailpit_smtp_port: int | None = None,
    mailpit_web_port: int | None = None,
) -> dict[str, Any]:
    """Build a Docker Compose v2 dictionary adhering to all LocalProd security & cgroup rules."""
    validate_fake_domain(project.domain)
    slug = validate_slug(project.slug)
    valid_http_port = _validate_port(http_port, "http_port")
    valid_https_port = _validate_port(https_port, "https_port")
    valid_app_port = _validate_port(project.app_port, "app_port")
    valid_pki_volume = _validate_volume_name(pki_volume)
    enabled_profiles = _validate_profiles(project.profiles)

    effective_bind = (
        _validate_bind_host(bind_host)
        if bind_host is not None
        else ("0.0.0.0" if project.lan_access else "127.0.0.1")
    )

    services: dict[str, Any] = {}
    volumes: dict[str, Any] = {
        valid_pki_volume: {"name": valid_pki_volume},
        "caddy_config": {},
    }

    caddy_volumes: list[str] = [
        f"{caddyfile_path}:/etc/caddy/Caddyfile:ro",
        f"{valid_pki_volume}:/data",
        "caddy_config:/config",
    ]
    if project.mode == "managed":
        caddy_volumes.extend(
            [
                "app_static:/srv/static:ro",
                "app_media:/srv/media:ro",
            ]
        )
        volumes["app_static"] = {}
        volumes["app_media"] = {}

    caddy_service: dict[str, Any] = {
        "image": CADDY_IMAGE,
        "restart": "unless-stopped",
        "ports": [
            f"{effective_bind}:{valid_http_port}:80",
            f"{effective_bind}:{valid_https_port}:443",
        ],
        "extra_hosts": [HOST_GATEWAY_ENTRY],
        "volumes": caddy_volumes,
        "networks": [DEFAULT_NETWORK_NAME],
    }
    if project.mode == "managed":
        caddy_service["depends_on"] = ["app"]
    services["caddy"] = caddy_service

    non_secret_env = _extract_non_secret_env(project)

    if project.mode == "managed":
        app_service: dict[str, Any] = {
            "build": _build_app_build_spec(project, project_dir),
            "init": True,
            "stop_grace_period": "10s",
            "expose": [str(valid_app_port)],
            "volumes": [
                "app_static:/srv/static",
                "app_media:/srv/media",
            ],
            "networks": [DEFAULT_NETWORK_NAME],
        }
        if project.start_cmd.strip():
            app_service["command"] = project.start_cmd.strip()
        if non_secret_env:
            app_service["environment"] = dict(non_secret_env)
        if include_env_file:
            app_service["env_file"] = [env_secrets_path]
        _apply_resource_limits(app_service, project.resources)
        services["app"] = app_service

    if "postgres" in enabled_profiles:
        db_name = slug.replace("-", "_")
        services["postgres"] = {
            "image": POSTGRES_IMAGE,
            "command": [
                "postgres",
                "-c",
                "shared_preload_libraries=pg_stat_statements",
                "-c",
                "pg_stat_statements.track=all",
                "-c",
                "pg_stat_statements.max=5000",
            ],
            "expose": ["5432"],
            "environment": {
                "POSTGRES_DB": db_name,
                "POSTGRES_USER": "localprod",
                "POSTGRES_PASSWORD": "${POSTGRES_PASSWORD:-localprod_dev}",
            },
            "volumes": ["pg_data:/var/lib/postgresql/data"],
            "healthcheck": {
                "test": ["CMD-SHELL", f"pg_isready -U localprod -d {db_name}"],
                "interval": "5s",
                "timeout": "3s",
                "retries": 10,
            },
            "networks": [DEFAULT_NETWORK_NAME],
        }
        volumes["pg_data"] = {}

    if "redis" in enabled_profiles:
        services["redis"] = {
            "image": REDIS_IMAGE,
            "expose": ["6379"],
            "healthcheck": {
                "test": ["CMD", "redis-cli", "ping"],
                "interval": "5s",
                "timeout": "3s",
                "retries": 10,
            },
            "networks": [DEFAULT_NETWORK_NAME],
        }

    if "worker" in enabled_profiles and project.mode == "managed":
        worker_env = dict(non_secret_env)
        worker_env.setdefault("REDIS_BROKER_URL", "redis://redis:6379/0")
        worker_env.setdefault("REDIS_RESULT_BACKEND", "redis://redis:6379/1")
        worker_env.setdefault("CELERY_BROKER_URL", "redis://redis:6379/0")
        worker_env.setdefault("CELERY_RESULT_BACKEND", "redis://redis:6379/1")
        worker_env.setdefault("RQ_REDIS_URL", "redis://redis:6379/0")
        worker_service: dict[str, Any] = {
            "build": _build_app_build_spec(project, project_dir),
            "init": True,
            "stop_grace_period": "10s",
            "environment": worker_env,
            "networks": [DEFAULT_NETWORK_NAME],
        }
        if include_env_file:
            worker_service["env_file"] = [env_secrets_path]
        if "redis" in enabled_profiles:
            worker_service["depends_on"] = ["redis"]
        _apply_resource_limits(worker_service, project.resources)
        services["worker"] = worker_service

    if "mailpit" in enabled_profiles:
        if mailpit_smtp_port is not None or mailpit_web_port is not None:
            mailpit_ports: list[str] = []
            if mailpit_smtp_port is not None:
                valid_smtp = _validate_port(mailpit_smtp_port, "mailpit_smtp_port")
                mailpit_ports.append(f"127.0.0.1:{valid_smtp}:1025")
            if mailpit_web_port is not None:
                valid_web = _validate_port(mailpit_web_port, "mailpit_web_port")
                mailpit_ports.append(f"127.0.0.1:{valid_web}:8025")
        else:
            mailpit_ports = (
                ["127.0.0.1:1025:1025", "127.0.0.1:8025:8025"]
                if project.mode == "attach"
                else ["127.0.0.1:8025:8025"]
            )
        mailpit_service: dict[str, Any] = {
            "image": MAILPIT_IMAGE,
            "expose": ["1025"],
            "ports": mailpit_ports,
            "environment": {
                "MP_ENABLE_CHAOS": "true",
                "MP_SMTP_AUTH_ACCEPT_ANY": "1",
                "MP_SMTP_AUTH_ALLOW_INSECURE": "1",
                "MP_DATABASE": "/data/mailpit.db",
            },
            "volumes": ["mailpit_data:/data"],
            "networks": [DEFAULT_NETWORK_NAME],
        }
        services["mailpit"] = mailpit_service
        volumes["mailpit_data"] = {}

    if "toxiproxy" in enabled_profiles:
        toxi_port_spec = (
            f"127.0.0.1:{_validate_port(toxiproxy_admin_port, 'toxiproxy_admin_port')}:8474"
            if toxiproxy_admin_port is not None
            else "127.0.0.1::8474"
        )
        services["toxiproxy"] = {
            "image": TOXIPROXY_IMAGE,
            "extra_hosts": [HOST_GATEWAY_ENTRY],
            "expose": ["8888", "8474"],
            "ports": [toxi_port_spec],
            "networks": [DEFAULT_NETWORK_NAME],
        }

    if "recorder" in enabled_profiles:
        recorder_upstream = (
            f"host.docker.internal:{valid_app_port}"
            if project.mode == "attach"
            else f"app:{valid_app_port}"
        )
        services["recorder"] = {
            "image": RECORDER_IMAGE,
            "command": ["python", f"/recorder/{RECORDER_SIDECAR_FILENAME}"],
            "extra_hosts": [HOST_GATEWAY_ENTRY],
            "expose": ["8788"],
            "environment": {
                "LOCALPROD_UPSTREAM": recorder_upstream,
                "LOCALPROD_RECORDER_PORT": "8788",
                "LOCALPROD_RECORDINGS_DIR": "/recordings/files",
                "PYTHONUNBUFFERED": "1",
            },
            "volumes": [
                f"./{RECORDER_SIDECAR_FILENAME}:/recorder/{RECORDER_SIDECAR_FILENAME}:ro",
                "recorder_files:/recordings/files",
            ],
            "networks": [DEFAULT_NETWORK_NAME],
        }
        volumes["recorder_files"] = {}

    return {
        "services": services,
        "networks": {
            DEFAULT_NETWORK_NAME: {
                "driver": "bridge",
            }
        },
        "volumes": volumes,
    }


def render_compose_yaml(
    project: ProjectConfig,
    *,
    project_dir: Path | None = None,
    http_port: int = 80,
    https_port: int = 443,
    caddyfile_path: str = "./Caddyfile",
    pki_volume: str = DEFAULT_PKI_VOLUME,
    bind_host: str | None = None,
    include_env_file: bool = False,
    env_secrets_path: str = "../.env.secrets",
    toxiproxy_admin_port: int | None = None,
    mailpit_smtp_port: int | None = None,
    mailpit_web_port: int | None = None,
) -> str:
    """Serialize the generated Compose v2 dict strictly via `yaml.safe_dump` with LF endings."""
    compose_dict = build_compose_dict(
        project,
        project_dir=project_dir,
        http_port=http_port,
        https_port=https_port,
        caddyfile_path=caddyfile_path,
        pki_volume=pki_volume,
        bind_host=bind_host,
        include_env_file=include_env_file,
        env_secrets_path=env_secrets_path,
        toxiproxy_admin_port=toxiproxy_admin_port,
        mailpit_smtp_port=mailpit_smtp_port,
        mailpit_web_port=mailpit_web_port,
    )
    header = (
        "# Generated by LocalProd (do not commit runtime/docker-compose.yml; "
        "edit settings in Web UI or .localprod/project.yaml)\n"
    )
    dumped = yaml.safe_dump(compose_dict, sort_keys=False, allow_unicode=True)
    normalized = dumped.replace("\r\n", "\n")
    return header + normalized


def write_runtime_configs(
    project: ProjectConfig,
    runtime_dir: Path,
    *,
    project_dir: Path | None = None,
    http_port: int = 80,
    https_port: int = 443,
    lan_ip: str | None = None,
    upstream_override: str | None = None,
    pki_volume: str = DEFAULT_PKI_VOLUME,
    bind_host: str | None = None,
    include_env_file: bool = False,
    env_secrets_path: str = "../.env.secrets",
    enable_global_pki: bool = True,
    toxiproxy_admin_port: int | None = None,
    mailpit_smtp_port: int | None = None,
    mailpit_web_port: int | None = None,
) -> dict[str, Path]:
    """Write `Caddyfile` and `docker-compose.yml` into `runtime_dir` with UTF-8 LF line endings."""
    resolved_dir = Path(runtime_dir).expanduser().resolve(strict=False)
    resolved_dir.mkdir(parents=True, exist_ok=True)

    caddyfile_out = safe_join(resolved_dir, "Caddyfile")
    compose_out = safe_join(resolved_dir, "docker-compose.yml")

    caddyfile_text = render_caddyfile(
        project,
        upstream_override=upstream_override,
        http_port=80,
        https_port=443,
        lan_ip=lan_ip,
        enable_global_pki=enable_global_pki,
    )
    compose_text = render_compose_yaml(
        project,
        project_dir=project_dir,
        http_port=http_port,
        https_port=https_port,
        caddyfile_path="./Caddyfile",
        pki_volume=pki_volume,
        bind_host=bind_host,
        include_env_file=include_env_file,
        env_secrets_path=env_secrets_path,
        toxiproxy_admin_port=toxiproxy_admin_port,
        mailpit_smtp_port=mailpit_smtp_port,
        mailpit_web_port=mailpit_web_port,
    )

    with caddyfile_out.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(caddyfile_text)
    with compose_out.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(compose_text)

    written: dict[str, Path] = {
        "caddyfile": caddyfile_out,
        "compose": compose_out,
    }
    if any(str(p).strip().lower() == "recorder" for p in project.profiles):
        written["recorder_script"] = write_recorder_sidecar_script(resolved_dir)
    return written
