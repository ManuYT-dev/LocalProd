"""Docker Compose v2 lifecycle orchestration, live cgroup telemetry, logs, and resource updates."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
import threading
from collections.abc import AsyncIterator, Callable, Sequence
from pathlib import Path
from typing import Any, Final

from localprod.config.compose import (
    DEFAULT_PKI_VOLUME,
    write_runtime_configs,
)
from localprod.config.detect import detect_project, write_build_files
from localprod.config.paths import (
    get_localprod_home,
    safe_join,
    validate_project_path,
    validate_slug,
)
from localprod.config.store import ENV_SECRETS_FILENAME, ProjectStore, parse_env_secrets
from localprod.models import ProjectConfig, ServiceState

WINDOWS_COMPOSE_FALLBACK: Final[Path] = Path(
    r"C:\Program Files\Docker\cli-plugins\docker-compose.exe"
)
COMPOSE_PROJECT_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,62}\Z")
SERVICE_TOKEN_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,31}\Z")
MEM_VALUE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\A([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B)\Z",
    re.IGNORECASE,
)

KNOWN_COMPOSE_SERVICES: Final[frozenset[str]] = frozenset(
    {"caddy", "app", "worker", "postgres", "redis", "mailpit", "toxiproxy", "recorder", "pyspy"}
)

CommandRunner = Callable[[list[str], float], subprocess.CompletedProcess[str]]
PopenFactory = Callable[[list[str]], subprocess.Popen[str]]


class DockerError(RuntimeError):
    """Typed error raised when a Docker Engine or Compose v2 CLI invocation fails."""

    def __init__(
        self,
        message: str,
        *,
        cmd: Sequence[str] | None = None,
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.cmd: list[str] = list(cmd) if cmd is not None else []
        self.returncode: int | None = returncode
        self.stdout: str = stdout
        self.stderr: str = stderr


def _default_run_command(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
    """Execute an external CLI command safely with `shell=False` and UTF-8 output capture."""
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=timeout_s,
        check=False,
    )


def _default_popen(cmd: list[str]) -> subprocess.Popen[str]:
    """Launch a line-buffered streaming subprocess with `shell=False`."""
    return subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        shell=False,
    )


def compose_project_name(slug: str) -> str:
    """Compute the canonical Compose project identifier (`localprod_<slug>`) for a project slug."""
    valid_slug = validate_slug(slug)
    return f"localprod_{valid_slug}"


def validate_compose_project_name(compose_project: str) -> str:
    """Validate a Compose project identifier (`-p`) against option or shell injection."""
    if not isinstance(compose_project, str) or not COMPOSE_PROJECT_PATTERN.fullmatch(
        compose_project
    ):
        raise ValueError(
            f"Invalid Compose project name {compose_project!r}: "
            "must match ^[a-z0-9][a-z0-9_-]{0,62}$"
        )
    return compose_project


def resolve_compose_cmd(
    *,
    command_runner: CommandRunner = _default_run_command,
    platform_name: str | None = None,
    windows_compose_fallback: Path = WINDOWS_COMPOSE_FALLBACK,
    timeout_s: float = 5.0,
) -> list[str]:
    """Resolve the working Docker Compose v2 command prefix (`docker compose` or plugin `.exe`)."""
    active_platform = platform_name if platform_name is not None else sys.platform

    try:
        primary = command_runner(["docker", "compose", "version", "--short"], timeout_s)
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired):
        primary = None

    if primary is not None and primary.returncode == 0 and primary.stdout.strip():
        return ["docker", "compose"]

    if active_platform == "win32" and windows_compose_fallback.is_file():
        fallback_exe = str(windows_compose_fallback)
        try:
            fallback = command_runner([fallback_exe, "version", "--short"], timeout_s)
        except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired):
            fallback = None
        if fallback is not None and fallback.returncode == 0 and fallback.stdout.strip():
            return [fallback_exe]

    raise DockerError("Docker Compose v2 CLI plugin is not available on this host.")


def _parse_json_lines_or_array(raw_stdout: str) -> list[dict[str, Any]]:
    """Parse Docker `--format '{{json .}}'` / `--format json` NDJSON or JSON array output."""
    stripped = raw_stdout.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        return []

    records: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        parsed_line = json.loads(candidate)
        if isinstance(parsed_line, dict):
            records.append(parsed_line)
    return records


def _parse_labels_string(raw_labels: Any) -> dict[str, str]:
    """Parse a comma-separated `docker ps` `Labels` field into a key/value dict."""
    if isinstance(raw_labels, dict):
        return {str(k): str(v) for k, v in raw_labels.items()}
    if not isinstance(raw_labels, str) or not raw_labels.strip():
        return {}
    result: dict[str, str] = {}
    for pair in raw_labels.split(","):
        if "=" not in pair:
            continue
        key, val = pair.split("=", 1)
        result[key.strip()] = val.strip()
    return result


def _parse_cpu_percent(raw_cpu: Any) -> float:
    """Parse a `docker stats` `CPUPerc` string (e.g. `'14.25%'`) into a non-negative float."""
    if isinstance(raw_cpu, (int, float)) and not isinstance(raw_cpu, bool):
        return max(0.0, round(float(raw_cpu), 2))
    if not isinstance(raw_cpu, str):
        return 0.0
    cleaned = raw_cpu.strip().rstrip("%").strip()
    if not cleaned or cleaned == "--":
        return 0.0
    try:
        return max(0.0, round(float(cleaned), 2))
    except ValueError:
        return 0.0


def _parse_memory_mb(raw_mem_usage: Any) -> float:
    """Parse active usage from `docker stats` `MemUsage` (e.g. `'42.5MiB / 2GiB'`) in MiB."""
    if isinstance(raw_mem_usage, (int, float)) and not isinstance(raw_mem_usage, bool):
        return max(0.0, round(float(raw_mem_usage), 2))
    if not isinstance(raw_mem_usage, str):
        return 0.0
    used_part = raw_mem_usage.split("/", 1)[0].strip()
    if not used_part or used_part == "--":
        return 0.0
    match = MEM_VALUE_PATTERN.fullmatch(used_part)
    if match is None:
        return 0.0

    amount = float(match.group(1))
    unit = match.group(2).lower()
    factors_to_mib: dict[str, float] = {
        "b": 1.0 / (1024.0 * 1024.0),
        "kib": 1.0 / 1024.0,
        "kb": 1000.0 / (1024.0 * 1024.0),
        "mib": 1.0,
        "mb": 1_000_000.0 / (1024.0 * 1024.0),
        "gib": 1024.0,
        "gb": 1_000_000_000.0 / (1024.0 * 1024.0),
        "tib": 1024.0 * 1024.0,
        "tb": 1_000_000_000_000.0 / (1024.0 * 1024.0),
    }
    factor = factors_to_mib.get(unit, 0.0)
    return max(0.0, round(amount * factor, 2))


def _parse_cpu_stat_throttled(raw_cpu_stat: str) -> bool:
    """Parse Linux cgroup v2 `cpu.stat` text and return True when `nr_throttled > 0`."""
    for raw_line in raw_cpu_stat.splitlines():
        parts = raw_line.strip().split()
        if len(parts) == 2 and parts[0] in {"nr_throttled", "throttled_usec", "throttled_time"}:
            try:
                if int(parts[1]) > 0:
                    return True
            except ValueError:
                continue
    return False


class DockerManager:
    """Manages Docker Compose v2 stack lifecycles, cgroup telemetry, SSE logs, and live limits."""

    def __init__(
        self,
        *,
        localprod_home: Path | None = None,
        project_store: ProjectStore | None = None,
        command_runner: CommandRunner | None = None,
        popen_factory: PopenFactory | None = None,
        platform_name: str | None = None,
        windows_compose_fallback: Path = WINDOWS_COMPOSE_FALLBACK,
        default_timeout_s: float = 60.0,
        up_timeout_s: float = 300.0,
        probe_cgroup_throttling: bool = True,
    ) -> None:
        """Initialize `DockerManager` with injectable CLI runner and isolated home state."""
        self.localprod_home: Path = get_localprod_home(localprod_home)
        self._project_store: ProjectStore | None = project_store
        self._runner: CommandRunner = (
            command_runner if command_runner is not None else _default_run_command
        )
        self._popen_factory: PopenFactory = (
            popen_factory if popen_factory is not None else _default_popen
        )
        self._platform_name: str = platform_name if platform_name is not None else sys.platform
        self._windows_compose_fallback: Path = windows_compose_fallback
        self.default_timeout_s: float = float(default_timeout_s)
        self.up_timeout_s: float = float(up_timeout_s)
        self.probe_cgroup_throttling: bool = probe_cgroup_throttling

        self._lock = threading.Lock()
        self._compose_cmd_cache: list[str] | None = None
        self._runtime_dirs: dict[str, Path] = {}
        self._slug_compose_projects: dict[str, str] = {}
        self._active_compose_project: str | None = None

    def resolve_compose_cmd(self) -> list[str]:
        """Resolve and cache the host's Docker Compose v2 command prefix."""
        with self._lock:
            if self._compose_cmd_cache is not None:
                return list(self._compose_cmd_cache)
        resolved = resolve_compose_cmd(
            command_runner=self._runner,
            platform_name=self._platform_name,
            windows_compose_fallback=self._windows_compose_fallback,
        )
        with self._lock:
            self._compose_cmd_cache = list(resolved)
        return list(resolved)

    def compose_project_name(self, slug: str) -> str:
        """Return the canonical Compose project name (`localprod_<slug>`) for `slug`."""
        return compose_project_name(slug)

    def resolve_compose_project(self, slug: str) -> str:
        """Return the tracked active Compose project for `slug`, or canonical `localprod_<slug>`."""
        valid_slug = validate_slug(slug)
        with self._lock:
            tracked = self._slug_compose_projects.get(valid_slug)
        if tracked is not None:
            return tracked
        return self.compose_project_name(valid_slug)

    def find_running_container_id(
        self,
        slug: str,
        service: str,
        *,
        profiles: Sequence[str] | None = None,
        compose_project: str | None = None,
    ) -> str:
        """Locate the running container ID for `(slug, service)` via Compose project labels."""
        target_cp = (
            validate_compose_project_name(compose_project)
            if compose_project is not None
            else self.resolve_compose_project(slug)
        )
        target_svc = self._resolve_compose_service(service, profiles=profiles)
        return self._find_container_id(target_cp, target_svc, include_stopped=False)

    def _collect_secret_values_for_redaction(self, slug: str | None = None) -> list[str]:
        """Collect secret values strictly in memory for redacting logs and error messages."""
        if self._project_store is None:
            return []

        candidate_slugs: list[str] = []
        if slug:
            candidate_slugs.append(slug)
        else:
            try:
                candidate_slugs.extend(p.slug for p in self._project_store.list_projects())
            except Exception:
                return []

        secrets_found: list[str] = []
        for item_slug in candidate_slugs:
            try:
                for key in self._project_store.read_secret_keys(item_slug):
                    val = self._project_store.reveal_secret(item_slug, key)
                    if val and len(val) >= 4:
                        secrets_found.append(val)
            except (KeyError, ValueError, OSError):
                continue
        # Replace longest secrets first so overlapping substrings scrub completely.
        return sorted(set(secrets_found), key=len, reverse=True)

    def _redact_text(self, text: str, extra_secrets: Sequence[str] | None = None) -> str:
        """Scrub known `.env.secrets` values from command stdout/stderr or container logs."""
        if not text:
            return text
        scrubbed = text
        candidates = list(extra_secrets or []) + self._collect_secret_values_for_redaction()
        for secret in sorted(set(candidates), key=len, reverse=True):
            if secret and len(secret) >= 4 and secret in scrubbed:
                scrubbed = scrubbed.replace(secret, "[REDACTED]")
        return scrubbed

    def _run(
        self,
        cmd: list[str],
        *,
        timeout_s: float | None = None,
        extra_secrets: Sequence[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run `cmd` (`shell=False`) and raise `DockerError` with scrubbed diagnostics on fail."""
        effective_timeout = timeout_s if timeout_s is not None else self.default_timeout_s
        try:
            completed = self._runner(cmd, effective_timeout)
        except FileNotFoundError as exc:
            raise DockerError(
                f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
                cmd=cmd,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise DockerError(
                f"Docker command timed out after {effective_timeout:g}s: {' '.join(cmd[:4])}",
                cmd=cmd,
            ) from exc
        except OSError as exc:
            raise DockerError(
                f"OS error while invoking Docker CLI ({cmd[0]!r}): {exc}",
                cmd=cmd,
            ) from exc

        if completed.returncode != 0:
            safe_stdout = self._redact_text(completed.stdout or "", extra_secrets=extra_secrets)
            safe_stderr = self._redact_text(completed.stderr or "", extra_secrets=extra_secrets)
            detail = (safe_stderr.strip() or safe_stdout.strip() or f"exit {completed.returncode}")
            raise DockerError(
                f"Docker command failed (exit {completed.returncode}): {detail}",
                cmd=cmd,
                returncode=completed.returncode,
                stdout=safe_stdout,
                stderr=safe_stderr,
            )
        return completed

    def _try_run(
        self,
        cmd: list[str],
        *,
        timeout_s: float = 5.0,
    ) -> subprocess.CompletedProcess[str] | None:
        """Run `cmd` best-effort, returning `None` on binary absence, timeout, or non-zero exit."""
        try:
            res = self._runner(cmd, timeout_s)
        except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired):
            return None
        if res.returncode != 0:
            return None
        return res

    def _resolve_compose_service(
        self,
        service: str,
        *,
        profiles: Sequence[str] | None = None,
    ) -> str:
        """Map a UI service ID (`proxy`, `db`, `app`, ...) onto its Compose service key."""
        if not isinstance(service, str):
            raise ValueError(f"Invalid service identifier: {service!r}")
        normalized = service.strip().lower()
        if not SERVICE_TOKEN_PATTERN.fullmatch(normalized):
            raise ValueError(f"Invalid service identifier: {service!r}")

        if normalized == "proxy":
            return "caddy"
        if normalized == "db":
            active_profiles = {p.strip().lower() for p in (profiles or [])}
            if "redis" in active_profiles and "postgres" not in active_profiles:
                return "redis"
            return "postgres"
        if normalized in KNOWN_COMPOSE_SERVICES:
            return normalized
        raise ValueError(f"Unsupported LocalProd service: {service!r}")

    def resolve_runtime_dir(
        self,
        project: ProjectConfig,
        *,
        project_dir: Path | None = None,
        runtime_dir: Path | None = None,
    ) -> tuple[Path | None, Path]:
        """Resolve `(project_dir, runtime_dir)` for Managed Mode vs. Attach Mode."""
        resolved_project_dir: Path | None = None
        if project_dir is not None:
            resolved_project_dir = Path(project_dir).expanduser().resolve(strict=False)
        elif project.mode == "managed" and project.path:
            resolved_project_dir = validate_project_path(project.path)

        if runtime_dir is not None:
            resolved_runtime_dir = Path(runtime_dir).expanduser().resolve(strict=False)
        elif project.mode == "managed" and resolved_project_dir is not None:
            resolved_runtime_dir = safe_join(resolved_project_dir, ".localprod", "runtime")
        else:
            resolved_runtime_dir = safe_join(
                self.localprod_home,
                "projects",
                validate_slug(project.slug),
                "runtime",
            )
        return resolved_project_dir, resolved_runtime_dir

    def _compose_file_args(
        self,
        compose_project: str,
        runtime_dir: Path | None,
    ) -> list[str]:
        """Return `['-f', '<runtime_dir>/docker-compose.yml']` when present on disk."""
        candidate_dir = runtime_dir
        if candidate_dir is None:
            with self._lock:
                candidate_dir = self._runtime_dirs.get(compose_project)
        if candidate_dir is None:
            return []
        compose_file = Path(candidate_dir).expanduser().resolve(strict=False) / "docker-compose.yml"
        if compose_file.is_file():
            return ["-f", str(compose_file)]
        return []

    def _ensure_managed_dockerfile(
        self,
        project: ProjectConfig,
        project_dir: Path | None,
    ) -> None:
        """Auto-generate `Dockerfile.prod` when Managed Mode uses LocalProd's generic builder."""
        if project.mode != "managed" or project.use_custom_dockerfile or project_dir is None:
            return
        if not project_dir.is_dir():
            return
        dockerfile_prod = project_dir / "Dockerfile.prod"
        if dockerfile_prod.is_file():
            return
        detection = detect_project(project_dir)
        write_build_files(
            project_dir,
            detection,
            apt_packages=project.apt_packages,
            app_port=project.app_port,
            start_cmd=project.start_cmd or None,
        )

    def up(
        self,
        project: ProjectConfig,
        *,
        project_dir: Path | None = None,
        runtime_dir: Path | None = None,
        http_port: int = 80,
        https_port: int = 443,
        compose_project: str | None = None,
        build: bool = True,
        pki_volume: str = DEFAULT_PKI_VOLUME,
        bind_host: str | None = None,
        lan_ip: str | None = None,
        profiles: list[str] | None = None,
        toxiproxy_admin_port: int | None = None,
        mailpit_smtp_port: int | None = None,
        mailpit_web_port: int | None = None,
    ) -> list[ServiceState]:
        """Render runtime Compose/Caddy configs, launch stack (`up -d`), and return telemetry."""
        if (
            project.mode == "managed"
            and not project.workspace_trusted
            and (project.pre_start_cmd.strip() or project.start_cmd.strip())
        ):
            raise DockerError(
                f"Workspace trust approval is required before starting {project.slug!r}."
            )

        effective_project = (
            project.model_copy(update={"profiles": list(profiles)})
            if profiles is not None
            else project
        )
        target_cp = (
            validate_compose_project_name(compose_project)
            if compose_project is not None
            else self.compose_project_name(effective_project.slug)
        )
        resolved_project_dir, resolved_runtime_dir = self.resolve_runtime_dir(
            effective_project,
            project_dir=project_dir,
            runtime_dir=runtime_dir,
        )

        if build:
            self._ensure_managed_dockerfile(effective_project, resolved_project_dir)

        secrets_candidate = resolved_runtime_dir.parent / ENV_SECRETS_FILENAME
        include_env_file = secrets_candidate.is_file()
        extra_secrets: list[str] = []
        if include_env_file:
            try:
                parsed_secrets = parse_env_secrets(secrets_candidate.read_text(encoding="utf-8"))
                extra_secrets = [v for v in parsed_secrets.values() if len(v) >= 4]
            except OSError:
                extra_secrets = []

        written = write_runtime_configs(
            effective_project,
            resolved_runtime_dir,
            project_dir=resolved_project_dir,
            http_port=http_port,
            https_port=https_port,
            lan_ip=lan_ip,
            pki_volume=pki_volume,
            bind_host=bind_host,
            include_env_file=include_env_file,
            env_secrets_path=f"../{ENV_SECRETS_FILENAME}",
            enable_global_pki=(pki_volume == DEFAULT_PKI_VOLUME),
            toxiproxy_admin_port=toxiproxy_admin_port,
            mailpit_smtp_port=mailpit_smtp_port,
            mailpit_web_port=mailpit_web_port,
        )

        compose_cmd = self.resolve_compose_cmd()
        cmd = [
            *compose_cmd,
            "-p",
            target_cp,
            "-f",
            str(written["compose"]),
            "up",
            "-d",
        ]
        if build and effective_project.mode == "managed":
            cmd.append("--build")

        self._run(cmd, timeout_s=self.up_timeout_s, extra_secrets=extra_secrets)

        with self._lock:
            self._runtime_dirs[target_cp] = resolved_runtime_dir
            self._slug_compose_projects[effective_project.slug] = target_cp
            if not target_cp.startswith("localprod_test_"):
                self._active_compose_project = target_cp

        return self.get_service_states(effective_project, compose_project=target_cp)

    def stop(
        self,
        compose_project: str,
        *,
        runtime_dir: Path | None = None,
        remove_volumes: bool = False,
        remove_orphans: bool = False,
    ) -> None:
        """Stop all running containers in `compose_project` (or tear down if volume removal set)."""
        valid_cp = validate_compose_project_name(compose_project)
        if remove_volumes or remove_orphans:
            self.down(
                valid_cp,
                runtime_dir=runtime_dir,
                remove_volumes=remove_volumes,
                remove_orphans=remove_orphans,
            )
            return

        compose_cmd = self.resolve_compose_cmd()
        file_args = self._compose_file_args(valid_cp, runtime_dir)
        self._run([*compose_cmd, "-p", valid_cp, *file_args, "stop"])

        with self._lock:
            if self._active_compose_project == valid_cp:
                self._active_compose_project = None

    def down(
        self,
        compose_project: str,
        *,
        runtime_dir: Path | None = None,
        remove_volumes: bool = True,
        remove_orphans: bool = True,
    ) -> None:
        """Tear down containers, networks, and optional named volumes for `compose_project`."""
        valid_cp = validate_compose_project_name(compose_project)
        compose_cmd = self.resolve_compose_cmd()
        file_args = self._compose_file_args(valid_cp, runtime_dir)
        cmd = [*compose_cmd, "-p", valid_cp, *file_args, "down"]
        if remove_volumes:
            cmd.append("-v")
        if remove_orphans:
            cmd.append("--remove-orphans")

        self._run(cmd)

        with self._lock:
            self._runtime_dirs.pop(valid_cp, None)
            stale_slugs = [
                key
                for key, mapped_cp in self._slug_compose_projects.items()
                if mapped_cp == valid_cp
            ]
            for stale_slug in stale_slugs:
                self._slug_compose_projects.pop(stale_slug, None)
            if self._active_compose_project == valid_cp:
                self._active_compose_project = None

    def _find_container_id(
        self,
        compose_project: str,
        compose_service: str,
        *,
        include_stopped: bool = True,
    ) -> str:
        """Locate the container ID for `(compose_project, compose_service)` via Compose labels."""
        valid_cp = validate_compose_project_name(compose_project)
        cmd = ["docker", "ps"]
        if include_stopped:
            cmd.append("-a")
        cmd.extend(
            [
                "--filter",
                f"label=com.docker.compose.project={valid_cp}",
                "--filter",
                f"label=com.docker.compose.service={compose_service}",
                "--format",
                "{{.ID}}",
            ]
        )
        completed = self._run(cmd, timeout_s=15.0)
        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        if not lines:
            raise DockerError(
                f"No container found for service {compose_service!r} in project {valid_cp!r}.",
                cmd=cmd,
            )
        return lines[0]

    def start_service(
        self,
        compose_project: str,
        service: str,
        *,
        runtime_dir: Path | None = None,
    ) -> None:
        """Start a single stopped service within `compose_project`."""
        valid_cp = validate_compose_project_name(compose_project)
        target_svc = self._resolve_compose_service(service)
        compose_cmd = self.resolve_compose_cmd()
        file_args = self._compose_file_args(valid_cp, runtime_dir)
        self._run([*compose_cmd, "-p", valid_cp, *file_args, "start", target_svc])

    def stop_service(
        self,
        compose_project: str,
        service: str,
        *,
        runtime_dir: Path | None = None,
        grace_period_s: int = 10,
    ) -> None:
        """Gracefully stop a single service via `SIGTERM` within `grace_period_s`."""
        valid_cp = validate_compose_project_name(compose_project)
        target_svc = self._resolve_compose_service(service)
        grace = max(0, int(grace_period_s))
        compose_cmd = self.resolve_compose_cmd()
        file_args = self._compose_file_args(valid_cp, runtime_dir)
        self._run([*compose_cmd, "-p", valid_cp, *file_args, "stop", "-t", str(grace), target_svc])

    def restart(
        self,
        compose_project: str,
        service: str,
        *,
        runtime_dir: Path | None = None,
        signal: str = "SIGTERM",
        grace_period_s: int = 10,
    ) -> None:
        """Restart `service` cleanly (`SIGTERM`) or abruptly (`SIGKILL` + `docker start`)."""
        valid_cp = validate_compose_project_name(compose_project)
        target_svc = self._resolve_compose_service(service)
        normalized_sig = signal.strip().upper()
        if normalized_sig not in {"SIGTERM", "SIGKILL"}:
            raise ValueError(f"Unsupported restart signal {signal!r}: expected SIGTERM or SIGKILL.")
        grace = max(0, int(grace_period_s))

        if normalized_sig == "SIGTERM":
            compose_cmd = self.resolve_compose_cmd()
            file_args = self._compose_file_args(valid_cp, runtime_dir)
            self._run(
                [
                    *compose_cmd,
                    "-p",
                    valid_cp,
                    *file_args,
                    "restart",
                    "-t",
                    str(grace),
                    target_svc,
                ]
            )
            return

        cid = self._find_container_id(valid_cp, target_svc, include_stopped=False)
        self._run(["docker", "kill", "--signal=SIGKILL", cid], timeout_s=15.0)
        self._run(["docker", "start", cid], timeout_s=30.0)

    def reload_caddy(
        self,
        compose_project: str,
        *,
        runtime_dir: Path | None = None,
        caddyfile_content: str | None = None,
    ) -> None:
        """Optionally update `Caddyfile` in-place (LF) and hot-reload Caddy without dropping TLS."""
        valid_cp = validate_compose_project_name(compose_project)
        target_runtime = runtime_dir
        if target_runtime is None:
            with self._lock:
                target_runtime = self._runtime_dirs.get(valid_cp)

        if caddyfile_content is not None:
            if target_runtime is None:
                raise ValueError("runtime_dir is required when updating caddyfile_content.")
            resolved_runtime = Path(target_runtime).expanduser().resolve(strict=False)
            resolved_runtime.mkdir(parents=True, exist_ok=True)
            caddyfile_path = safe_join(resolved_runtime, "Caddyfile")
            normalized_lf = caddyfile_content.replace("\r\n", "\n")
            # Truncate in-place rather than renaming so Docker single-file bind mounts stay synced.
            with caddyfile_path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(normalized_lf)

        caddy_cid = self._find_container_id(valid_cp, "caddy", include_stopped=False)
        self._run(
            ["docker", "exec", caddy_cid, "caddy", "reload", "--config", "/etc/caddy/Caddyfile"],
            timeout_s=20.0,
        )

    def list_running_compose_projects(self) -> list[str]:
        """Return currently running non-test `localprod_*` Compose project identifiers."""
        projects: list[str] = []
        res = self._try_run(
            ["docker", "ps", "--filter", "status=running", "--format", "{{json .}}"],
            timeout_s=10.0,
        )
        if res is not None and res.stdout.strip():
            try:
                rows = _parse_json_lines_or_array(res.stdout)
            except json.JSONDecodeError:
                rows = []
            for row in rows:
                labels = _parse_labels_string(row.get("Labels"))
                cp_name = labels.get("com.docker.compose.project", "").strip()
                if (
                    cp_name.startswith("localprod_")
                    and not cp_name.startswith("localprod_test_")
                    and COMPOSE_PROJECT_PATTERN.fullmatch(cp_name)
                    and cp_name not in projects
                ):
                    projects.append(cp_name)

        with self._lock:
            tracked = self._active_compose_project
        if (
            tracked is not None
            and not tracked.startswith("localprod_test_")
            and tracked not in projects
            and res is None
        ):
            projects.append(tracked)
        return projects

    def switch_active_stack(
        self,
        target_slug: str,
        stop_current: bool = False,
    ) -> dict[str, Any]:
        """Guard ports 80/443 when switching stacks; stop conflicting stack when `stop_current`."""
        valid_target = validate_slug(target_slug)
        target_cp = self.compose_project_name(valid_target)
        running_other = [
            cp for cp in self.list_running_compose_projects() if cp != target_cp
        ]

        if not running_other:
            return {
                "conflict": False,
                "current_slug": None,
                "stopped_slug": None,
                "target_slug": valid_target,
            }

        current_cp = running_other[0]
        current_slug = current_cp.removeprefix("localprod_")

        if not stop_current:
            return {
                "conflict": True,
                "current_slug": current_slug,
                "current_compose_project": current_cp,
                "target_slug": valid_target,
                "detail": (
                    f"Project {current_slug!r} is currently running on shared proxy ports. "
                    "Confirm 'Stop & Switch' (stop_current=true) to proceed."
                ),
            }

        for cp in running_other:
            with self._lock:
                known_runtime = self._runtime_dirs.get(cp)
            self.stop(cp, runtime_dir=known_runtime)

        return {
            "conflict": False,
            "current_slug": None,
            "stopped_slug": current_slug,
            "target_slug": valid_target,
        }

    def _probe_container_throttled(self, container_id: str) -> bool:
        """Best-effort check of cgroup v2 `/sys/fs/cgroup/cpu.stat` (`nr_throttled > 0`)."""
        if not self.probe_cgroup_throttling:
            return False
        res = self._try_run(
            ["docker", "exec", container_id, "cat", "/sys/fs/cgroup/cpu.stat"],
            timeout_s=3.0,
        )
        if res is None or not res.stdout:
            return False
        return _parse_cpu_stat_throttled(res.stdout)

    def _inspect_project_containers(
        self,
        compose_project: str,
    ) -> dict[str, dict[str, Any]]:
        """Query `docker ps -a`, `docker inspect`, and `docker stats` for `compose_project`."""
        ps_res = self._try_run(
            [
                "docker",
                "ps",
                "-a",
                "--filter",
                f"label=com.docker.compose.project={compose_project}",
                "--format",
                "{{json .}}",
            ],
            timeout_s=15.0,
        )
        if ps_res is None or not ps_res.stdout.strip():
            return {}

        try:
            ps_rows = _parse_json_lines_or_array(ps_res.stdout)
        except json.JSONDecodeError:
            return {}
        if not ps_rows:
            return {}

        ps_ids: list[str] = []
        ps_by_id: dict[str, dict[str, Any]] = {}
        for row in ps_rows:
            cid = str(row.get("ID") or row.get("Id") or "").strip()
            if cid:
                ps_ids.append(cid)
                ps_by_id[cid] = row
        if not ps_ids:
            return {}

        inspect_items: list[dict[str, Any]] = []
        inspect_res = self._try_run(["docker", "inspect", *ps_ids], timeout_s=15.0)
        if inspect_res is not None and inspect_res.stdout.strip():
            try:
                inspect_items = _parse_json_lines_or_array(inspect_res.stdout)
            except json.JSONDecodeError:
                inspect_items = []

        running_ids: list[str] = []
        telemetry_by_service: dict[str, dict[str, Any]] = {}
        full_id_to_service: dict[str, str] = {}

        if inspect_items:
            for item in inspect_items:
                full_id = str(item.get("Id") or "").strip()
                config = item.get("Config") if isinstance(item.get("Config"), dict) else {}
                labels = _parse_labels_string(config.get("Labels"))
                svc_name = labels.get("com.docker.compose.service", "").strip()
                if not svc_name:
                    continue

                state = item.get("State") if isinstance(item.get("State"), dict) else {}
                host_cfg = (
                    item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}
                )

                running = bool(state.get("Running", False))
                raw_status = str(state.get("Status") or "").strip().lower()
                raw_exit = state.get("ExitCode")
                exit_code = int(raw_exit) if isinstance(raw_exit, int) else None
                state_oom = bool(state.get("OOMKilled", False))
                oom_killed = state_oom or (not running and exit_code == 137)

                if running:
                    mapped_status = "running"
                    if full_id:
                        running_ids.append(full_id)
                elif raw_status == "restarting":
                    mapped_status = "starting"
                elif oom_killed or raw_status == "dead" or (
                    exit_code not in (None, 0, 143) and raw_status == "exited"
                ):
                    mapped_status = "error"
                else:
                    mapped_status = "stopped"

                nano_cpus = int(host_cfg.get("NanoCpus") or 0)
                cpu_quota = int(host_cfg.get("CpuQuota") or 0)
                cpu_period = int(host_cfg.get("CpuPeriod") or 0) or 100_000
                cpu_cap_pct: float | None = None
                if nano_cpus > 0:
                    cpu_cap_pct = round((nano_cpus / 1_000_000_000.0) * 100.0, 2)
                elif cpu_quota > 0:
                    cpu_cap_pct = round((cpu_quota / cpu_period) * 100.0, 2)

                mem_bytes = int(host_cfg.get("Memory") or 0)
                ram_cap_mb: float | None = (
                    round(mem_bytes / (1024.0 * 1024.0), 2) if mem_bytes > 0 else None
                )

                inspect_throttled = False
                cpu_stats = state.get("CpuThrottlingData")
                if isinstance(cpu_stats, dict) and int(cpu_stats.get("ThrottledPeriods") or 0) > 0:
                    inspect_throttled = True
                elif running and cpu_cap_pct is not None and full_id:
                    inspect_throttled = self._probe_container_throttled(full_id)

                if full_id:
                    full_id_to_service[full_id] = svc_name

                telemetry_by_service[svc_name] = {
                    "container_id": full_id,
                    "status": mapped_status,
                    "exit_code": exit_code,
                    "oom_killed": oom_killed,
                    "cpu_pct": 0.0,
                    "ram_mb": 0.0,
                    "cpu_cap_pct": cpu_cap_pct,
                    "ram_cap_mb": ram_cap_mb,
                    "throttled": inspect_throttled,
                }
        else:
            # Graceful fallback if `docker inspect` was unavailable.
            for cid, row in ps_by_id.items():
                labels = _parse_labels_string(row.get("Labels"))
                svc_name = labels.get("com.docker.compose.service", "").strip()
                if not svc_name:
                    continue
                raw_state = str(row.get("State") or "").strip().lower()
                is_running = raw_state == "running"
                if is_running:
                    running_ids.append(cid)
                full_id_to_service[cid] = svc_name
                telemetry_by_service[svc_name] = {
                    "container_id": cid,
                    "status": "running" if is_running else "stopped",
                    "exit_code": 0 if is_running else None,
                    "oom_killed": False,
                    "cpu_pct": 0.0,
                    "ram_mb": 0.0,
                    "cpu_cap_pct": None,
                    "ram_cap_mb": None,
                    "throttled": False,
                }

        if running_ids:
            stats_res = self._try_run(
                ["docker", "stats", "--no-stream", "--format", "{{json .}}", *running_ids],
                timeout_s=15.0,
            )
            if stats_res is not None and stats_res.stdout.strip():
                try:
                    stats_rows = _parse_json_lines_or_array(stats_res.stdout)
                except json.JSONDecodeError:
                    stats_rows = []
                for srow in stats_rows:
                    stat_id = str(srow.get("ID") or srow.get("Container") or "").strip()
                    matched_svc: str | None = None
                    if stat_id:
                        for full_id, svc_name in full_id_to_service.items():
                            if full_id.startswith(stat_id) or stat_id.startswith(full_id):
                                matched_svc = svc_name
                                break
                    if matched_svc is None:
                        raw_name = str(srow.get("Name") or "").strip()
                        for svc_name in telemetry_by_service:
                            if f"-{svc_name}-" in raw_name or raw_name.endswith(f"_{svc_name}_1"):
                                matched_svc = svc_name
                                break
                    if matched_svc and matched_svc in telemetry_by_service:
                        telemetry_by_service[matched_svc]["cpu_pct"] = _parse_cpu_percent(
                            srow.get("CPUPerc")
                        )
                        telemetry_by_service[matched_svc]["ram_mb"] = _parse_memory_mb(
                            srow.get("MemUsage")
                        )

        return telemetry_by_service

    def get_service_states(
        self,
        project: ProjectConfig,
        compose_project: str | None = None,
    ) -> list[ServiceState]:
        """Build `ServiceState` rows combining project configuration with live Docker telemetry."""
        target_cp = (
            validate_compose_project_name(compose_project)
            if compose_project is not None
            else self.compose_project_name(project.slug)
        )
        live = self._inspect_project_containers(target_cp)

        is_unlimited = project.mode == "attach" or project.resources.preset == "unlimited"
        cfg_cpu_cap = (
            round(project.resources.cpus * 100.0, 2)
            if (not is_unlimited and project.resources.cpus is not None)
            else None
        )
        cfg_ram_cap = (
            float(project.resources.memory_mb)
            if (not is_unlimited and project.resources.memory_mb is not None)
            else None
        )

        rows: list[ServiceState] = []

        # 1. Proxy & SSL (Caddy)
        caddy_info = live.get("caddy")
        rows.append(
            ServiceState(
                id="proxy",
                name="Proxy & SSL (Caddy)",
                role="proxy",
                status=caddy_info["status"] if caddy_info else "stopped",
                port=443,
                cpu_pct=caddy_info["cpu_pct"] if caddy_info else 0.0,
                cpu_cap_pct=caddy_info["cpu_cap_pct"] if caddy_info else None,
                ram_mb=caddy_info["ram_mb"] if caddy_info else 0.0,
                ram_cap_mb=caddy_info["ram_cap_mb"] if caddy_info else None,
                oom_killed=caddy_info["oom_killed"] if caddy_info else False,
                exit_code=caddy_info["exit_code"] if caddy_info else None,
                throttled=caddy_info["throttled"] if caddy_info else False,
                throttling_mode=project.throttling_mode,
                lan_access=project.lan_access,
                optional=False,
            )
        )

        # 2. Your App (Managed container vs. external Attach Mode target)
        fw_label = project.framework.title() if project.framework else "App"
        if project.mode == "attach":
            rows.append(
                ServiceState(
                    id="app",
                    name=f"Your App ({fw_label} — Attach)",
                    role="app",
                    status="disabled",
                    port=project.app_port,
                    cpu_pct=0.0,
                    cpu_cap_pct=None,
                    ram_mb=0.0,
                    ram_cap_mb=None,
                    oom_killed=False,
                    exit_code=None,
                    throttled=False,
                    optional=False,
                )
            )
        else:
            app_info = live.get("app")
            rows.append(
                ServiceState(
                    id="app",
                    name=f"Your App ({fw_label})",
                    role="app",
                    status=app_info["status"] if app_info else "stopped",
                    port=project.app_port,
                    cpu_pct=app_info["cpu_pct"] if app_info else 0.0,
                    cpu_cap_pct=(
                        app_info["cpu_cap_pct"]
                        if (app_info and app_info["cpu_cap_pct"] is not None)
                        else cfg_cpu_cap
                    ),
                    ram_mb=app_info["ram_mb"] if app_info else 0.0,
                    ram_cap_mb=(
                        app_info["ram_cap_mb"]
                        if (app_info and app_info["ram_cap_mb"] is not None)
                        else cfg_ram_cap
                    ),
                    oom_killed=app_info["oom_killed"] if app_info else False,
                    exit_code=app_info["exit_code"] if app_info else None,
                    throttled=app_info["throttled"] if app_info else False,
                    optional=False,
                )
            )

        enabled_profiles = {p.strip().lower() for p in project.profiles}

        # 3. Background Worker (optional profile, Managed Mode)
        if ("worker" in enabled_profiles and project.mode == "managed") or "worker" in live:
            worker_info = live.get("worker")
            rows.append(
                ServiceState(
                    id="worker",
                    name="Background Worker",
                    role="worker",
                    status=worker_info["status"] if worker_info else "stopped",
                    port=None,
                    cpu_pct=worker_info["cpu_pct"] if worker_info else 0.0,
                    cpu_cap_pct=(
                        worker_info["cpu_cap_pct"]
                        if (worker_info and worker_info["cpu_cap_pct"] is not None)
                        else cfg_cpu_cap
                    ),
                    ram_mb=worker_info["ram_mb"] if worker_info else 0.0,
                    ram_cap_mb=(
                        worker_info["ram_cap_mb"]
                        if (worker_info and worker_info["ram_cap_mb"] is not None)
                        else cfg_ram_cap
                    ),
                    oom_killed=worker_info["oom_killed"] if worker_info else False,
                    exit_code=worker_info["exit_code"] if worker_info else None,
                    throttled=worker_info["throttled"] if worker_info else False,
                    optional=True,
                )
            )

        # 4. Database & Cache (optional postgres / redis profiles)
        has_pg = "postgres" in enabled_profiles or "postgres" in live
        has_redis = "redis" in enabled_profiles or "redis" in live
        if has_pg or has_redis:
            db_info = live.get("postgres") if has_pg else live.get("redis")
            db_label = (
                "Database & Cache (Postgres / Redis)"
                if (has_pg and has_redis)
                else ("Database (Postgres)" if has_pg else "Cache (Redis)")
            )
            rows.append(
                ServiceState(
                    id="db",
                    name=db_label,
                    role="db",
                    status=db_info["status"] if db_info else "stopped",
                    port=5432 if has_pg else 6379,
                    cpu_pct=db_info["cpu_pct"] if db_info else 0.0,
                    cpu_cap_pct=db_info["cpu_cap_pct"] if db_info else None,
                    ram_mb=db_info["ram_mb"] if db_info else 0.0,
                    ram_cap_mb=db_info["ram_cap_mb"] if db_info else None,
                    oom_killed=db_info["oom_killed"] if db_info else False,
                    exit_code=db_info["exit_code"] if db_info else None,
                    throttled=db_info["throttled"] if db_info else False,
                    optional=True,
                )
            )

        # 5. Mailpit Email Sink (optional profile)
        if "mailpit" in enabled_profiles or "mailpit" in live:
            mp_info = live.get("mailpit")
            rows.append(
                ServiceState(
                    id="mailpit",
                    name="Email Sink (Mailpit)",
                    role="mailpit",
                    status=mp_info["status"] if mp_info else "stopped",
                    port=8025,
                    cpu_pct=mp_info["cpu_pct"] if mp_info else 0.0,
                    cpu_cap_pct=mp_info["cpu_cap_pct"] if mp_info else None,
                    ram_mb=mp_info["ram_mb"] if mp_info else 0.0,
                    ram_cap_mb=mp_info["ram_cap_mb"] if mp_info else None,
                    oom_killed=mp_info["oom_killed"] if mp_info else False,
                    exit_code=mp_info["exit_code"] if mp_info else None,
                    throttled=mp_info["throttled"] if mp_info else False,
                    optional=True,
                )
            )

        return rows

    def get_logs(
        self,
        compose_project: str,
        service: str,
        tail: int = 200,
        *,
        runtime_dir: Path | None = None,
    ) -> list[str]:
        """Return a redacted snapshot of the last `tail` log lines for `service`."""
        valid_cp = validate_compose_project_name(compose_project)
        target_svc = self._resolve_compose_service(service)
        clamped_tail = max(1, min(5000, int(tail)))
        compose_cmd = self.resolve_compose_cmd()
        file_args = self._compose_file_args(valid_cp, runtime_dir)

        cmd = [
            *compose_cmd,
            "-p",
            valid_cp,
            *file_args,
            "logs",
            "--no-color",
            "--no-log-prefix",
            "--tail",
            str(clamped_tail),
            target_svc,
        ]
        completed = self._try_run(cmd, timeout_s=15.0)
        if completed is None:
            return []
        combined = completed.stdout or ""
        return [self._redact_text(line) for line in combined.splitlines()]

    async def stream_logs(
        self,
        compose_project: str,
        service: str,
        tail: int = 200,
        *,
        runtime_dir: Path | None = None,
    ) -> AsyncIterator[str]:
        """Stream redacted log lines via `docker compose logs -f`, cleaning up on disconnect."""
        valid_cp = validate_compose_project_name(compose_project)
        target_svc = self._resolve_compose_service(service)
        clamped_tail = max(1, min(5000, int(tail)))
        compose_cmd = self.resolve_compose_cmd()
        file_args = self._compose_file_args(valid_cp, runtime_dir)

        cmd = [
            *compose_cmd,
            "-p",
            valid_cp,
            *file_args,
            "logs",
            "-f",
            "--no-color",
            "--no-log-prefix",
            "--tail",
            str(clamped_tail),
            target_svc,
        ]

        try:
            proc = self._popen_factory(cmd)
        except (FileNotFoundError, OSError) as exc:
            raise DockerError(
                f"Failed to launch Docker log stream for {target_svc!r}: {exc}",
                cmd=cmd,
            ) from exc

        try:
            if proc.stdout is None:
                return
            while True:
                raw_line = await asyncio.to_thread(proc.stdout.readline)
                if not raw_line:
                    break
                yield self._redact_text(raw_line.rstrip("\r\n"))
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    await asyncio.to_thread(proc.wait, 2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        await asyncio.to_thread(proc.wait, 2.0)
                    except subprocess.TimeoutExpired:
                        pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

    def _detect_docker_ostype(self) -> str:
        """Query Docker Engine `{{.OSType}}` (`linux` or `windows`), defaulting to `linux`."""
        res = self._try_run(["docker", "info", "--format", "{{.OSType}}"], timeout_s=5.0)
        if res is None or not res.stdout.strip():
            return "linux"
        return res.stdout.strip().splitlines()[0].strip().lower() or "linux"

    def _persist_updated_resources(
        self,
        *,
        compose_project: str,
        project_slug: str | None,
        cpus: float | None,
        memory_mb: int | None,
        swap_lock: bool,
    ) -> ProjectConfig | None:
        """Persist updated CPU/RAM/Swap-Lock limits back to `ProjectStore` when registered."""
        if self._project_store is None:
            return None

        slug = project_slug
        if slug is None and compose_project.startswith("localprod_"):
            candidate = compose_project.removeprefix("localprod_")
            try:
                slug = validate_slug(candidate)
            except ValueError:
                slug = None
        if slug is None:
            return None

        try:
            existing = self._project_store.get_project(slug, mask_secrets=True)
        except (KeyError, FileNotFoundError, ValueError):
            return None

        next_cpus = cpus if cpus is not None else existing.resources.cpus
        next_mem = memory_mb if memory_mb is not None else existing.resources.memory_mb
        next_preset = "unlimited" if (next_cpus is None and next_mem is None) else "custom"
        updated_resources = existing.resources.model_copy(
            update={
                "preset": next_preset,
                "cpus": next_cpus,
                "memory_mb": next_mem,
                "swap_lock": swap_lock,
            }
        )
        return self._project_store.save_project(
            existing.model_copy(update={"resources": updated_resources})
        )

    def update_container_resources(
        self,
        compose_project: str,
        service: str,
        *,
        cpus: float | None = None,
        memory_mb: int | None = None,
        swap_lock: bool = False,
        ostype: str | None = None,
        project_slug: str | None = None,
    ) -> dict[str, Any]:
        """Live-update Linux container cgroup limits with paired `--memory` and `--memory-swap`."""
        valid_cp = validate_compose_project_name(compose_project)
        target_svc = self._resolve_compose_service(service)

        if cpus is not None and (isinstance(cpus, bool) or cpus <= 0.0):
            raise ValueError(f"cpus must be positive when provided, got {cpus!r}")
        if memory_mb is not None and (isinstance(memory_mb, bool) or memory_mb <= 0):
            raise ValueError(f"memory_mb must be positive when provided, got {memory_mb!r}")
        if cpus is None and memory_mb is None:
            raise ValueError("At least one of cpus or memory_mb must be provided.")

        resolved_ostype = (
            ostype.strip().lower() if ostype is not None else self._detect_docker_ostype()
        )
        if resolved_ostype == "windows":
            self._persist_updated_resources(
                compose_project=valid_cp,
                project_slug=project_slug,
                cpus=cpus,
                memory_mb=memory_mb,
                swap_lock=swap_lock,
            )
            return {
                "updated": False,
                "supported": False,
                "ostype": "windows",
                "service": target_svc,
                "detail": (
                    "Live container cgroup updates via 'docker update' are unsupported on "
                    "Windows containers; limits were saved for next container recreation."
                ),
            }

        flags: list[str] = []
        if cpus is not None:
            flags.extend(["--cpus", f"{cpus:g}"])

        memory_swap_mb: int | None = None
        if memory_mb is not None:
            memory_swap_mb = memory_mb if swap_lock else (2 * memory_mb)
            flags.extend(
                [
                    "--memory",
                    f"{memory_mb}m",
                    "--memory-swap",
                    f"{memory_swap_mb}m",
                ]
            )

        cid = self._find_container_id(valid_cp, target_svc, include_stopped=True)
        self._run(["docker", "update", *flags, cid], timeout_s=20.0)

        persisted = self._persist_updated_resources(
            compose_project=valid_cp,
            project_slug=project_slug,
            cpus=cpus,
            memory_mb=memory_mb,
            swap_lock=swap_lock,
        )

        return {
            "updated": True,
            "supported": True,
            "ostype": resolved_ostype,
            "container_id": cid,
            "service": target_svc,
            "cpus": cpus,
            "memory_mb": memory_mb,
            "memory_swap_mb": memory_swap_mb,
            "swap_lock": swap_lock,
            "persisted": persisted is not None,
        }
