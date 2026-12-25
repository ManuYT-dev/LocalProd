"""Docker Engine, Compose v2, RAM headroom, port conflict, and rootless Linux pre-checks."""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

import psutil

from localprod.models import PrecheckResult

DEFAULT_COMMAND_TIMEOUT_S: Final[float] = 5.0
WINDOWS_COMPOSE_FALLBACK: Final[Path] = Path(
    r"C:\Program Files\Docker\cli-plugins\docker-compose.exe"
)
LINUX_UNPRIVILEGED_PORT_SYSCTL: Final[Path] = Path(
    "/proc/sys/net/ipv4/ip_unprivileged_port_start"
)
VERSION_TOKEN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"v?(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9._-]+)?)"
)

CommandRunner = Callable[[list[str], float], subprocess.CompletedProcess[str]]
HostRamProvider = Callable[[], int]
NetConnectionsProvider = Callable[[], Sequence[Any]]
ProcessNameProvider = Callable[[int], str]


def _default_run_command(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess safely with `shell=False` and an explicit timeout."""
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        shell=False,
        timeout=timeout_s,
        check=False,
    )


def _default_host_ram_bytes() -> int:
    """Return total host physical RAM in bytes."""
    return int(psutil.virtual_memory().total)


def _default_net_connections() -> Sequence[Any]:
    """Return host INET socket records via psutil."""
    return psutil.net_connections(kind="inet")


def _default_process_name(pid: int) -> str:
    """Resolve a process name from PID, returning 'unknown' if inaccessible."""
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError):
        return "unknown"


def _extract_version(raw_output: str) -> str:
    """Extract a clean semantic version string (without leading 'v') from CLI output."""
    text = raw_output.strip()
    if not text:
        return ""
    match = VERSION_TOKEN_PATTERN.search(text)
    if match is not None:
        return match.group(1)
    return text.splitlines()[0].strip().lstrip("v")


def _safe_run(
    runner: CommandRunner,
    cmd: list[str],
    timeout_s: float,
) -> subprocess.CompletedProcess[str] | None:
    """Run a command via `runner`, returning None on missing binary, OS error, or timeout."""
    try:
        return runner(cmd, timeout_s)
    except (FileNotFoundError, PermissionError, OSError, subprocess.TimeoutExpired):
        return None


def _check_docker_engine(
    runner: CommandRunner,
    timeout_s: float,
) -> tuple[bool, str]:
    """Check whether Docker Engine is reachable and return `(available, version)`."""
    result = _safe_run(
        runner,
        ["docker", "version", "--format", "{{.Server.Version}}"],
        timeout_s,
    )
    if result is None or result.returncode != 0:
        return False, ""
    version = _extract_version(result.stdout)
    if not version:
        return False, ""
    return True, version


def _check_compose_v2(
    runner: CommandRunner,
    timeout_s: float,
    *,
    platform_name: str,
    windows_compose_fallback: Path,
) -> tuple[bool, str]:
    """Check Docker Compose v2 availability, with Windows plugin path fallback."""
    primary = _safe_run(runner, ["docker", "compose", "version", "--short"], timeout_s)
    if primary is not None and primary.returncode == 0:
        version = _extract_version(primary.stdout)
        if version:
            return True, version

    if platform_name == "win32" and windows_compose_fallback.is_file():
        fallback = _safe_run(
            runner,
            [str(windows_compose_fallback), "version", "--short"],
            timeout_s,
        )
        if fallback is not None and fallback.returncode == 0:
            version = _extract_version(fallback.stdout)
            if version:
                return True, version

    return False, ""


def _check_docker_vm_ram_mb(runner: CommandRunner, timeout_s: float) -> int:
    """Query Docker Engine `MemTotal` in bytes and convert to MiB."""
    result = _safe_run(runner, ["docker", "info", "--format", "{{.MemTotal}}"], timeout_s)
    if result is None or result.returncode != 0:
        return 0
    raw = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    try:
        total_bytes = int(raw)
    except ValueError:
        return 0
    return max(0, total_bytes // (1024 * 1024))


def _check_rootless_port_block(
    runner: CommandRunner,
    timeout_s: float,
    *,
    platform_name: str,
    requested_ports: Sequence[int],
    sysctl_path: Path,
) -> tuple[bool, str | None]:
    """Detect Linux rootless Docker blocked from binding privileged ports (<1024)."""
    if not platform_name.startswith("linux"):
        return False, None

    privileged_ports = [port for port in requested_ports if port < 1024]
    if not privileged_ports:
        return False, None

    info_res = _safe_run(
        runner,
        ["docker", "info", "--format", "{{.SecurityOptions}}"],
        timeout_s,
    )
    if info_res is None or info_res.returncode != 0:
        return False, None

    if "rootless" not in info_res.stdout.lower():
        return False, None

    try:
        raw_start = sysctl_path.read_text(encoding="utf-8").strip()
        unprivileged_start = int(raw_start)
    except (OSError, ValueError):
        return False, None

    blocked_ports = [port for port in privileged_ports if port < unprivileged_start]
    if not blocked_ports:
        return False, None

    ports_label = "/".join(str(port) for port in blocked_ports)
    warning = (
        f"Rootless Linux Docker cannot bind privileged ports ({ports_label}) while "
        f"net.ipv4.ip_unprivileged_port_start={unprivileged_start}."
    )
    return True, warning


def _check_port_conflicts(
    requested_ports: Sequence[int],
    *,
    net_connections_fn: NetConnectionsProvider,
    process_name_fn: ProcessNameProvider,
) -> tuple[list[dict[str, Any]], str | None]:
    """Inspect host listening INET sockets for conflicts on `requested_ports`."""
    target_set = set(requested_ports)
    conflicts_by_port: dict[int, dict[str, Any]] = {}

    try:
        connections = net_connections_fn()
    except (psutil.AccessDenied, PermissionError, OSError):
        return (
            [],
            "Port conflict inspection limited: OS denied access to process socket table.",
        )

    for conn in connections:
        conn_status = getattr(conn, "status", "")
        if conn_status != psutil.CONN_LISTEN and str(conn_status).upper() != "LISTEN":
            continue
        laddr = getattr(conn, "laddr", None)
        if not laddr:
            continue
        port = getattr(laddr, "port", None)
        if port is None:
            try:
                port = int(laddr[1])
            except (TypeError, IndexError, ValueError):
                continue
        if port not in target_set:
            continue

        pid = getattr(conn, "pid", None)
        process_name = process_name_fn(int(pid)) if pid is not None else "unknown"
        existing = conflicts_by_port.get(port)
        if existing is None or (existing["pid"] is None and pid is not None):
            conflicts_by_port[port] = {
                "port": int(port),
                "pid": int(pid) if pid is not None else None,
                "process": process_name,
                "status": "in_use",
            }

    ordered = [conflicts_by_port[port] for port in requested_ports if port in conflicts_by_port]
    return ordered, None


def run_prechecks(
    *,
    app_port: int = 8000,
    ports: Sequence[int] | None = None,
    timeout_s: float = DEFAULT_COMMAND_TIMEOUT_S,
    command_runner: CommandRunner = _default_run_command,
    host_ram_bytes_fn: HostRamProvider = _default_host_ram_bytes,
    net_connections_fn: NetConnectionsProvider = _default_net_connections,
    process_name_fn: ProcessNameProvider = _default_process_name,
    platform_name: str | None = None,
    windows_compose_fallback: Path = WINDOWS_COMPOSE_FALLBACK,
    sysctl_path: Path = LINUX_UNPRIVILEGED_PORT_SYSCTL,
) -> PrecheckResult:
    """Run Docker, Compose v2, RAM headroom, port conflict, and rootless Linux pre-checks."""
    active_platform = platform_name if platform_name is not None else sys.platform
    raw_ports = list(ports) if ports is not None else [80, 443, app_port]
    requested_ports: list[int] = []
    for port in raw_ports:
        if 1 <= port <= 65535 and port not in requested_ports:
            requested_ports.append(port)

    warnings: list[str] = []

    docker_available, docker_version = _check_docker_engine(command_runner, timeout_s)
    compose_available, compose_version = _check_compose_v2(
        command_runner,
        timeout_s,
        platform_name=active_platform,
        windows_compose_fallback=windows_compose_fallback,
    )

    try:
        host_ram_mb = max(0, int(host_ram_bytes_fn()) // (1024 * 1024))
    except Exception:
        host_ram_mb = 0
        warnings.append("Unable to determine total host physical RAM.")

    if docker_available:
        docker_vm_ram_mb = _check_docker_vm_ram_mb(command_runner, timeout_s)
        if docker_vm_ram_mb == 0:
            warnings.append("Docker Engine is online, but MemTotal could not be queried.")
        elif host_ram_mb > 0 and docker_vm_ram_mb < host_ram_mb:
            warnings.append(
                f"Docker VM RAM is {docker_vm_ram_mb} MB — headroom warnings evaluate against "
                "min(host, Docker VM)."
            )
    else:
        docker_vm_ram_mb = 0
        warnings.append(
            "Docker Engine daemon is offline or unreachable. Start Docker Desktop or the "
            "Docker service before launching Managed Mode stacks."
        )

    if not compose_available:
        warnings.append(
            "Docker Compose v2 CLI plugin was not detected. Install Docker Compose v2."
        )

    port_conflicts, port_warning = _check_port_conflicts(
        requested_ports,
        net_connections_fn=net_connections_fn,
        process_name_fn=process_name_fn,
    )
    if port_warning is not None:
        warnings.append(port_warning)
    if port_conflicts:
        conflict_ports = ", ".join(str(item["port"]) for item in port_conflicts)
        warnings.append(f"Port conflict detected on port(s): {conflict_ports}.")

    rootless_port_blocked = False
    if docker_available:
        rootless_port_blocked, rootless_warning = _check_rootless_port_block(
            command_runner,
            timeout_s,
            platform_name=active_platform,
            requested_ports=requested_ports,
            sysctl_path=sysctl_path,
        )
        if rootless_warning is not None:
            warnings.append(rootless_warning)

    return PrecheckResult(
        docker_available=docker_available,
        docker_version=docker_version,
        compose_available=compose_available,
        compose_version=compose_version,
        rootless_port_blocked=rootless_port_blocked,
        port_conflicts=port_conflicts,
        host_ram_mb=host_ram_mb,
        docker_vm_ram_mb=docker_vm_ram_mb,
        warnings=warnings,
    )
