"""Local Caddy CA extraction, LAN IP detection, offline QR SVG, and OS trust helpers."""

from __future__ import annotations

import inspect
import ipaddress
import socket
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import psutil
import segno

from localprod.config.caddy import validate_fake_domain
from localprod.config.compose import CADDY_IMAGE, DEFAULT_PKI_VOLUME, _validate_volume_name
from localprod.config.paths import validate_slug
from localprod.docker.client import (
    CommandRunner,
    DockerError,
    _default_run_command,
    validate_compose_project_name,
)

CADDY_ROOT_CA_CONTAINER_PATH: Final[str] = "/data/caddy/pki/authorities/local/root.crt"
PEM_BEGIN_MARKER: Final[str] = "-----BEGIN CERTIFICATE-----"
PEM_END_MARKER: Final[str] = "-----END CERTIFICATE-----"

RFC1918_192: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("192.168.0.0/16")
RFC1918_10: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("10.0.0.0/8")
RFC1918_172: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("172.16.0.0/12")

VIRTUAL_IFACE_HINTS: Final[tuple[str, ...]] = (
    "docker",
    "veth",
    "br-",
    "virbr",
    "wsl",
    "hyper-v",
    "vethernet",
    "vbox",
    "vmware",
    "tailscale",
    "wg",
    "utun",
    "tun",
    "tap",
    "loopback",
    "lo",
)

DEFAULT_LINUX_HOST_GATEWAY: Final[str] = "172.17.0.1"


def _validate_port(port: int, name: str) -> int:
    """Validate a TCP port number in `[1, 65535]`."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid {name}: {port!r} (expected 1..65535)")
    return port


def _validate_ipv4(raw_ip: str) -> str:
    """Validate a strict IPv4 address string without control characters."""
    if not isinstance(raw_ip, str) or any(ch in raw_ip for ch in ("\r", "\n", " ", "\t", "{", "}")):
        raise ValueError(f"Invalid IPv4 address: {raw_ip!r}")
    try:
        parsed = ipaddress.IPv4Address(raw_ip)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {raw_ip!r}") from exc
    return str(parsed)


def _validate_pem_certificate(raw_text: str, *, source: str) -> str:
    """Verify PEM certificate markers and normalize line endings to LF."""
    normalized = raw_text.replace("\r\n", "\n").strip()
    if PEM_BEGIN_MARKER not in normalized or PEM_END_MARKER not in normalized:
        raise DockerError(
            f"Extracted Caddy root CA from {source} is missing a valid PEM certificate header."
        )
    begin_idx = normalized.index(PEM_BEGIN_MARKER)
    end_idx = normalized.rindex(PEM_END_MARKER) + len(PEM_END_MARKER)
    if end_idx <= begin_idx:
        raise DockerError(f"Extracted Caddy root CA from {source} is corrupt.")
    return normalized[begin_idx:end_idx] + "\n"


def _run_checked_cli(
    runner: CommandRunner,
    cmd: list[str],
    timeout_s: float,
) -> subprocess.CompletedProcess[str]:
    """Invoke a Docker CLI runner safely and wrap OS/timeout failures in `DockerError`."""
    try:
        return runner(cmd, timeout_s)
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


def extract_root_ca(
    compose_project: str,
    *,
    pki_volume: str = DEFAULT_PKI_VOLUME,
    out_path: Path | None = None,
    runner: CommandRunner | None = None,
    timeout_s: float = 20.0,
) -> bytes:
    """Extract Caddy's local Root CA PEM from the running container or read-only PKI volume."""
    valid_cp = validate_compose_project_name(compose_project)
    valid_pki = _validate_volume_name(pki_volume)
    active_runner: CommandRunner = runner if runner is not None else _default_run_command

    ps_cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--filter",
        "label=com.docker.compose.service=caddy",
        "--format",
        "{{.ID}}",
    ]
    ps_res = _run_checked_cli(active_runner, ps_cmd, min(timeout_s, 15.0))

    caddy_cid: str | None = None
    if ps_res.returncode == 0 and ps_res.stdout:
        ids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
        if ids:
            caddy_cid = ids[0]

    pem_text: str | None = None
    exec_error: str = ""

    if caddy_cid is not None:
        exec_cmd = ["docker", "exec", caddy_cid, "cat", CADDY_ROOT_CA_CONTAINER_PATH]
        exec_res = _run_checked_cli(active_runner, exec_cmd, timeout_s)
        if exec_res.returncode == 0:
            pem_text = _validate_pem_certificate(
                exec_res.stdout or "",
                source=f"running Caddy container {caddy_cid}",
            )
        else:
            exec_error = (exec_res.stderr or exec_res.stdout or "").strip()

    if pem_text is None:
        fallback_cmd = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{valid_pki}:/data:ro",
            CADDY_IMAGE,
            "cat",
            CADDY_ROOT_CA_CONTAINER_PATH,
        ]
        fallback_res = _run_checked_cli(active_runner, fallback_cmd, timeout_s)
        if fallback_res.returncode != 0:
            detail = (fallback_res.stderr or fallback_res.stdout or exec_error).strip()
            raise DockerError(
                f"Unable to extract Caddy root CA from volume {valid_pki!r}: "
                f"{detail or f'exit {fallback_res.returncode}'}",
                cmd=fallback_cmd,
                returncode=fallback_res.returncode,
                stdout=fallback_res.stdout or "",
                stderr=fallback_res.stderr or "",
            )
        pem_text = _validate_pem_certificate(
            fallback_res.stdout or "",
            source=f"volume {valid_pki!r}",
        )

    if out_path is not None:
        resolved_out = Path(out_path).expanduser().resolve(strict=False)
        resolved_out.parent.mkdir(parents=True, exist_ok=True)
        with resolved_out.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(pem_text)

    return pem_text.encode("utf-8")


def _is_virtual_interface(iface_name: str) -> bool:
    """Return True when an interface name resembles a virtual bridge, tunnel, or loopback NIC."""
    lower = iface_name.strip().lower()
    if lower == "lo":
        return True
    return any(hint in lower for hint in VIRTUAL_IFACE_HINTS if hint != "lo")


def _lan_ip_priority(iface_name: str, ip_obj: ipaddress.IPv4Address) -> int:
    """Score candidate IPv4 addresses so physical RFC1918 LAN interfaces rank first."""
    is_virt = _is_virtual_interface(iface_name)
    offset = 3 if is_virt else 0
    if ip_obj in RFC1918_192:
        return 0 + offset
    if ip_obj in RFC1918_10:
        return 1 + offset
    if ip_obj in RFC1918_172:
        return 2 + offset
    return 6 + (1 if is_virt else 0)


def detect_lan_ip(*, if_addrs: dict[str, list[Any]] | None = None) -> str | None:
    """Detect a local non-loopback RFC1918 IPv4 address using `psutil` with zero network I/O."""
    try:
        raw_addrs = if_addrs if if_addrs is not None else psutil.net_if_addrs()
    except (OSError, RuntimeError):
        return None

    candidates: list[tuple[int, str, str]] = []
    for iface_name, addrs in raw_addrs.items():
        for addr in addrs:
            if getattr(addr, "family", None) != socket.AF_INET:
                continue
            raw_ip = getattr(addr, "address", None)
            if not isinstance(raw_ip, str) or not raw_ip.strip():
                continue
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip.strip())
            except ipaddress.AddressValueError:
                continue
            if (
                ip_obj.is_loopback
                or ip_obj.is_unspecified
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                continue
            rank = _lan_ip_priority(iface_name, ip_obj)
            candidates.append((rank, iface_name, str(ip_obj)))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    return candidates[0][2]


def build_sslip_url(slug: str, lan_ip: str, https_port: int = 443) -> str:
    """Build the LAN `https://<slug>.<lan-ip>.sslip.io[:port]` URL for mobile device testing."""
    valid_slug = validate_slug(slug)
    valid_ip = _validate_ipv4(lan_ip.strip())
    valid_port = _validate_port(https_port, "https_port")
    if valid_port == 443:
        return f"https://{valid_slug}.{valid_ip}.sslip.io"
    return f"https://{valid_slug}.{valid_ip}.sslip.io:{valid_port}"


def render_qr_svg(url: str) -> str:
    """Render an offline inline SVG QR code via `segno` with zero external requests."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("QR code URL must be a non-empty string.")
    clean_url = url.strip()
    qr = segno.make(clean_url, error="m")
    return str(qr.svg_inline(scale=4, border=2, dark="#0B0F17", light="#FFFFFF"))


def build_trust_helpers(
    domain: str,
    cert_path: str = "root.crt",
    https_port: int = 443,
    lan_ip: str | None = None,
    slug: str = "app",
) -> dict[str, str]:
    """Build copy-paste OS CA trust, hosts, `curl`, framework, and offline DNS helper snippets."""
    valid_domain = validate_fake_domain(domain)
    valid_port = _validate_port(https_port, "https_port")
    valid_slug = validate_slug(slug)

    if not isinstance(cert_path, str) or any(ch in cert_path for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid cert_path: {cert_path!r}")
    clean_cert = cert_path.strip() or "root.crt"

    valid_lan_ip: str | None = None
    if lan_ip is not None and lan_ip.strip():
        valid_lan_ip = _validate_ipv4(lan_ip.strip())

    port_suffix = "" if valid_port == 443 else f":{valid_port}"
    base_https = f"https://{valid_domain}{port_suffix}"

    allowed_hosts_list = [f'"{valid_domain}"']
    csrf_origins_list = [f'"{base_https}"']
    if valid_lan_ip is not None:
        sslip_host = f"{valid_slug}.{valid_lan_ip}.sslip.io"
        allowed_hosts_list.append(f'"{sslip_host}"')
        csrf_origins_list.append(f'"{build_sslip_url(valid_slug, valid_lan_ip, valid_port)}"')

    dns_ip_target = valid_lan_ip if valid_lan_ip is not None else "192.168.x.x"

    return {
        "windows": (
            f'Import-Certificate -FilePath "{clean_cert}" '
            "-CertStoreLocation Cert:\\CurrentUser\\Root\n"
            "# System-wide (Administrator PowerShell):\n"
            f'# Import-Certificate -FilePath "{clean_cert}" '
            "-CertStoreLocation Cert:\\LocalMachine\\Root"
        ),
        "macos": (
            "sudo security add-trusted-cert -d -r trustRoot "
            f'-k /Library/Keychains/System.keychain "{clean_cert}"'
        ),
        "linux": (
            f'sudo cp "{clean_cert}" /usr/local/share/ca-certificates/localprod-root.crt '
            "&& sudo update-ca-certificates"
        ),
        "hosts": (
            f"127.0.0.1 {valid_domain}\n"
            "# Windows: C:\\Windows\\System32\\drivers\\etc\\hosts\n"
            "# macOS / Linux: /etc/hosts"
        ),
        "curl": (
            f'curl --cacert "{clean_cert}" '
            f'--resolve "{valid_domain}:{valid_port}:127.0.0.1" '
            f"{base_https}/health"
        ),
        "django_wagtail": (
            'SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")\n'
            "USE_X_FORWARDED_HOST = True\n"
            "SESSION_COOKIE_SECURE = True\n"
            "CSRF_COOKIE_SECURE = True\n"
            f"ALLOWED_HOSTS = [{', '.join(allowed_hosts_list)}]\n"
            f"CSRF_TRUSTED_ORIGINS = [{', '.join(csrf_origins_list)}]"
        ),
        "flask": (
            "from werkzeug.middleware.proxy_fix import ProxyFix\n\n"
            "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)\n"
            'app.config.update(SESSION_COOKIE_SECURE=True, PREFERRED_URL_SCHEME="https")'
        ),
        "offline_dns_tip": (
            "Air-gapped / offline LAN fallback (no external DNS or sslip.io required): "
            f"add a local DNS A record `{valid_domain} -> {dns_ip_target}` on your router, "
            "Pi-hole, or internal DNS server."
        ),
    }


def _detect_linux_docker_gateway_ip() -> str:
    """Resolve the local `docker0` bridge IPv4 address on Linux, falling back to `172.17.0.1`."""
    try:
        if_addrs = psutil.net_if_addrs()
    except (OSError, RuntimeError):
        return DEFAULT_LINUX_HOST_GATEWAY

    for iface_name in ("docker0", "podman0"):
        for addr in if_addrs.get(iface_name, []):
            if getattr(addr, "family", None) == socket.AF_INET:
                raw_ip = getattr(addr, "address", None)
                if isinstance(raw_ip, str) and raw_ip.strip():
                    try:
                        return str(ipaddress.IPv4Address(raw_ip.strip()))
                    except ipaddress.AddressValueError:
                        continue
    return DEFAULT_LINUX_HOST_GATEWAY


def _default_tcp_socket_check(host: str, port: int, timeout_s: float) -> bool:
    """Return True when a TCP connection to `(host, port)` succeeds within `timeout_s`."""
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return True
    except OSError:
        return False


def _invoke_socket_checker(
    checker: Callable[..., bool],
    host: str,
    port: int,
    timeout_s: float,
) -> bool:
    """Invoke a 2-arg `(host, port)` or 3-arg `(host, port, timeout_s)` TCP reachability probe."""
    try:
        sig = inspect.signature(checker)
        params = list(sig.parameters.values())
        accepts_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        positional_count = sum(
            1
            for p in params
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        )
    except (TypeError, ValueError):
        accepts_varargs = True
        positional_count = 3

    if accepts_varargs or positional_count >= 3:
        return bool(checker(host, port, timeout_s))
    return bool(checker(host, port))


def check_linux_attach_loopback(
    app_port: int,
    *,
    platform_name: str | None = None,
    socket_checker: Callable[..., bool] | None = None,
    host_gateway_ip: str | None = None,
    timeout_s: float = 0.75,
) -> dict[str, Any]:
    """Check whether a host app in Attach Mode is reachable from Docker's `host-gateway`."""
    valid_port = _validate_port(app_port, "app_port")
    active_platform = (platform_name if platform_name is not None else sys.platform).lower()

    if not active_platform.startswith("linux"):
        return {
            "reachable": True,
            "loopback_open": True,
            "host_gateway_open": True,
            "hint": None,
        }

    gateway_ip = (
        _validate_ipv4(host_gateway_ip.strip())
        if host_gateway_ip is not None and host_gateway_ip.strip()
        else _detect_linux_docker_gateway_ip()
    )
    checker: Callable[..., bool] = (
        socket_checker if socket_checker is not None else _default_tcp_socket_check
    )

    loopback_open = _invoke_socket_checker(checker, "127.0.0.1", valid_port, timeout_s)
    host_gateway_open = _invoke_socket_checker(checker, gateway_ip, valid_port, timeout_s)

    if host_gateway_open:
        return {
            "reachable": True,
            "loopback_open": loopback_open,
            "host_gateway_open": True,
            "hint": None,
        }

    if loopback_open:
        return {
            "reachable": False,
            "loopback_open": True,
            "host_gateway_open": False,
            "hint": (
                f"Host app is listening on 127.0.0.1:{valid_port} only and refused connections "
                f"from Docker host-gateway ({gateway_ip}:{valid_port}). Re-bind your local server "
                f"to 0.0.0.0:{valid_port} and allow docker0 ({gateway_ip}) through your Linux "
                f"firewall (e.g. `sudo ufw allow in on docker0 to any port {valid_port}`)."
            ),
        }

    return {
        "reachable": False,
        "loopback_open": False,
        "host_gateway_open": False,
        "hint": (
            f"No host app responded on 127.0.0.1:{valid_port} or {gateway_ip}:{valid_port}. "
            f"Start your local server bound to 0.0.0.0:{valid_port} before running Attach Mode."
        ),
    }


__all__ = [
    "CADDY_ROOT_CA_CONTAINER_PATH",
    "DEFAULT_LINUX_HOST_GATEWAY",
    "build_sslip_url",
    "build_trust_helpers",
    "check_linux_attach_loopback",
    "detect_lan_ip",
    "extract_root_ca",
    "render_qr_svg",
]
