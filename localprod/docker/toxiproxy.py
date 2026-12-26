"""Cross-platform Toxiproxy sidecar HTTP client for Off / 4G / 3G network throttling."""

from __future__ import annotations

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

ThrottlingMode = Literal["off", "4g", "3g"]

DEFAULT_TOXIPROXY_ADMIN_URL: Final[str] = "http://127.0.0.1:8474"
DEFAULT_PROXY_NAME: Final[str] = "localprod_app"
DEFAULT_PROXY_LISTEN: Final[str] = "0.0.0.0:8888"
DEFAULT_PROXY_UPSTREAM: Final[str] = "app:8000"

PROXY_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
HOST_PORT_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._-]+:[0-9]{1,5}\Z")

THROTTLING_PROFILES: Final[dict[str, dict[str, Any]]] = {
    "off": {
        "label": "Off",
        "latency_ms": 0,
        "jitter_ms": 0,
        "bandwidth_kbps": None,
    },
    "4g": {
        "label": "4G",
        "latency_ms": 50,
        "jitter_ms": 10,
        "bandwidth_kbps": 1500,
    },
    "3g": {
        "label": "3G",
        "latency_ms": 300,
        "jitter_ms": 25,
        "bandwidth_kbps": 100,
    },
}


class ToxiproxyError(DockerError):
    """Typed error raised when communicating with the Toxiproxy admin HTTP API fails."""


def validate_proxy_name(name: str) -> str:
    """Validate a Toxiproxy proxy identifier against URL path injection."""
    if not isinstance(name, str) or not PROXY_NAME_PATTERN.fullmatch(name):
        raise ValueError(
            f"Invalid Toxiproxy proxy name {name!r}: "
            "must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"
        )
    return name


def validate_endpoint(endpoint: str, *, label: str = "endpoint") -> str:
    """Validate a `host:port` TCP endpoint string for Toxiproxy listen/upstream fields."""
    if not isinstance(endpoint, str) or not HOST_PORT_PATTERN.fullmatch(endpoint):
        raise ValueError(f"Invalid Toxiproxy {label} {endpoint!r}: expected host:port.")
    _, raw_port = endpoint.rsplit(":", 1)
    port_num = int(raw_port)
    if not (1 <= port_num <= 65535):
        raise ValueError(f"Invalid Toxiproxy {label} port {port_num!r}: expected 1..65535.")
    return endpoint


def validate_throttling_mode(mode: str) -> ThrottlingMode:
    """Validate and normalize a Toxiproxy throttling mode (`off`, `4g`, or `3g`)."""
    if not isinstance(mode, str):
        raise ValueError(f"Invalid throttling mode {mode!r}: expected 'off', '4g', or '3g'.")
    normalized = mode.strip().lower()
    if normalized not in THROTTLING_PROFILES:
        raise ValueError(
            f"Unsupported throttling mode {mode!r}: expected one of {sorted(THROTTLING_PROFILES)}."
        )
    return normalized  # type: ignore[return-value]


def resolve_toxiproxy_admin_url(
    compose_project: str,
    *,
    command_runner: CommandRunner | None = None,
    timeout_s: float = 10.0,
) -> str | None:
    """Discover the mapped `http://127.0.0.1:<port>` admin URL for a running `toxiproxy` sidecar."""
    valid_cp = validate_compose_project_name(compose_project)
    runner = command_runner if command_runner is not None else _default_run_command

    ps_cmd = [
        "docker",
        "ps",
        "--filter",
        f"label=com.docker.compose.project={valid_cp}",
        "--filter",
        "label=com.docker.compose.service=toxiproxy",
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

    port_cmd = ["docker", "port", container_id, "8474/tcp"]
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


class ToxiproxyClient:
    """HTTP client managing Toxiproxy proxies and `off`/`4g`/`3g` latency & bandwidth toxics."""

    def __init__(
        self,
        base_url: str = DEFAULT_TOXIPROXY_ADMIN_URL,
        *,
        http_client: httpx.Client | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        """Initialize the Toxiproxy admin client with optional injectable `httpx.Client`."""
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

    def __enter__(self) -> ToxiproxyClient:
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
        """Build a target path or absolute URL compatible with injected `httpx.Client`s."""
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
        allow_404: bool = False,
    ) -> httpx.Response:
        """Execute an HTTP call against Toxiproxy and wrap transport/status errors."""
        target = self._url(path)
        try:
            response = self._client.request(method, target, json=json_body)
        except httpx.HTTPError as exc:
            raise ToxiproxyError(
                f"Failed to contact Toxiproxy admin API ({method} {path}): {exc}"
            ) from exc

        if allow_404 and response.status_code == 404:
            return response
        if response.status_code >= 400:
            detail = response.text.strip() or f"HTTP {response.status_code}"
            raise ToxiproxyError(
                f"Toxiproxy API error on {method} {path} (HTTP {response.status_code}): {detail}"
            )
        return response

    def ensure_proxy(
        self,
        name: str = DEFAULT_PROXY_NAME,
        listen: str = DEFAULT_PROXY_LISTEN,
        upstream: str = DEFAULT_PROXY_UPSTREAM,
    ) -> dict[str, Any]:
        """Idempotently create or update a Toxiproxy listener pointing at `upstream`."""
        valid_name = validate_proxy_name(name)
        valid_listen = validate_endpoint(listen, label="listen")
        valid_upstream = validate_endpoint(upstream, label="upstream")

        existing = self._request("GET", f"/proxies/{valid_name}", allow_404=True)
        if existing.status_code == 404:
            created = self._request(
                "POST",
                "/proxies",
                json_body={
                    "name": valid_name,
                    "listen": valid_listen,
                    "upstream": valid_upstream,
                    "enabled": True,
                },
            )
            return dict(created.json())

        current_data = dict(existing.json())
        if (
            current_data.get("listen") == valid_listen
            and current_data.get("upstream") == valid_upstream
            and current_data.get("enabled", True) is True
        ):
            return current_data

        updated = self._request(
            "POST",
            f"/proxies/{valid_name}",
            json_body={
                "listen": valid_listen,
                "upstream": valid_upstream,
                "enabled": True,
            },
        )
        return dict(updated.json())

    def apply_profile(
        self,
        mode: ThrottlingMode,
        *,
        proxy_name: str = DEFAULT_PROXY_NAME,
        listen: str = DEFAULT_PROXY_LISTEN,
        upstream: str = DEFAULT_PROXY_UPSTREAM,
    ) -> dict[str, Any]:
        """Clear prior toxics and apply the `off`, `4g`, or `3g` latency & bandwidth profile."""
        valid_mode = validate_throttling_mode(mode)
        valid_name = validate_proxy_name(proxy_name)
        proxy_state = self.ensure_proxy(name=valid_name, listen=listen, upstream=upstream)

        existing_toxics = proxy_state.get("toxics")
        if not isinstance(existing_toxics, list):
            toxics_resp = self._request("GET", f"/proxies/{valid_name}/toxics")
            raw_list = toxics_resp.json()
            existing_toxics = raw_list if isinstance(raw_list, list) else []

        for toxic in existing_toxics:
            toxic_name = str(toxic.get("name") or "").strip() if isinstance(toxic, dict) else ""
            if toxic_name:
                self._request("DELETE", f"/proxies/{valid_name}/toxics/{toxic_name}")

        profile = THROTTLING_PROFILES[valid_mode]
        installed_toxics: list[dict[str, Any]] = []

        if valid_mode != "off":
            latency_payload: dict[str, Any] = {
                "name": "localprod_latency",
                "type": "latency",
                "stream": "downstream",
                "toxicity": 1.0,
                "attributes": {
                    "latency": int(profile["latency_ms"]),
                    "jitter": int(profile["jitter_ms"]),
                },
            }
            lat_resp = self._request(
                "POST",
                f"/proxies/{valid_name}/toxics",
                json_body=latency_payload,
            )
            installed_toxics.append(dict(lat_resp.json()))

            bandwidth_kbps = profile.get("bandwidth_kbps")
            if bandwidth_kbps is not None:
                bw_payload: dict[str, Any] = {
                    "name": "localprod_bandwidth",
                    "type": "bandwidth",
                    "stream": "downstream",
                    "toxicity": 1.0,
                    "attributes": {
                        "rate": int(bandwidth_kbps),
                    },
                }
                bw_resp = self._request(
                    "POST",
                    f"/proxies/{valid_name}/toxics",
                    json_body=bw_payload,
                )
                installed_toxics.append(dict(bw_resp.json()))

        return {
            "proxy_name": valid_name,
            "mode": valid_mode,
            "listen": proxy_state.get("listen", listen),
            "upstream": proxy_state.get("upstream", upstream),
            "enabled": bool(proxy_state.get("enabled", True)),
            "toxics": installed_toxics,
            "profile": dict(profile),
        }

    def get_status(self, proxy_name: str = DEFAULT_PROXY_NAME) -> dict[str, Any]:
        """Return current Toxiproxy proxy status and active toxics list."""
        valid_name = validate_proxy_name(proxy_name)
        resp = self._request("GET", f"/proxies/{valid_name}", allow_404=True)
        if resp.status_code == 404:
            return {
                "exists": False,
                "proxy_name": valid_name,
                "listen": None,
                "upstream": None,
                "enabled": False,
                "toxics": [],
            }
        data = dict(resp.json())
        toxics = data.get("toxics")
        return {
            "exists": True,
            "proxy_name": str(data.get("name") or valid_name),
            "listen": data.get("listen"),
            "upstream": data.get("upstream"),
            "enabled": bool(data.get("enabled", True)),
            "toxics": list(toxics) if isinstance(toxics, list) else [],
        }


__all__ = [
    "DEFAULT_PROXY_LISTEN",
    "DEFAULT_PROXY_NAME",
    "DEFAULT_PROXY_UPSTREAM",
    "DEFAULT_TOXIPROXY_ADMIN_URL",
    "THROTTLING_PROFILES",
    "ThrottlingMode",
    "ToxiproxyClient",
    "ToxiproxyError",
    "resolve_toxiproxy_admin_url",
    "validate_endpoint",
    "validate_proxy_name",
    "validate_throttling_mode",
]
