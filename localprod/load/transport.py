"""Async loopback HTTPS/HTTP2 SNI transport for zero-mutation LocalProd load workers."""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any

import httpx


def _validate_port(port: int, name: str) -> int:
    """Validate a TCP port number in `[1, 65535]`."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid {name}: {port!r} (expected 1..65535)")
    return port


def _normalize_target_domain(domain: str) -> str:
    """Normalize and reject malformed or header-injectable target hostnames."""
    if not isinstance(domain, str):
        raise ValueError(f"Invalid target domain: {domain!r}")
    clean = domain.strip().lower()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00", " ", "\t", "/", "\\", ":")):
        raise ValueError(f"Invalid target domain: {domain!r}")
    try:
        clean.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Target domain must be ASCII hostname: {domain!r}") from exc
    return clean


class AsyncLocalProdLoopbackTransport(httpx.AsyncHTTPTransport):
    """Route a private target domain to loopback while preserving `Host` and TLS SNI."""

    def __init__(
        self,
        target_domain: str,
        connect_ip: str = "127.0.0.1",
        *,
        verify: ssl.SSLContext | bool | str = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(verify=verify, **kwargs)
        self._target_domain: str = _normalize_target_domain(target_domain)
        self._connect_ip: str = connect_ip.strip() or "127.0.0.1"

    @property
    def target_domain(self) -> str:
        """Return the normalized target domain mapped to loopback."""
        return self._target_domain

    @property
    def connect_ip(self) -> str:
        """Return the loopback IP address used for TCP connections."""
        return self._connect_ip

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Rewrite TCP host to loopback while keeping `Host` (no port) and TLS SNI."""
        req_host = (request.url.host or "").lower()
        if req_host == self._target_domain:
            rewritten_url = request.url.copy_with(host=self._connect_ip)
            headers = request.headers.copy()
            headers["host"] = self._target_domain
            extensions = dict(request.extensions)
            extensions["sni_hostname"] = self._target_domain
            rewritten = httpx.Request(
                method=request.method,
                url=rewritten_url,
                headers=headers,
                stream=request.stream,
                extensions=extensions,
            )
            return await super().handle_async_request(rewritten)
        return await super().handle_async_request(request)


def build_async_loopback_client(
    domain: str,
    *,
    https_port: int = 443,
    ca_cert_path: Path | str | None = None,
    ssl_context: ssl.SSLContext | None = None,
    connect_ip: str = "127.0.0.1",
    http2: bool = True,
    timeout: float = 15.0,
    follow_redirects: bool = False,
) -> httpx.AsyncClient:
    """Build an async `httpx.AsyncClient` targeting loopback with strict CA + HTTP/2 ALPN."""
    clean_domain = _normalize_target_domain(domain)
    _validate_port(https_port, "https_port")

    verify: ssl.SSLContext | bool = True
    if ssl_context is not None:
        verify = ssl_context
    elif ca_cert_path is not None:
        ca_file = str(Path(ca_cert_path))
        ssl_ctx = ssl.create_default_context(cafile=ca_file)
        if http2:
            ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])
        verify = ssl_ctx

    transport = AsyncLocalProdLoopbackTransport(
        target_domain=clean_domain,
        connect_ip=connect_ip,
        verify=verify,
        http2=http2,
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        follow_redirects=follow_redirects,
        trust_env=False,
    )


__all__ = [
    "AsyncLocalProdLoopbackTransport",
    "build_async_loopback_client",
]
