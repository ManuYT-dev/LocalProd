"""Live Docker SSL CA extraction, in-client TLS padlock verification, and LAN QR tests."""

from __future__ import annotations

import secrets
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import (
    build_sslip_url,
    detect_lan_ip,
    extract_root_ca,
    render_qr_svg,
)
from localprod.models import ProjectConfig, ResourceLimits

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"


class _LoopbackSniTransport(httpx.HTTPTransport):
    """Custom `httpx` transport routing a fake `.internal` host to `127.0.0.1` with proper SNI."""

    def __init__(self, target_domain: str, connect_ip: str = "127.0.0.1", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._target_domain = target_domain
        self._connect_ip = connect_ip

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Rewrite TCP destination to loopback while preserving TLS SNI and `Host` header."""
        if request.url.host == self._target_domain:
            rewritten_url = request.url.copy_with(host=self._connect_ip)
            headers = request.headers.copy()
            headers["host"] = self._target_domain
            extensions = dict(request.extensions)
            extensions["sni_hostname"] = self._target_domain.encode("ascii")
            rewritten = httpx.Request(
                method=request.method,
                url=rewritten_url,
                headers=headers,
                content=request.content,
                extensions=extensions,
            )
            return super().handle_request(rewritten)
        return super().handle_request(request)


def _pick_ephemeral_port(preferred: int) -> int:
    """Return `preferred` loopback TCP port if free on 127.0.0.1, else pick a free high port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as fallback:
        fallback.bind(("127.0.0.1", 0))
        return int(fallback.getsockname()[1])


def _run_docker_check(args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
    """Run a diagnostic `docker` CLI inspection command with `shell=False`."""
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=timeout_s,
        check=False,
    )


def _wait_and_extract_root_ca(
    compose_project: str,
    *,
    pki_volume: str,
    out_path: Path,
    timeout_s: float = 30.0,
) -> bytes:
    """Poll `extract_root_ca` until Caddy finishes generating its ephemeral local PKI."""
    deadline = time.monotonic() + timeout_s
    last_err: str = "no attempt"
    while time.monotonic() < deadline:
        try:
            return extract_root_ca(
                compose_project,
                pki_volume=pki_volume,
                out_path=out_path,
            )
        except DockerError as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Caddy root CA did not become available in {timeout_s}s: {last_err}")


def _wait_for_verified_tls_health(
    domain: str,
    https_port: int,
    ca_file: Path,
    timeout_s: float = 30.0,
) -> httpx.Response:
    """Verify full TLS padlock trust against `https://<domain>:<https_port>/health` via `cafile`."""
    deadline = time.monotonic() + timeout_s
    url = f"https://{domain}:{https_port}/health"
    ssl_ctx = ssl.create_default_context(cafile=str(ca_file))
    last_err = "no response"

    while time.monotonic() < deadline:
        try:
            transport = _LoopbackSniTransport(
                target_domain=domain,
                connect_ip="127.0.0.1",
                verify=ssl_ctx,
            )
            with httpx.Client(transport=transport, timeout=4.0) as client:
                resp = client.get(url)
            if resp.status_code == 200:
                return resp
            last_err = f"HTTP {resp.status_code}: {resp.text}"
        except (httpx.HTTPError, ssl.SSLError) as exc:
            last_err = str(exc)
        time.sleep(0.5)

    raise TimeoutError(f"Verified TLS healthcheck did not succeed at {url}: {last_err}")


def test_live_ssl_ca_extraction_tls_padlock_and_lan_qr(tmp_path: Path) -> None:
    """Extract ephemeral Caddy CA, verify TLS padlock with zero host mutations, and render QR."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

    home_dir = tmp_path / "localprod_home"
    runtime_dir = tmp_path / "runtime"
    ca_cert_path = tmp_path / "root.crt"
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=f"ssl-{short_id}",
        name="SSL Integration Target",
        domain="test-ssl.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        resources=ResourceLimits(
            preset="tiny",
            cpus=0.5,
            memory_mb=512,
            swap_lock=True,
            pids_limit=256,
        ),
        profiles=[],
    )
    store.save_project(project)
    store.trust_workspace(app_dir)
    trusted_project = store.get_project(project.slug)

    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )

    try:
        # 1. Start ephemeral stack (`minimal_app` + Caddy on high ports and isolated PKI volume).
        states = manager.up(
            trusted_project,
            project_dir=app_dir,
            runtime_dir=runtime_dir,
            http_port=http_port,
            https_port=https_port,
            compose_project=compose_project,
            build=True,
            pki_volume=pki_volume,
            bind_host="127.0.0.1",
        )
        by_id = {svc.id: svc for svc in states}
        assert by_id["proxy"].status == "running"
        assert by_id["app"].status == "running"

        # 2. Extract real `root.crt` from the ephemeral Caddy container into `tmp_path/root.crt`.
        pem_bytes = _wait_and_extract_root_ca(
            compose_project,
            pki_volume=pki_volume,
            out_path=ca_cert_path,
        )
        assert b"-----BEGIN CERTIFICATE-----" in pem_bytes
        assert ca_cert_path.is_file()
        assert ca_cert_path.read_bytes() == pem_bytes

        # 3. Verify real TLS padlock trust against `test-ssl.internal` via extracted `root.crt`
        #    (zero host OS Root CA store or `/etc/hosts` mutations!).
        https_resp = _wait_for_verified_tls_health(
            trusted_project.domain,
            https_port,
            ca_cert_path,
        )
        assert https_resp.status_code == 200
        assert https_resp.json() == {"status": "ok"}

        # 4. Generate live offline `segno` QR SVG for the `sslip.io` URL.
        lan_ip = detect_lan_ip() or "192.168.1.42"
        sslip_url = build_sslip_url(trusted_project.slug, lan_ip, https_port=https_port)
        qr_svg = render_qr_svg(sslip_url)
        assert sslip_url.startswith(f"https://{trusted_project.slug}.{lan_ip}.sslip.io")
        assert qr_svg.lstrip().startswith("<svg")
        assert "</svg>" in qr_svg
        assert "http://" not in qr_svg and "https://" not in qr_svg
    finally:
        try:
            manager.down(
                compose_project,
                runtime_dir=runtime_dir,
                remove_volumes=True,
                remove_orphans=True,
            )
        finally:
            _run_docker_check(["volume", "rm", "-f", pki_volume], timeout_s=10.0)

    # 5. Verify zero leftover containers, networks, or volumes remain after teardown.
    rem_containers = _run_docker_check(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_containers.stdout.strip() == ""

    rem_networks = _run_docker_check(
        ["network", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_networks.stdout.strip() == ""

    rem_volumes = _run_docker_check(
        ["volume", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_volumes.stdout.strip() == ""

    rem_pki = _run_docker_check(["volume", "ls", "--filter", f"name=^{pki_volume}$", "-q"])
    assert rem_pki.stdout.strip() == ""
