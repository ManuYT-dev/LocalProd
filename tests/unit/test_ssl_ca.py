"""Unit tests for local Caddy CA export, LAN IP/QR, OS trust helpers, and SSL API routes."""

from __future__ import annotations

import socket
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import (
    CADDY_ROOT_CA_CONTAINER_PATH,
    build_sslip_url,
    build_trust_helpers,
    check_linux_attach_loopback,
    detect_lan_ip,
    extract_root_ca,
    render_qr_svg,
)

pytestmark = pytest.mark.unit

SAMPLE_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestlocalprodrootca\n"
    "-----END CERTIFICATE-----\n"
)


def _completed(
    cmd: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    """Create a mocked `subprocess.CompletedProcess`."""
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _snic(family: int, address: str) -> SimpleNamespace:
    """Create a lightweight stand-in for `psutil._common.snicaddr`."""
    return SimpleNamespace(family=family, address=address)


def _make_ssl_test_client(
    tmp_path: Path,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]],
) -> tuple[TestClient, dict[str, str], ProjectStore]:
    """Create an isolated authenticated `TestClient` wired with a mocked `DockerManager`."""
    home_dir = tmp_path / "localprod_home"
    store = ProjectStore(localprod_home=home_dir)
    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        command_runner=runner,
        probe_cgroup_throttling=False,
    )
    app = create_app(
        port=8787,
        localprod_home=home_dir,
        project_store=store,
        docker_manager=manager,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8787")
    auth = app.state.session_auth
    client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)
    headers = {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
    }
    return client, headers, store


class TestExtractRootCa:
    """Tests for `extract_root_ca` via running Caddy exec, volume fallback, and PEM validation."""

    def test_extract_via_running_caddy_exec_and_writes_lf_file(self, tmp_path: Path) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            calls.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="caddy-cid-01\n")
            if cmd[:3] == ["docker", "exec", "caddy-cid-01"]:
                assert cmd[-1] == CADDY_ROOT_CA_CONTAINER_PATH
                return _completed(cmd, stdout=SAMPLE_PEM.replace("\n", "\r\n"))
            raise AssertionError(f"Unexpected docker command: {cmd}")

        out_file = tmp_path / "certs" / "root.crt"
        pem_bytes = extract_root_ca(
            "localprod_blog",
            pki_volume="localprod_caddy_pki",
            out_path=out_file,
            runner=fake_runner,
        )

        assert pem_bytes == SAMPLE_PEM.encode("utf-8")
        assert b"\r\n" not in pem_bytes
        assert out_file.is_file()
        assert out_file.read_bytes() == SAMPLE_PEM.encode("utf-8")
        assert len(calls) == 2

    def test_extract_falls_back_to_readonly_volume_container_when_caddy_stopped(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            calls.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["docker", "run", "--rm"]:
                assert "-v" in cmd
                assert "custom_pki_vol:/data:ro" in cmd
                assert "caddy:2.9-alpine" in cmd
                assert cmd[-2:] == ["cat", CADDY_ROOT_CA_CONTAINER_PATH]
                return _completed(cmd, stdout=SAMPLE_PEM)
            raise AssertionError(f"Unexpected docker command: {cmd}")

        pem_bytes = extract_root_ca(
            "localprod_blog",
            pki_volume="custom_pki_vol",
            runner=fake_runner,
        )
        assert pem_bytes == SAMPLE_PEM.encode("utf-8")
        assert calls[1][:3] == ["docker", "run", "--rm"]

    def test_extract_rejects_invalid_or_corrupt_pem(self) -> None:
        def corrupt_exec_runner(
            cmd: list[str], timeout_s: float
        ) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="caddy-cid-bad\n")
            return _completed(cmd, stdout="not-a-valid-certificate")

        with pytest.raises(DockerError, match="PEM"):
            extract_root_ca("localprod_blog", runner=corrupt_exec_runner)

        def failing_fallback_runner(
            cmd: list[str], timeout_s: float
        ) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="")
            return _completed(cmd, returncode=1, stderr="cat: can't open root.crt")

        with pytest.raises(DockerError, match="Unable to extract"):
            extract_root_ca("localprod_blog", runner=failing_fallback_runner)

        with pytest.raises(ValueError):
            extract_root_ca("bad;project", runner=corrupt_exec_runner)


class TestLanIpUrlQrAndHelpers:
    """Tests for offline LAN IP detection, sslip.io URLs, segno QR SVG, and trust helpers."""

    def test_detect_lan_ip_prefers_physical_rfc1918_and_ignores_loopback(self) -> None:
        mock_ifaces = {
            "lo": [_snic(socket.AF_INET, "127.0.0.1")],
            "docker0": [_snic(socket.AF_INET, "172.17.0.1")],
            "vEthernet (WSL)": [_snic(socket.AF_INET, "192.168.56.1")],
            "Ethernet": [
                _snic(socket.AF_INET6, "fe80::1"),
                _snic(socket.AF_INET, "169.254.10.20"),
                _snic(socket.AF_INET, "192.168.1.42"),
            ],
            "WAN": [_snic(socket.AF_INET, "203.0.113.5")],
        }
        assert detect_lan_ip(if_addrs=mock_ifaces) == "192.168.1.42"

        # Falls back to 10.x.x.x RFC1918 when 192.168.x.x is absent.
        ten_ifaces = {
            "Loopback": [_snic(socket.AF_INET, "127.0.0.1")],
            "Wi-Fi": [_snic(socket.AF_INET, "10.0.4.19")],
            "WAN": [_snic(socket.AF_INET, "198.51.100.8")],
        }
        assert detect_lan_ip(if_addrs=ten_ifaces) == "10.0.4.19"

        # Returns None cleanly when only loopback / link-local exist.
        loopback_only = {
            "lo": [_snic(socket.AF_INET, "127.0.0.1")],
            "apipa": [_snic(socket.AF_INET, "169.254.1.2")],
        }
        assert detect_lan_ip(if_addrs=loopback_only) is None

    def test_build_sslip_url_default_and_custom_ports(self) -> None:
        assert build_sslip_url("wagtail-blog", "192.168.1.42") == (
            "https://wagtail-blog.192.168.1.42.sslip.io"
        )
        assert build_sslip_url("wagtail-blog", "192.168.1.42", https_port=18443) == (
            "https://wagtail-blog.192.168.1.42.sslip.io:18443"
        )
        with pytest.raises(ValueError):
            build_sslip_url("wagtail-blog", "not-an-ip")
        with pytest.raises(ValueError):
            build_sslip_url("wagtail-blog", "192.168.1.42", https_port=0)

    def test_render_qr_svg_is_offline_inline_svg(self) -> None:
        svg = render_qr_svg("https://wagtail-blog.192.168.1.42.sslip.io")
        assert svg.lstrip().startswith("<svg")
        assert "</svg>" in svg
        assert "http://" not in svg
        assert "https://" not in svg
        assert "cdn" not in svg.lower()

        with pytest.raises(ValueError):
            render_qr_svg("   ")

    def test_build_trust_helpers_contains_all_required_snippets(self) -> None:
        helpers = build_trust_helpers(
            "blog.internal",
            cert_path="localprod-root.crt",
            https_port=18443,
            lan_ip="192.168.1.42",
            slug="wagtail-blog",
        )
        assert set(helpers.keys()) == {
            "windows",
            "macos",
            "linux",
            "hosts",
            "curl",
            "django_wagtail",
            "flask",
            "offline_dns_tip",
        }
        assert "Import-Certificate" in helpers["windows"]
        assert r"Cert:\CurrentUser\Root" in helpers["windows"]
        assert r"Cert:\LocalMachine\Root" in helpers["windows"]
        assert "security add-trusted-cert" in helpers["macos"]
        assert "update-ca-certificates" in helpers["linux"]
        assert "127.0.0.1 blog.internal" in helpers["hosts"]
        assert 'curl --cacert "localprod-root.crt"' in helpers["curl"]
        assert '--resolve "blog.internal:18443:127.0.0.1"' in helpers["curl"]
        assert "https://blog.internal:18443/health" in helpers["curl"]
        assert "SECURE_PROXY_SSL_HEADER" in helpers["django_wagtail"]
        assert "USE_X_FORWARDED_HOST" in helpers["django_wagtail"]
        assert "CSRF_TRUSTED_ORIGINS" in helpers["django_wagtail"]
        assert "ALLOWED_HOSTS" in helpers["django_wagtail"]
        assert "wagtail-blog.192.168.1.42.sslip.io" in helpers["django_wagtail"]
        assert "from werkzeug.middleware.proxy_fix import ProxyFix" in helpers["flask"]
        assert "blog.internal -> 192.168.1.42" in helpers["offline_dns_tip"]
        assert "A record" in helpers["offline_dns_tip"]

        # Without LAN IP, offline DNS tip falls back cleanly to 192.168.x.x placeholder.
        no_lan = build_trust_helpers("api.test")
        assert "api.test -> 192.168.x.x" in no_lan["offline_dns_tip"]
        assert "https://api.test/health" in no_lan["curl"]


class TestLinuxAttachLoopbackCheck:
    """Tests for native Linux Attach Mode loopback vs `host-gateway` reachability probe."""

    def test_linux_loopback_only_emits_bind_and_firewall_hint(self) -> None:
        def fake_socket(host: str, port: int, timeout_s: float) -> bool:
            _ = (port, timeout_s)
            return host == "127.0.0.1"

        result = check_linux_attach_loopback(
            8001,
            platform_name="linux",
            socket_checker=fake_socket,
            host_gateway_ip="172.17.0.1",
        )
        assert result["reachable"] is False
        assert result["loopback_open"] is True
        assert result["host_gateway_open"] is False
        assert result["hint"] is not None
        assert "0.0.0.0:8001" in result["hint"]
        assert "firewall" in result["hint"].lower()

    def test_linux_reachable_returns_ok_without_hint(self) -> None:
        result = check_linux_attach_loopback(
            8001,
            platform_name="linux",
            socket_checker=lambda host, port: True,
            host_gateway_ip="172.17.0.1",
        )
        assert result["reachable"] is True
        assert result["loopback_open"] is True
        assert result["host_gateway_open"] is True
        assert result["hint"] is None

    def test_windows_and_macos_return_clean_reachable(self) -> None:
        for plat in ("win32", "darwin"):
            res = check_linux_attach_loopback(8001, platform_name=plat)
            assert res["reachable"] is True
            assert res["hint"] is None


class TestSslApiRoutes:
    """Tests for `/api/projects/{slug}/ssl/{root-ca,helpers,qr,lan-access}` routes."""

    def test_ssl_routes_auth_helpers_qr_ca_and_lan_toggle(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        commands_seen: list[list[str]] = []
        caddy_running = {"active": True}

        def fake_runner(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            commands_seen.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                if "--filter" in cmd and "label=com.docker.compose.service=caddy" in cmd:
                    out = "caddy-live-99\n" if caddy_running["active"] else ""
                    return _completed(cmd, stdout=out)
                return _completed(cmd, stdout="")
            if cmd[:3] == ["docker", "exec", "caddy-live-99"]:
                if cmd[-1] == CADDY_ROOT_CA_CONTAINER_PATH:
                    return _completed(cmd, stdout=SAMPLE_PEM)
                if "reload" in cmd:
                    return _completed(cmd, stdout="reloaded\n")
            if cmd[:2] == ["docker", "compose"] and "version" in cmd:
                return _completed(cmd, stdout="v5.3.1\n")
            return _completed(cmd, stdout="")

        monkeypatch.setattr("localprod.api.routes.ssl.detect_lan_ip", lambda: "192.168.1.77")
        client, headers, store = _make_ssl_test_client(tmp_path, fake_runner)

        repo_dir = tmp_path / "managed_app"
        repo_dir.mkdir(parents=True, exist_ok=True)
        create_managed = client.post(
            "/api/projects",
            json={
                "slug": "ssl-demo",
                "name": "SSL Demo",
                "domain": "ssl-demo.internal",
                "mode": "managed",
                "path": str(repo_dir),
                "app_port": 8000,
            },
            headers=headers,
        )
        assert create_managed.status_code == 201

        create_attach = client.post(
            "/api/projects",
            json={
                "slug": "attach-demo",
                "name": "Attach Demo",
                "domain": "attach-demo.test",
                "mode": "attach",
                "app_port": 8001,
            },
            headers=headers,
        )
        assert create_attach.status_code == 201

        # 1. Unauthenticated POST /ssl/lan-access returns 403.
        unauth = client.post(
            "/api/projects/ssl-demo/ssl/lan-access",
            json={"enabled": True},
        )
        assert unauth.status_code == 403

        # Spoofed Host header rejected with 403.
        spoofed = client.get(
            "/api/projects/ssl-demo/ssl/helpers",
            headers={"Host": "evil.example.com:8787"},
        )
        assert spoofed.status_code == 403

        # 2. GET /ssl/helpers returns OS trust helpers (+ attach_loopback in Attach Mode).
        helpers_managed = client.get("/api/projects/ssl-demo/ssl/helpers")
        assert helpers_managed.status_code == 200
        hm_body = helpers_managed.json()
        assert hm_body["domain"] == "ssl-demo.internal"
        assert "Import-Certificate" in hm_body["helpers"]["windows"]
        assert "ProxyFix" in hm_body["helpers"]["flask"]
        assert hm_body["attach_loopback"] is None

        helpers_attach = client.get("/api/projects/attach-demo/ssl/helpers")
        assert helpers_attach.status_code == 200
        ha_body = helpers_attach.json()
        assert ha_body["attach_loopback"] is not None
        assert "reachable" in ha_body["attach_loopback"]

        # 3. GET /ssl/qr returns inline segno SVG + offline DNS tip.
        qr_res = client.get("/api/projects/ssl-demo/ssl/qr")
        assert qr_res.status_code == 200
        qr_body = qr_res.json()
        assert qr_body["lan_access"] is False
        assert qr_body["lan_ip"] == "192.168.1.77"
        assert qr_body["url"] == "https://ssl-demo.192.168.1.77.sslip.io"
        assert qr_body["qr_svg"].lstrip().startswith("<svg")
        assert "ssl-demo.internal -> 192.168.1.77" in qr_body["offline_dns_tip"]

        # 4. GET /ssl/root-ca returns downloadable PEM file.
        ca_res = client.get("/api/projects/ssl-demo/ssl/root-ca")
        assert ca_res.status_code == 200
        assert ca_res.headers["content-type"].startswith("application/x-pem-file")
        assert 'filename="localprod-root.crt"' in ca_res.headers["content-disposition"]
        assert ca_res.content == SAMPLE_PEM.encode("utf-8")

        # 5. Authenticated POST /ssl/lan-access enables 0.0.0.0 + sslip.io and reloads Caddy.
        enable_res = client.post(
            "/api/projects/ssl-demo/ssl/lan-access",
            json={"enabled": True},
            headers=headers,
        )
        assert enable_res.status_code == 200
        en_body = enable_res.json()
        assert en_body["lan_access"] is True
        assert en_body["bind_host"] == "0.0.0.0"
        assert en_body["reloaded"] is True
        assert "https://ssl-demo.192.168.1.77.sslip.io" in en_body["caddyfile"]
        assert en_body["qr_svg"].lstrip().startswith("<svg")
        assert store.get_project("ssl-demo").lan_access is True

        runtime_dir = repo_dir / ".localprod" / "runtime"
        assert "https://ssl-demo.192.168.1.77.sslip.io" in (
            runtime_dir / "Caddyfile"
        ).read_text(encoding="utf-8")
        compose_enabled = yaml.safe_load(
            (runtime_dir / "docker-compose.yml").read_text(encoding="utf-8")
        )
        assert compose_enabled["services"]["caddy"]["ports"] == [
            "0.0.0.0:80:80",
            "0.0.0.0:443:443",
        ]
        assert any("reload" in cmd for cmd in commands_seen)

        # 6. Disabling LAN Access when Caddy is stopped restores 127.0.0.1 safely without error.
        caddy_running["active"] = False
        disable_res = client.post(
            "/api/projects/ssl-demo/ssl/lan-access",
            json={"enabled": False},
            headers=headers,
        )
        assert disable_res.status_code == 200
        dis_body = disable_res.json()
        assert dis_body["lan_access"] is False
        assert dis_body["bind_host"] == "127.0.0.1"
        assert dis_body["reloaded"] is False
        assert "sslip.io" not in dis_body["caddyfile"]
        assert store.get_project("ssl-demo").lan_access is False

        compose_disabled = yaml.safe_load(
            (runtime_dir / "docker-compose.yml").read_text(encoding="utf-8")
        )
        assert compose_disabled["services"]["caddy"]["ports"] == [
            "127.0.0.1:80:80",
            "127.0.0.1:443:443",
        ]
