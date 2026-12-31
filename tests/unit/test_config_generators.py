"""Unit tests for VPS presets, headroom math, Caddyfile, Docker Compose v2, and config APIs."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.routes.detect import load_builtin_presets
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.caddy import (
    TOXIPROXY_UPSTREAM,
    render_caddyfile,
    resolve_caddy_upstream,
    validate_fake_domain,
)
from localprod.config.compose import (
    DEFAULT_PKI_VOLUME,
    HOST_GATEWAY_ENTRY,
    build_compose_dict,
    render_compose_yaml,
    write_runtime_configs,
)
from localprod.config.presets import (
    RESOURCE_PRESETS,
    compute_headroom,
    cpu_pct_to_vcpu,
    cpu_vcpu_to_pct,
    preset_to_resource_limits,
)
from localprod.models import EnvVarItem, ProjectConfig, ResourceLimits

pytestmark = pytest.mark.unit

WINDOWS_COMPOSE_EXE = Path(r"C:\Program Files\Docker\cli-plugins\docker-compose.exe")
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _compose_base_cmd() -> list[str]:
    """Return the Docker Compose v2 CLI invocation for schema validation."""
    if sys.platform == "win32" and WINDOWS_COMPOSE_EXE.is_file():
        return [str(WINDOWS_COMPOSE_EXE)]
    if shutil.which("docker") is not None:
        return ["docker", "compose"]
    pytest.fail("Docker Compose v2 binary not found for compose schema validation.")


def _run_compose_config(compose_path: Path) -> subprocess.CompletedProcess[str]:
    """Execute `docker compose -f <path> config` with `shell=False` and an explicit timeout."""
    cmd = [*_compose_base_cmd(), "-f", str(compose_path), "config"]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        shell=False,
        timeout=15.0,
        check=False,
    )


def _sample_project(**overrides: object) -> ProjectConfig:
    """Create a valid default Managed Mode `ProjectConfig` with optional overrides."""
    base: dict[str, object] = {
        "slug": "wagtail-blog",
        "name": "Wagtail Blog",
        "domain": "blog.internal",
        "mode": "managed",
        "path": str(REPO_ROOT),
        "framework": "wagtail",
        "packager": "requirements",
        "app_port": 8000,
        "workers": 2,
        "max_upload_mb": 50,
        "start_cmd": "gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers 2",
        "resources": preset_to_resource_limits("small"),
        "profiles": [],
        "env_vars": [
            EnvVarItem(
                key="DJANGO_SETTINGS_MODULE",
                value="blog.settings.production",
                is_secret=False,
                storage_target="project.yaml",
            ),
            EnvVarItem(
                key="SECRET_KEY",
                value=None,
                is_secret=True,
                masked_value="••••••••••••",
                storage_target=".env.secrets",
            ),
        ],
    }
    base.update(overrides)
    return ProjectConfig.model_validate(base)


def _make_auth_client(tmp_path: Path) -> tuple[TestClient, dict[str, str]]:
    """Build an authenticated `TestClient` rooted at an isolated `tmp_path`."""
    localprod_home = tmp_path / "localprod_home"
    app = create_app(port=8787, localprod_home=localprod_home)
    client = TestClient(app, base_url="http://127.0.0.1:8787")
    auth = app.state.session_auth
    client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)
    headers = {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
    }
    return client, headers


class TestPresetsAndHeadroom:
    """Tests for VPS presets, CPU `%` <-> `vCPU` conversion, and VM-aware RAM headroom."""

    def test_canonical_presets_table(self) -> None:
        assert RESOURCE_PRESETS["tiny"].cpus == 0.5
        assert RESOURCE_PRESETS["tiny"].memory_mb == 512
        assert RESOURCE_PRESETS["small"].cpus == 1.0
        assert RESOURCE_PRESETS["small"].memory_mb == 2048
        assert RESOURCE_PRESETS["medium"].cpus == 2.0
        assert RESOURCE_PRESETS["medium"].memory_mb == 4096
        assert RESOURCE_PRESETS["unlimited"].cpus is None
        assert RESOURCE_PRESETS["unlimited"].memory_mb is None
        assert RESOURCE_PRESETS["unlimited"].swap_lock is False
        assert RESOURCE_PRESETS["unlimited"].pids_limit is None
        assert "custom" in RESOURCE_PRESETS

    def test_cpu_converters_round_trip_and_reject_invalid(self) -> None:
        assert cpu_vcpu_to_pct(0.5) == 50
        assert cpu_vcpu_to_pct(1.0) == 100
        assert cpu_vcpu_to_pct(2.0) == 200
        assert cpu_pct_to_vcpu(50) == 0.5
        assert cpu_pct_to_vcpu(150) == 1.5
        assert cpu_pct_to_vcpu(25) == 0.25

        for bad in (0, -1, float("nan"), float("inf"), True):
            with pytest.raises(ValueError):
                cpu_vcpu_to_pct(bad)  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                cpu_pct_to_vcpu(bad)  # type: ignore[arg-type]

    def test_headroom_vm_binding_and_thresholds(self) -> None:
        # Host has 32 GB, Docker Desktop VM is capped at 8 GB -> must bind on Docker VM.
        ok = compute_headroom(memory_mb=4096, host_ram_mb=32768, docker_vm_ram_mb=8192)
        assert ok.effective_ram_mb == 8192
        assert ok.binding_constraint == "docker_vm"
        assert ok.usage_pct == 50.0
        assert ok.level == "ok"

        warn = compute_headroom(memory_mb=6144, host_ram_mb=32768, docker_vm_ram_mb=8192)
        assert warn.effective_ram_mb == 8192
        assert warn.binding_constraint == "docker_vm"
        assert warn.usage_pct == 75.0
        assert warn.level == "warning"

        crit = compute_headroom(memory_mb=7000, host_ram_mb=32768, docker_vm_ram_mb=8192)
        assert crit.effective_ram_mb == 8192
        assert crit.binding_constraint == "docker_vm"
        assert crit.usage_pct is not None and crit.usage_pct > 80.0
        assert crit.level == "critical"

    def test_headroom_host_binding_and_unlimited(self) -> None:
        host_only = compute_headroom(memory_mb=2048, host_ram_mb=16384, docker_vm_ram_mb=None)
        assert host_only.effective_ram_mb == 16384
        assert host_only.binding_constraint == "host"
        assert host_only.level == "ok"

        unlimited = compute_headroom(memory_mb=None, host_ram_mb=16384, docker_vm_ram_mb=8192)
        assert unlimited.effective_ram_mb == 8192
        assert unlimited.binding_constraint == "docker_vm"
        assert unlimited.usage_pct is None
        assert unlimited.level == "unlimited"

        with pytest.raises(ValueError):
            compute_headroom(memory_mb=0, host_ram_mb=8192, docker_vm_ram_mb=None)


class TestCaddyfileGenerator:
    """Tests for fake domain allowlist and read-only Caddyfile rendering."""

    @pytest.mark.parametrize(
        "valid_domain",
        ["blog.internal", "api.test", "my-app.v2.internal", "shop-01.staging.test"],
    )
    def test_validate_fake_domain_accepts_valid_private_tlds(self, valid_domain: str) -> None:
        assert validate_fake_domain(valid_domain) == valid_domain

    @pytest.mark.parametrize(
        "bad_domain",
        [
            "blog.local",
            "example.com",
            "Blog.internal",
            "blog.internal\nreverse_proxy evil:80",
            "blog.internal { respond 200 }",
            "bad domain.internal",
            ".internal",
            "internal",
            "",
        ],
    )
    def test_validate_fake_domain_rejects_public_tlds_and_injection(self, bad_domain: str) -> None:
        with pytest.raises(ValueError):
            validate_fake_domain(bad_domain)

    def test_render_managed_caddyfile_block_request_body_and_assets(self) -> None:
        project = _sample_project(max_upload_mb=25)
        rendered = render_caddyfile(project)

        assert "\r\n" not in rendered
        assert "http_port 80" in rendered
        assert "https_port 443" in rendered
        assert "auto_https disable_redirects" not in rendered
        assert "blog.internal {" in rendered
        assert "tls internal" in rendered
        assert "request_body {\n        max_size 25MB\n    }" in rendered
        assert "request_body max_size" not in rendered
        assert "handle_path /static/* {" in rendered
        assert 'header Cache-Control "public, max-age=31536000, immutable"' in rendered
        assert "handle_path /media/* {" in rendered
        assert "file_server" in rendered
        assert "reverse_proxy app:8000 {" in rendered
        assert "header_up X-Forwarded-Proto {scheme}" in rendered
        assert "header_up X-Forwarded-For {remote_host}" in rendered
        assert 'X-Content-Type-Options "nosniff"' in rendered
        assert 'X-Frame-Options "SAMEORIGIN"' in rendered

    def test_render_caddyfile_lan_access_and_upstreams(self) -> None:
        # LAN Access adds sslip.io site address.
        lan_project = _sample_project(lan_access=True)
        rendered_lan = render_caddyfile(lan_project, lan_ip="192.168.1.42")
        assert "blog.internal, https://wagtail-blog.192.168.1.42.sslip.io {" in rendered_lan

        with pytest.raises(ValueError):
            render_caddyfile(lan_project, lan_ip="192.168.1.42 {\n}")

        # Attach Mode routes to host.docker.internal and omits /static/ & /media/.
        attach_project = _sample_project(
            slug="fastapi-api",
            domain="api.internal",
            mode="attach",
            path=None,
            app_port=8001,
        )
        rendered_attach = render_caddyfile(attach_project)
        assert "reverse_proxy host.docker.internal:8001 {" in rendered_attach
        assert "handle_path /static/*" not in rendered_attach
        assert "handle_path /media/*" not in rendered_attach

        # Toxiproxy routing when throttling active + profile enabled.
        throttled = _sample_project(throttling_mode="3g", profiles=["toxiproxy"])
        assert resolve_caddy_upstream(throttled) == TOXIPROXY_UPSTREAM
        assert "reverse_proxy toxiproxy:8888 {" in render_caddyfile(throttled)

        # Explicit upstream override (e.g. recorder sidecar) takes precedence.
        assert resolve_caddy_upstream(throttled, upstream_override="recorder:8788") == (
            "recorder:8788"
        )
        assert "reverse_proxy recorder:8788 {" in render_caddyfile(
            throttled,
            upstream_override="recorder:8788",
        )

        # Reject injection in upstream_override.
        with pytest.raises(ValueError):
            render_caddyfile(throttled, upstream_override="app:8000 {\n}")


class TestComposeGeneratorAndSchemaValidation:
    """Tests for docker-compose.yml invariants and live `docker compose config` validation."""

    def test_managed_swap_lock_and_security_invariants(self) -> None:
        project = _sample_project(
            resources=ResourceLimits(
                preset="small",
                cpus=1.0,
                memory_mb=2048,
                swap_lock=True,
                pids_limit=256,
            ),
            profiles=["postgres", "redis", "worker", "mailpit", "toxiproxy", "recorder"],
        )
        compose_dict = build_compose_dict(project)
        compose_yaml = render_compose_yaml(project)

        assert "\r\n" not in compose_yaml
        parsed = yaml.safe_load(compose_yaml)
        assert isinstance(parsed, dict)

        # Caddy defaults to 127.0.0.1 and always includes host-gateway.
        caddy = compose_dict["services"]["caddy"]
        assert caddy["ports"] == ["127.0.0.1:80:80", "127.0.0.1:443:443"]
        assert HOST_GATEWAY_ENTRY in caddy["extra_hosts"]
        assert f"{DEFAULT_PKI_VOLUME}:/data" in caddy["volumes"]

        # App never exposes host ports and uses Dockerfile.prod by default.
        app_svc = compose_dict["services"]["app"]
        assert "ports" not in app_svc
        assert app_svc["expose"] == ["8000"]
        assert app_svc["build"]["dockerfile"] == "Dockerfile.prod"
        assert app_svc["init"] is True
        assert app_svc["stop_grace_period"] == "10s"

        # Swap-Lock at service root ONLY (never inside deploy!).
        limits = app_svc["deploy"]["resources"]["limits"]
        assert limits == {"cpus": "1", "memory": "2048M", "pids": 256}
        assert "memswap_limit" not in limits
        assert "memswap_limit" not in app_svc["deploy"]
        assert app_svc["mem_limit"] == "2048M"
        assert app_svc["memswap_limit"] == "2048M"

        # Worker shares resource limits & swap-lock and Redis DB 0/1.
        worker_svc = compose_dict["services"]["worker"]
        assert worker_svc["deploy"]["resources"]["limits"] == limits
        assert worker_svc["mem_limit"] == "2048M"
        assert worker_svc["memswap_limit"] == "2048M"
        assert worker_svc["environment"]["REDIS_BROKER_URL"] == "redis://redis:6379/0"
        assert worker_svc["environment"]["REDIS_RESULT_BACKEND"] == "redis://redis:6379/1"

        # Mailpit ALWAYS enables MP_ENABLE_CHAOS=true.
        mailpit = compose_dict["services"]["mailpit"]
        assert mailpit["environment"]["MP_ENABLE_CHAOS"] == "true"

        # Postgres enables DB-side pg_stat_statements without any in-app SQL profiler agent.
        postgres_svc = compose_dict["services"]["postgres"]
        assert postgres_svc["command"] == [
            "postgres",
            "-c",
            "shared_preload_libraries=pg_stat_statements",
            "-c",
            "pg_stat_statements.track=all",
            "-c",
            "pg_stat_statements.max=5000",
        ]

        # Toxiproxy NEVER uses NET_ADMIN or privileged.
        toxiproxy = compose_dict["services"]["toxiproxy"]
        assert "cap_add" not in toxiproxy
        assert "privileged" not in toxiproxy
        assert "NET_ADMIN" not in compose_yaml
        assert HOST_GATEWAY_ENTRY in toxiproxy["extra_hosts"]

        # Recorder ALWAYS includes host-gateway.
        recorder = compose_dict["services"]["recorder"]
        assert HOST_GATEWAY_ENTRY in recorder["extra_hosts"]

        # Secrets NEVER leak into generated YAML.
        assert "SECRET_KEY" not in app_svc.get("environment", {})
        assert "••••••••" not in compose_yaml

    def test_unlimited_and_attach_and_lan_and_custom_dockerfile(self) -> None:
        unlimited_proj = _sample_project(
            use_custom_dockerfile=True,
            lan_access=True,
            resources=preset_to_resource_limits("unlimited"),
        )
        unlimited_compose = build_compose_dict(unlimited_proj)
        assert unlimited_compose["services"]["caddy"]["ports"] == [
            "0.0.0.0:80:80",
            "0.0.0.0:443:443",
        ]
        app_svc = unlimited_compose["services"]["app"]
        assert app_svc["build"]["dockerfile"] == "Dockerfile"
        assert "deploy" not in app_svc
        assert "mem_limit" not in app_svc
        assert "memswap_limit" not in app_svc

        # Swap-lock disabled keeps deploy limits without root memswap_limit.
        no_swap = _sample_project(
            resources=ResourceLimits(
                preset="custom",
                cpus=1.5,
                memory_mb=1024,
                swap_lock=False,
                pids_limit=128,
            )
        )
        no_swap_app = build_compose_dict(no_swap)["services"]["app"]
        assert no_swap_app["deploy"]["resources"]["limits"] == {
            "cpus": "1.5",
            "memory": "1024M",
            "pids": 128,
        }
        assert "mem_limit" not in no_swap_app
        assert "memswap_limit" not in no_swap_app

        # Attach Mode omits `app` and `worker`.
        attach_proj = _sample_project(
            slug="attached-api",
            domain="api.test",
            mode="attach",
            path=None,
            app_port=8001,
            profiles=["worker", "mailpit", "recorder"],
        )
        attach_compose = build_compose_dict(attach_proj)
        assert "app" not in attach_compose["services"]
        assert "worker" not in attach_compose["services"]
        assert attach_compose["services"]["recorder"]["environment"]["LOCALPROD_UPSTREAM"] == (
            "host.docker.internal:8001"
        )

    def test_write_runtime_configs_uses_lf_endings(self, tmp_path: Path) -> None:
        project = _sample_project(profiles=["postgres", "mailpit"])
        runtime_dir = tmp_path / "runtime"
        written = write_runtime_configs(project, runtime_dir, project_dir=tmp_path)

        assert written["caddyfile"].is_file()
        assert written["compose"].is_file()
        assert b"\r\n" not in written["caddyfile"].read_bytes()
        assert b"\r\n" not in written["compose"].read_bytes()

    @pytest.mark.parametrize(
        "scenario_name,project_kwargs,include_env_file",
        [
            ("tiny", {"resources": preset_to_resource_limits("tiny")}, False),
            ("small", {"resources": preset_to_resource_limits("small")}, False),
            ("medium", {"resources": preset_to_resource_limits("medium")}, False),
            ("unlimited", {"resources": preset_to_resource_limits("unlimited")}, False),
            (
                "attach",
                {
                    "slug": "attach-app",
                    "domain": "attach.internal",
                    "mode": "attach",
                    "path": None,
                    "app_port": 8001,
                    "resources": preset_to_resource_limits("unlimited"),
                },
                False,
            ),
            (
                "swap_lock",
                {
                    "resources": ResourceLimits(
                        preset="custom",
                        cpus=1.5,
                        memory_mb=1536,
                        swap_lock=True,
                        pids_limit=256,
                    ),
                },
                False,
            ),
            (
                "all_profiles",
                {
                    "lan_access": True,
                    "throttling_mode": "3g",
                    "resources": preset_to_resource_limits("small"),
                    "profiles": [
                        "postgres",
                        "redis",
                        "worker",
                        "mailpit",
                        "toxiproxy",
                        "recorder",
                    ],
                },
                True,
            ),
        ],
    )
    def test_docker_compose_config_validates_every_preset(
        self,
        tmp_path: Path,
        scenario_name: str,
        project_kwargs: dict[str, object],
        include_env_file: bool,
    ) -> None:
        scenario_dir = tmp_path / scenario_name
        runtime_dir = scenario_dir / "runtime"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        if include_env_file:
            (scenario_dir / ".env.secrets").write_text(
                "SECRET_KEY=unit-test-placeholder\n",
                encoding="utf-8",
                newline="\n",
            )

        project = _sample_project(**project_kwargs)
        written = write_runtime_configs(
            project,
            runtime_dir,
            project_dir=scenario_dir,
            http_port=18080,
            https_port=18443,
            lan_ip="192.168.1.42" if project.lan_access else None,
            include_env_file=include_env_file,
            env_secrets_path="../.env.secrets",
        )
        result = _run_compose_config(written["compose"])
        assert result.returncode == 0, (
            f"docker compose config failed for {scenario_name!r}:\n"
            f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )

    def test_docker_compose_config_validates_all_builtin_framework_presets(
        self,
        tmp_path: Path,
    ) -> None:
        presets = load_builtin_presets()
        assert len(presets) == 4
        for preset in presets:
            runtime_dir = tmp_path / preset.framework / "runtime"
            project = _sample_project(
                slug=f"{preset.framework}-demo",
                name=f"{preset.framework.title()} Demo",
                domain=f"{preset.framework}.internal",
                framework=preset.framework,
                app_port=preset.app_port,
                workers=preset.workers,
                max_upload_mb=preset.max_upload_mb,
                pre_start_cmd=preset.pre_start_cmd,
                start_cmd=preset.start_cmd,
                apt_packages=preset.apt_packages,
                profiles=preset.profiles,
                resources=preset_to_resource_limits("small"),
            )
            written = write_runtime_configs(project, runtime_dir, project_dir=tmp_path)
            result = _run_compose_config(written["compose"])
            assert result.returncode == 0, (
                f"docker compose config failed for preset {preset.framework!r}: {result.stderr}"
            )


class TestConfigApiRoutes:
    """Tests for read-only Caddyfile/Compose preview routes and POST /api/headroom."""

    def test_caddyfile_compose_and_headroom_endpoints(self, tmp_path: Path) -> None:
        client, headers = _make_auth_client(tmp_path)
        repo_dir = tmp_path / "demo_repo"
        repo_dir.mkdir(parents=True, exist_ok=True)

        create_payload = {
            "slug": "demo-web",
            "name": "Demo Web",
            "domain": "demo.internal",
            "mode": "managed",
            "path": str(repo_dir),
            "app_port": 8000,
            "max_upload_mb": 32,
            "profiles": ["postgres", "mailpit"],
            "env_vars": [
                {"key": "APP_ENV", "value": "production", "is_secret": False},
                {"key": "API_SECRET", "value": "top-secret-never-leak", "is_secret": True},
            ],
        }
        create_res = client.post("/api/projects", json=create_payload, headers=headers)
        assert create_res.status_code == 201

        # Read-only Caddyfile endpoint.
        caddy_res = client.get("/api/projects/demo-web/caddyfile")
        assert caddy_res.status_code == 200
        caddy_body = caddy_res.json()
        assert caddy_body["slug"] == "demo-web"
        assert caddy_body["read_only"] is True
        assert "demo.internal {" in caddy_body["caddyfile"]
        assert "max_size 32MB" in caddy_body["caddyfile"]

        # Must remain strictly read-only (no PUT/POST editing route).
        put_res = client.put(
            "/api/projects/demo-web/caddyfile",
            json={"caddyfile": "evil"},
            headers=headers,
        )
        assert put_res.status_code == 405

        # Read-only Compose preview + headroom endpoint.
        compose_res = client.get(
            "/api/projects/demo-web/compose",
            params={"host_ram_mb": 32768, "docker_vm_ram_mb": 8192},
        )
        assert compose_res.status_code == 200
        compose_body = compose_res.json()
        assert compose_body["slug"] == "demo-web"
        assert compose_body["read_only"] is True
        assert "top-secret-never-leak" not in compose_body["compose_yaml"]
        parsed_compose = yaml.safe_load(compose_body["compose_yaml"])
        assert "caddy" in parsed_compose["services"]
        assert "app" in parsed_compose["services"]
        assert "postgres" in parsed_compose["services"]
        assert "mailpit" in parsed_compose["services"]
        assert compose_body["headroom"]["binding_constraint"] == "docker_vm"
        assert compose_body["headroom"]["effective_ram_mb"] == 8192

        # Unknown slug returns 404.
        assert client.get("/api/projects/does-not-exist/caddyfile").status_code == 404
        assert client.get("/api/projects/does-not-exist/compose").status_code == 404

        # POST /api/headroom requires token + CSRF.
        unauth = client.post(
            "/api/headroom",
            json={"memory_mb": 7000, "host_ram_mb": 32768, "docker_vm_ram_mb": 8192},
        )
        assert unauth.status_code == 403

        headroom_res = client.post(
            "/api/headroom",
            json={"memory_mb": 7000, "host_ram_mb": 32768, "docker_vm_ram_mb": 8192},
            headers=headers,
        )
        assert headroom_res.status_code == 200
        hr_body = headroom_res.json()
        assert hr_body["level"] == "critical"
        assert hr_body["binding_constraint"] == "docker_vm"
        assert hr_body["effective_ram_mb"] == 8192

        # Spoofed Host header is rejected with 403.
        spoofed = client.get(
            "/api/projects/demo-web/caddyfile",
            headers={"Host": "evil.example.com:8787"},
        )
        assert spoofed.status_code == 403
