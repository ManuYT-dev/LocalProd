"""Unit tests for Commit 12: DockerManager lifecycle, cgroup telemetry, logs, and API routes."""

from __future__ import annotations

import io
import json
import re
import subprocess
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    TOKEN_HEADER_NAME,
    SessionAuth,
)
from localprod.config.presets import preset_to_resource_limits
from localprod.config.store import ProjectStore
from localprod.docker.client import (
    DockerError,
    DockerManager,
    _parse_cpu_percent,
    _parse_cpu_stat_throttled,
    _parse_memory_mb,
    compose_project_name,
    resolve_compose_cmd,
    validate_compose_project_name,
)
from localprod.models import ProjectConfig, ResourceLimits
from tests.fixtures.minimal_app.app import GracefulHTTPServer, MinimalAppHandler, is_safe_filename

pytestmark = pytest.mark.unit

EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)
REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _cp(
    cmd: list[str],
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    """Build a synthetic `CompletedProcess[str]` for mocked Docker CLI tests."""
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class _FakePopen:
    """Deterministic in-memory `Popen` stand-in for testing SSE log streaming & cleanup."""

    def __init__(self, lines: list[str], *, hang_at_eof: bool = False) -> None:
        payload = "".join(lines)
        self.stdout = io.StringIO(payload)
        self._hang_at_eof = hang_at_eof
        self.terminated = False
        self.killed = False
        self._returncode: int | None = None if hang_at_eof else 0

    def poll(self) -> int | None:
        """Return None while running, or exit status once terminated."""
        return self._returncode

    def terminate(self) -> None:
        """Record graceful termination of the streaming log process."""
        self.terminated = True
        self._returncode = -15

    def kill(self) -> None:
        """Record force kill of the streaming log process."""
        self.killed = True
        self._returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        """Return exit code immediately without sleeping."""
        _ = timeout
        if self._returncode is None:
            self._returncode = 0
        return self._returncode


def _auth_headers(auth: SessionAuth) -> dict[str, str]:
    """Build valid loopback token, CSRF, and Origin headers."""
    return {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
        "Origin": "http://127.0.0.1:8787",
    }


def _sample_project(repo_dir: Path, **overrides: Any) -> ProjectConfig:
    """Build a valid Managed Mode `ProjectConfig` rooted at `repo_dir`."""
    data: dict[str, Any] = {
        "slug": "wagtail-blog",
        "name": "Wagtail Blog",
        "domain": "blog.internal",
        "mode": "managed",
        "path": str(repo_dir),
        "framework": "wagtail",
        "packager": "requirements",
        "app_port": 8000,
        "use_custom_dockerfile": True,
        "custom_dockerfile": True,
        "start_cmd": "python /app/app.py",
        "resources": preset_to_resource_limits("small"),
        "profiles": [],
    }
    data.update(overrides)
    return ProjectConfig.model_validate(data)


class TestMinimalFixtureAndHelpers:
    """Verify `tests/fixtures/minimal_app/` LF invariants and pure parsing helpers."""

    def test_minimal_app_files_use_lf_and_safe_filename_guards(self) -> None:
        fixture_dir = REPO_ROOT / "tests" / "fixtures" / "minimal_app"
        dockerfile = fixture_dir / "Dockerfile"
        app_py = fixture_dir / "app.py"

        assert dockerfile.is_file()
        assert app_py.is_file()
        assert b"\r\n" not in dockerfile.read_bytes()
        assert b"\r\n" not in app_py.read_bytes()
        assert "USER appuser" in dockerfile.read_text(encoding="utf-8")

        assert is_safe_filename("hero-01.jpg") is True
        assert is_safe_filename("report_2026.pdf") is True
        for bad in ("", "../evil.txt", "..", "a/b.txt", "a\\b.txt", ".hidden", "bad\x00.txt"):
            assert is_safe_filename(bad) is False

    def test_minimal_app_routes_uploads_cookies_and_debug_modes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        static_dir = tmp_path / "static"
        media_dir = tmp_path / "media"
        static_dir.mkdir()
        media_dir.mkdir()
        (static_dir / "app.txt").write_text("hello-static\n", encoding="utf-8", newline="\n")

        server = GracefulHTTPServer(
            ("127.0.0.1", 0),
            MinimalAppHandler,
            static_dir=static_dir,
            media_dir=media_dir,
        )
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.daemon = True
        thread.start()
        base = f"http://127.0.0.1:{port}"

        try:
            monkeypatch.delenv("DEBUG", raising=False)
            assert httpx.get(f"{base}/health").json() == {"status": "ok"}
            assert httpx.get(f"{base}/healthz").json() == {"status": "ok"}

            root_res = httpx.get(f"{base}/", headers={"X-Forwarded-Proto": "https"})
            assert root_res.status_code == 200
            assert root_res.json()["x_forwarded_proto"] == "https"
            assert root_res.json()["debug"] is False

            static_res = httpx.get(f"{base}/static/app.txt")
            assert static_res.status_code == 200
            assert static_res.text == "hello-static\n"
            assert "max-age=3600" in static_res.headers["cache-control"]

            bad_up = httpx.post(f"{base}/upload?name=../escape.txt", content=b"evil")
            assert bad_up.status_code == 400

            good_up = httpx.post(f"{base}/upload?name=sample.bin", content=b"payload-1234")
            assert good_up.status_code == 201
            assert good_up.json()["bytes"] == 12

            media_res = httpx.get(f"{base}/media/sample.bin")
            assert media_res.status_code == 200
            assert media_res.content == b"payload-1234"
            assert httpx.get(f"{base}/media/missing.bin").status_code == 404

            cookie_https = httpx.get(
                f"{base}/set-cookie",
                headers={"X-Forwarded-Proto": "https"},
            )
            assert "Secure" in cookie_https.headers["set-cookie"]
            assert "HttpOnly" in cookie_https.headers["set-cookie"]

            cookie_http = httpx.get(f"{base}/set-cookie")
            assert "Secure" not in cookie_http.headers["set-cookie"]

            assert httpx.get(f"{base}/slow?ms=5").json()["slept_ms"] == 5
            assert httpx.get(f"{base}/cpu-burn?ms=5").status_code == 200
            assert (
                httpx.get(
                    f"{base}/headers",
                    headers={"X-Custom-Probe": "ok"},
                ).json()["headers"]["x-custom-probe"]
                == "ok"
            )
            assert (
                httpx.get(
                    f"{base}/echo-secret",
                    headers={"Authorization": "Bearer demo"},
                ).json()["has_authorization"]
                is True
            )

            err_prod = httpx.get(f"{base}/500")
            assert err_prod.status_code == 500
            assert "Traceback" not in err_prod.text

            monkeypatch.setenv("DEBUG", "true")
            err_dbg = httpx.get(f"{base}/500")
            assert err_dbg.status_code == 500
            assert "Traceback" in err_dbg.text
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_compose_project_name_and_telemetry_parsers(self) -> None:
        assert compose_project_name("wagtail-blog") == "localprod_wagtail-blog"
        assert validate_compose_project_name("localprod_test_abc123") == "localprod_test_abc123"

        for bad in ("", "-f", "UpperCase", "bad space", "a;rm"):
            with pytest.raises(ValueError):
                validate_compose_project_name(bad)

        assert _parse_cpu_percent("24.50%") == 24.5
        assert _parse_cpu_percent("--") == 0.0
        assert _parse_memory_mb("512KiB / 2GiB") == 0.5
        assert _parse_memory_mb("42.5MiB / 512MiB") == 42.5
        assert _parse_memory_mb("1.5GiB / 8GiB") == 1536.0
        assert _parse_memory_mb("-- / --") == 0.0

        assert (
            _parse_cpu_stat_throttled("usage_usec 1200\nnr_periods 40\nnr_throttled 0\n") is False
        )
        assert _parse_cpu_stat_throttled("usage_usec 9200\nnr_periods 50\nnr_throttled 7\n") is True


class TestResolveComposeAndLifecycle:
    """Test `resolve_compose_cmd`, `up`, `stop`, `down`, `restart`, and `reload_caddy`."""

    def test_resolve_compose_cmd_primary_windows_fallback_and_missing(
        self,
        tmp_path: Path,
    ) -> None:
        assert (
            resolve_compose_cmd(
                command_runner=lambda cmd, _t: _cp(cmd, 0, "5.3.1\n"),
                platform_name="linux",
            )
            == ["docker", "compose"]
        )

        fake_exe = tmp_path / "docker-compose.exe"
        fake_exe.write_text("", encoding="utf-8")

        def win_fallback_runner(cmd: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "compose"]:
                return _cp(cmd, 1, "", "unknown command: compose")
            if cmd[0] == str(fake_exe):
                return _cp(cmd, 0, "v5.3.1\n")
            return _cp(cmd, 1)

        assert resolve_compose_cmd(
            command_runner=win_fallback_runner,
            platform_name="win32",
            windows_compose_fallback=fake_exe,
        ) == [str(fake_exe)]

        with pytest.raises(DockerError, match="Compose v2"):
            resolve_compose_cmd(
                command_runner=lambda cmd, _t: _cp(cmd, 1, "", "missing"),
                platform_name="linux",
            )

    def test_up_stop_down_restart_sigterm_sigkill_and_reload_caddy(
        self,
        tmp_path: Path,
    ) -> None:
        repo_dir = tmp_path / "blog_repo"
        repo_dir.mkdir()
        runtime_dir = repo_dir / ".localprod" / "runtime"
        recorded_cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            recorded_cmds.append(cmd)
            if cmd[:3] == ["docker", "compose", "version"]:
                return _cp(cmd, 0, "5.3.1\n")
            if cmd[:2] == ["docker", "ps"] and "{{.ID}}" in cmd:
                if "label=com.docker.compose.service=caddy" in cmd:
                    return _cp(cmd, 0, "cid_caddy_001\n")
                return _cp(cmd, 0, "cid_app_001\n")
            if cmd[:2] == ["docker", "ps"]:
                rows = [
                    json.dumps(
                        {
                            "ID": "cid_caddy_001",
                            "State": "running",
                            "Labels": (
                                "com.docker.compose.project=localprod_wagtail-blog,"
                                "com.docker.compose.service=caddy"
                            ),
                        }
                    ),
                    json.dumps(
                        {
                            "ID": "cid_app_001",
                            "State": "running",
                            "Labels": (
                                "com.docker.compose.project=localprod_wagtail-blog,"
                                "com.docker.compose.service=app"
                            ),
                        }
                    ),
                ]
                return _cp(cmd, 0, "\n".join(rows) + "\n")
            if cmd[:2] == ["docker", "inspect"]:
                inspect_payload = [
                    {
                        "Id": "cid_caddy_001_full",
                        "Config": {"Labels": {"com.docker.compose.service": "caddy"}},
                        "State": {"Status": "running", "Running": True, "ExitCode": 0},
                        "HostConfig": {"NanoCpus": 0, "Memory": 0},
                    },
                    {
                        "Id": "cid_app_001_full",
                        "Config": {"Labels": {"com.docker.compose.service": "app"}},
                        "State": {"Status": "running", "Running": True, "ExitCode": 0},
                        "HostConfig": {
                            "NanoCpus": 1_000_000_000,
                            "Memory": 2048 * 1024 * 1024,
                        },
                    },
                ]
                return _cp(cmd, 0, json.dumps(inspect_payload))
            if cmd[:2] == ["docker", "stats"]:
                stats_lines = [
                    json.dumps(
                        {
                            "ID": "cid_caddy_001",
                            "CPUPerc": "1.20%",
                            "MemUsage": "32MiB / 8GiB",
                        }
                    ),
                    json.dumps(
                        {
                            "ID": "cid_app_001",
                            "CPUPerc": "18.75%",
                            "MemUsage": "256MiB / 2GiB",
                        }
                    ),
                ]
                return _cp(cmd, 0, "\n".join(stats_lines) + "\n")
            return _cp(cmd, 0, "")

        manager = DockerManager(
            localprod_home=tmp_path / "home",
            command_runner=fake_runner,
            probe_cgroup_throttling=False,
        )
        project = _sample_project(repo_dir)
        states = manager.up(
            project,
            project_dir=repo_dir,
            runtime_dir=runtime_dir,
            http_port=18080,
            https_port=18443,
            pki_volume="localprod_test_pki_unit",
        )

        assert (runtime_dir / "docker-compose.yml").is_file()
        assert (runtime_dir / "Caddyfile").is_file()
        assert b"\r\n" not in (runtime_dir / "Caddyfile").read_bytes()
        assert any("up" in c and "-d" in c and "--build" in c for c in recorded_cmds)

        by_id = {s.id: s for s in states}
        assert by_id["proxy"].status == "running"
        assert by_id["proxy"].ram_mb == 32.0
        assert by_id["app"].status == "running"
        assert by_id["app"].cpu_pct == 18.75
        assert by_id["app"].ram_mb == 256.0
        assert by_id["app"].cpu_cap_pct == 100.0
        assert by_id["app"].ram_cap_mb == 2048.0

        # SIGTERM restart uses `docker compose ... restart -t 12 app`.
        recorded_cmds.clear()
        manager.restart(
            "localprod_wagtail-blog",
            "app",
            runtime_dir=runtime_dir,
            signal="SIGTERM",
            grace_period_s=12,
        )
        assert any("restart" in c and "-t" in c and "12" in c and "app" in c for c in recorded_cmds)

        # SIGKILL restart runs `docker kill --signal=SIGKILL <cid>` then `docker start <cid>`.
        recorded_cmds.clear()
        manager.restart(
            "localprod_wagtail-blog",
            "app",
            runtime_dir=runtime_dir,
            signal="SIGKILL",
        )
        assert ["docker", "kill", "--signal=SIGKILL", "cid_app_001"] in recorded_cmds
        assert ["docker", "start", "cid_app_001"] in recorded_cmds

        # reload_caddy updates Caddyfile with LF endings and runs `caddy reload`.
        recorded_cmds.clear()
        manager.reload_caddy(
            "localprod_wagtail-blog",
            runtime_dir=runtime_dir,
            caddyfile_content="blog.internal {\r\n    tls internal\r\n}\r\n",
        )
        assert b"\r\n" not in (runtime_dir / "Caddyfile").read_bytes()
        assert [
            "docker",
            "exec",
            "cid_caddy_001",
            "caddy",
            "reload",
            "--config",
            "/etc/caddy/Caddyfile",
        ] in recorded_cmds

        # stop & down
        recorded_cmds.clear()
        manager.stop("localprod_wagtail-blog", runtime_dir=runtime_dir)
        assert any(c[-1] == "stop" for c in recorded_cmds)

        recorded_cmds.clear()
        manager.down("localprod_wagtail-blog", runtime_dir=runtime_dir)
        assert any("down" in c and "-v" in c and "--remove-orphans" in c for c in recorded_cmds)


class TestOomThrottlingSwitchGuardAndUpdate:
    """Test OOM 137 detection, single-active-stack guard, and paired `docker update`."""

    def test_oom_137_and_throttling_telemetry_detection(self, tmp_path: Path) -> None:
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()

        def fake_runner(cmd: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "ps"]:
                return _cp(
                    cmd,
                    0,
                    "\n".join(
                        [
                            json.dumps({"ID": "c_app"}),
                            json.dumps({"ID": "c_worker"}),
                        ]
                    ),
                )
            if cmd[:2] == ["docker", "inspect"]:
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        [
                            {
                                "Id": "c_app",
                                "Config": {"Labels": {"com.docker.compose.service": "app"}},
                                "State": {
                                    "Status": "running",
                                    "Running": True,
                                    "ExitCode": 0,
                                    "OOMKilled": False,
                                },
                                "HostConfig": {"NanoCpus": 500_000_000, "Memory": 512 * 1048576},
                            },
                            {
                                "Id": "c_worker",
                                "Config": {"Labels": {"com.docker.compose.service": "worker"}},
                                "State": {
                                    "Status": "exited",
                                    "Running": False,
                                    "ExitCode": 137,
                                    "OOMKilled": True,
                                },
                                "HostConfig": {"NanoCpus": 500_000_000, "Memory": 512 * 1048576},
                            },
                        ]
                    ),
                )
            if cmd[:2] == ["docker", "exec"] and "/sys/fs/cgroup/cpu.stat" in cmd:
                return _cp(cmd, 0, "nr_periods 100\nnr_throttled 19\nthrottled_usec 48000\n")
            if cmd[:2] == ["docker", "stats"]:
                return _cp(
                    cmd,
                    0,
                    json.dumps({"ID": "c_app", "CPUPerc": "49.8%", "MemUsage": "310MiB / 512MiB"}),
                )
            return _cp(cmd, 0, "")

        manager = DockerManager(
            localprod_home=tmp_path / "home",
            command_runner=fake_runner,
            probe_cgroup_throttling=True,
        )
        proj = _sample_project(repo_dir, profiles=["worker"])
        states = {s.id: s for s in manager.get_service_states(proj)}

        assert states["app"].status == "running"
        assert states["app"].throttled is True
        assert states["app"].cpu_cap_pct == 50.0
        assert states["worker"].status == "error"
        assert states["worker"].oom_killed is True
        assert states["worker"].exit_code == 137

    def test_single_active_stack_switch_guard(self, tmp_path: Path) -> None:
        recorded: list[list[str]] = []

        def fake_runner(cmd: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            recorded.append(cmd)
            if cmd[:3] == ["docker", "compose", "version"]:
                return _cp(cmd, 0, "5.3.1\n")
            if cmd[:2] == ["docker", "ps"]:
                row = {
                    "ID": "cid_blog",
                    "Labels": "com.docker.compose.project=localprod_wagtail-blog",
                }
                return _cp(cmd, 0, json.dumps(row) + "\n")
            return _cp(cmd, 0, "")

        manager = DockerManager(localprod_home=tmp_path / "home", command_runner=fake_runner)

        conflict = manager.switch_active_stack("flask-shop", stop_current=False)
        assert conflict["conflict"] is True
        assert conflict["current_slug"] == "wagtail-blog"
        assert not any(c[-1] == "stop" for c in recorded)

        resolved = manager.switch_active_stack("flask-shop", stop_current=True)
        assert resolved["conflict"] is False
        assert resolved["stopped_slug"] == "wagtail-blog"
        assert any(
            "-p" in c and "localprod_wagtail-blog" in c and c[-1] == "stop" for c in recorded
        )

    def test_paired_docker_update_linux_swap_lock_and_windows_guard(
        self,
        tmp_path: Path,
    ) -> None:
        home = tmp_path / "home"
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        store = ProjectStore(localprod_home=home)
        store.save_project(_sample_project(repo_dir))

        update_cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "update"]:
                update_cmds.append(cmd)
                return _cp(cmd, 0, "cid_app_99\n")
            if cmd[:2] == ["docker", "ps"] and "{{.ID}}" in cmd:
                return _cp(cmd, 0, "cid_app_99\n")
            if cmd[:2] == ["docker", "info"] and "{{.OSType}}" in cmd:
                return _cp(cmd, 0, "linux\n")
            return _cp(cmd, 0, "")

        manager = DockerManager(
            localprod_home=home,
            project_store=store,
            command_runner=fake_runner,
        )

        # 1. swap_lock=True -> --memory 1024m --memory-swap 1024m paired!
        res_locked = manager.update_container_resources(
            "localprod_wagtail-blog",
            "app",
            cpus=1.5,
            memory_mb=1024,
            swap_lock=True,
        )
        assert res_locked["updated"] is True
        assert res_locked["memory_swap_mb"] == 1024
        assert update_cmds[-1] == [
            "docker",
            "update",
            "--cpus",
            "1.5",
            "--memory",
            "1024m",
            "--memory-swap",
            "1024m",
            "cid_app_99",
        ]

        saved = store.get_project("wagtail-blog")
        assert saved.resources == ResourceLimits(
            preset="custom",
            cpus=1.5,
            memory_mb=1024,
            swap_lock=True,
            pids_limit=256,
        )

        # 2. swap_lock=False -> --memory 1024m --memory-swap 2048m paired!
        res_unlocked = manager.update_container_resources(
            "localprod_wagtail-blog",
            "app",
            cpus=None,
            memory_mb=1024,
            swap_lock=False,
        )
        assert res_unlocked["updated"] is True
        assert res_unlocked["memory_swap_mb"] == 2048
        assert update_cmds[-1] == [
            "docker",
            "update",
            "--memory",
            "1024m",
            "--memory-swap",
            "2048m",
            "cid_app_99",
        ]
        assert store.get_project("wagtail-blog").resources.swap_lock is False

        # 3. Windows containers -> graceful unsupported notice without invoking `docker update`.
        before_count = len(update_cmds)
        win_res = manager.update_container_resources(
            "localprod_wagtail-blog",
            "app",
            cpus=2.0,
            memory_mb=1536,
            swap_lock=True,
            ostype="windows",
        )
        assert win_res["supported"] is False
        assert win_res["updated"] is False
        assert win_res["ostype"] == "windows"
        assert len(update_cmds) == before_count
        assert store.get_project("wagtail-blog").resources.memory_mb == 1536


class TestDockerApiRoutesAuthAttachAndSse:
    """Test FastAPI Docker endpoints, auth guards, Attach Mode 400s, and SSE log stream."""

    def test_routes_auth_conflict_409_attach_400_redaction_and_sse(
        self,
        tmp_path: Path,
    ) -> None:
        home = tmp_path / "home"
        repo_a = tmp_path / "repo_a"
        repo_b = tmp_path / "repo_b"
        repo_a.mkdir()
        repo_b.mkdir()

        store = ProjectStore(localprod_home=home)
        proj_a = _sample_project(repo_a, slug="wagtail-blog", domain="blog.internal")
        proj_b = _sample_project(repo_b, slug="flask-shop", domain="shop.test")
        attach_proj = ProjectConfig(
            slug="attached-api",
            name="Attached API",
            domain="api.internal",
            mode="attach",
            path=None,
            app_port=8001,
            resources=preset_to_resource_limits("unlimited"),
        )
        store.save_project(proj_a, secret_updates={"SUPER_SECRET": "top-secret-token-7788"})
        store.trust_workspace(repo_a)
        store.save_project(proj_b)
        store.trust_workspace(repo_b)
        store.save_project(attach_proj)

        running_stack = ["localprod_wagtail-blog"]
        popens_created: list[_FakePopen] = []

        def fake_runner(cmd: list[str], _t: float) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["docker", "compose", "version"]:
                return _cp(cmd, 0, "5.3.1\n")
            if cmd[:2] == ["docker", "ps"] and "status=running" in cmd:
                if not running_stack:
                    return _cp(cmd, 0, "")
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "ID": "cid_1",
                            "Labels": f"com.docker.compose.project={running_stack[0]}",
                        }
                    )
                    + "\n",
                )
            if cmd[:2] == ["docker", "ps"] and "{{.ID}}" in cmd:
                return _cp(cmd, 0, "cid_live_01\n")
            if "logs" in cmd:
                return _cp(
                    cmd,
                    0,
                    "[INFO] booting with token top-secret-token-7788\n[INFO] ready\n",
                )
            if cmd[-1] == "stop" and "-p" in cmd:
                cp_idx = cmd.index("-p") + 1
                if cmd[cp_idx] in running_stack:
                    running_stack.remove(cmd[cp_idx])
                return _cp(cmd, 0, "")
            if "up" in cmd and "-p" in cmd:
                cp_idx = cmd.index("-p") + 1
                running_stack[:] = [cmd[cp_idx]]
                return _cp(cmd, 0, "")
            if cmd[:2] == ["docker", "info"] and "{{.OSType}}" in cmd:
                return _cp(cmd, 0, "linux\n")
            return _cp(cmd, 0, "")

        def fake_popen(cmd: list[str]) -> Any:
            _ = cmd
            fp = _FakePopen(
                [
                    "2026-01-01T00:00:00Z [INFO] listening on :8000\n",
                    "2026-01-01T00:00:01Z [WARN] secret=top-secret-token-7788\n",
                ]
            )
            popens_created.append(fp)
            return fp

        manager = DockerManager(
            localprod_home=home,
            project_store=store,
            command_runner=fake_runner,
            popen_factory=fake_popen,
            probe_cgroup_throttling=False,
        )
        app = create_app(
            host="127.0.0.1",
            port=8787,
            localprod_home=home,
            project_store=store,
            docker_manager=manager,
        )
        auth: SessionAuth = app.state.session_auth
        client = TestClient(app, base_url="http://127.0.0.1:8787")
        client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)
        headers = _auth_headers(auth)

        # 1. Unauthenticated mutating endpoints MUST return 403.
        assert client.post("/api/projects/wagtail-blog/stack/up").status_code == 403
        assert client.post("/api/projects/wagtail-blog/stack/stop").status_code == 403
        assert (
            client.post(
                "/api/projects/wagtail-blog/services/app/action",
                json={"action": "restart"},
            ).status_code
            == 403
        )
        assert (
            client.put(
                "/api/projects/wagtail-blog/services/app/resources",
                json={"memory_mb": 1024, "swap_lock": True},
            ).status_code
            == 403
        )

        # 2. Single-active-stack conflict returns 409 when wagtail-blog is active, then 200.
        conflict_resp = client.post(
            "/api/projects/flask-shop/stack/up",
            json={"stop_current": False},
            headers=headers,
        )
        assert conflict_resp.status_code == 409
        assert conflict_resp.json()["conflict"] is True
        assert conflict_resp.json()["current_slug"] == "wagtail-blog"

        switched_resp = client.post(
            "/api/projects/flask-shop/stack/up",
            json={"stop_current": True},
            headers=headers,
        )
        assert switched_resp.status_code == 200
        assert switched_resp.json()["slug"] == "flask-shop"
        assert store.get_active_project_slug() == "flask-shop"

        # 3. Attach Mode returns 400 on app lifecycle actions and resource updates.
        for blocked_action in ("start", "stop", "restart", "sigkill"):
            att_res = client.post(
                "/api/projects/attached-api/services/app/action",
                json={"action": blocked_action},
                headers=headers,
            )
            assert att_res.status_code == 400
            assert "Attach Mode" in att_res.json()["detail"]

        att_put = client.put(
            "/api/projects/attached-api/services/app/resources",
            json={"cpus": 1.0, "memory_mb": 512, "swap_lock": True},
            headers=headers,
        )
        assert att_put.status_code == 400
        assert "Attach Mode" in att_put.json()["detail"]

        # 4. Snapshot logs & SSE log stream redact secrets and format `data: <line>\n\n`.
        logs_resp = client.get("/api/projects/wagtail-blog/services/app/logs?tail=50")
        assert logs_resp.status_code == 200
        logs_body = logs_resp.json()
        assert logs_body["service"] == "app"
        assert "top-secret-token-7788" not in json.dumps(logs_body)
        assert any("[REDACTED]" in line for line in logs_body["lines"])

        with client.stream(
            "GET",
            "/api/projects/wagtail-blog/services/app/logs/stream?tail=10",
        ) as sse_resp:
            assert sse_resp.status_code == 200
            assert sse_resp.headers["content-type"].startswith("text/event-stream")
            raw_sse = sse_resp.read().decode("utf-8")

        assert "data: 2026-01-01T00:00:00Z [INFO] listening on :8000\n\n" in raw_sse
        assert "data: 2026-01-01T00:00:01Z [WARN] secret=[REDACTED]\n\n" in raw_sse
        assert "top-secret-token-7788" not in raw_sse
        assert len(popens_created) == 1

        # 5. Live resource PUT updates container and persists limits to ProjectStore.
        res_put = client.put(
            "/api/projects/wagtail-blog/services/app/resources",
            json={"cpus": 0.75, "memory_mb": 1024, "swap_lock": True},
            headers=headers,
        )
        assert res_put.status_code == 200
        put_data = res_put.json()
        assert put_data["updated"] is True
        assert put_data["memory_swap_mb"] == 1024
        assert store.get_project("wagtail-blog").resources.cpus == 0.75
        assert store.get_project("wagtail-blog").resources.memory_mb == 1024

        # 6. Verify apiClient.js exposes Commit 12 live methods with zero external URLs.
        js_resp = client.get("/static/apiClient.js")
        assert js_resp.status_code == 200
        assert not EXTERNAL_URL_PATTERN.search(js_resp.text)
        for symbol in (
            "getServices(",
            "/stack/up",
            "/stack/stop",
            "/logs/stream",
            "/resources",
            "getServiceLogs(",
            "streamServiceLogs(",
            "updateServiceResources(",
        ):
            assert symbol in js_resp.text
