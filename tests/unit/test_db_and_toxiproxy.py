"""Unit tests for safe Postgres/media ops, ToxiproxyClient, and services API routes."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.db_ops import (
    DbAndMediaOps,
    validate_container_media_path,
    validate_pg_ident,
    validate_snapshot_name,
)
from localprod.docker.toxiproxy import (
    THROTTLING_PROFILES,
    ToxiproxyClient,
    resolve_toxiproxy_admin_url,
    validate_endpoint,
    validate_proxy_name,
)
from localprod.models import ProjectConfig

pytestmark = pytest.mark.unit


class _FakeToxiproxyServer:
    """In-memory Toxiproxy HTTP API simulator wired to `httpx.MockTransport`."""

    def __init__(self) -> None:
        self.proxies: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] | None = None
        if request.content:
            body = json.loads(request.content.decode("utf-8"))
        path = request.url.path
        self.requests.append((request.method, path, body))

        if request.method == "POST" and path == "/proxies":
            assert body is not None
            name = str(body["name"])
            entry = {
                "name": name,
                "listen": body["listen"],
                "upstream": body["upstream"],
                "enabled": bool(body.get("enabled", True)),
                "toxics": [],
            }
            self.proxies[name] = entry
            return httpx.Response(201, json=entry)

        parts = [seg for seg in path.split("/") if seg]
        if len(parts) == 2 and parts[0] == "proxies":
            name = parts[1]
            if request.method == "GET":
                if name not in self.proxies:
                    return httpx.Response(404, json={"error": "not found"})
                return httpx.Response(200, json=self.proxies[name])
            if request.method == "POST":
                if name not in self.proxies:
                    return httpx.Response(404, json={"error": "not found"})
                assert body is not None
                self.proxies[name]["listen"] = body.get("listen", self.proxies[name]["listen"])
                self.proxies[name]["upstream"] = body.get(
                    "upstream", self.proxies[name]["upstream"]
                )
                self.proxies[name]["enabled"] = bool(body.get("enabled", True))
                return httpx.Response(200, json=self.proxies[name])

        if len(parts) == 3 and parts[0] == "proxies" and parts[2] == "toxics":
            name = parts[1]
            if name not in self.proxies:
                return httpx.Response(404, json={"error": "not found"})
            if request.method == "GET":
                return httpx.Response(200, json=list(self.proxies[name]["toxics"]))
            if request.method == "POST":
                assert body is not None
                toxic = {
                    "name": body["name"],
                    "type": body["type"],
                    "stream": body["stream"],
                    "toxicity": body.get("toxicity", 1.0),
                    "attributes": dict(body.get("attributes", {})),
                }
                self.proxies[name]["toxics"].append(toxic)
                return httpx.Response(200, json=toxic)

        if len(parts) == 4 and parts[0] == "proxies" and parts[2] == "toxics":
            name = parts[1]
            toxic_name = parts[3]
            if name not in self.proxies:
                return httpx.Response(404, json={"error": "not found"})
            if request.method == "DELETE":
                self.proxies[name]["toxics"] = [
                    t for t in self.proxies[name]["toxics"] if t["name"] != toxic_name
                ]
                return httpx.Response(204)

        return httpx.Response(404, json={"error": f"unhandled {request.method} {path}"})

    def make_client(self) -> ToxiproxyClient:
        transport = httpx.MockTransport(self.handler)
        http_client = httpx.Client(base_url="http://127.0.0.1:8474", transport=transport)
        return ToxiproxyClient(base_url="http://127.0.0.1:8474", http_client=http_client)


class TestDbValidation:
    """Strict input validation guards for snapshot names, Postgres identifiers, and media paths."""

    @pytest.mark.parametrize(
        "valid_name",
        ["baseline", "snap-2026_01.v1", "A0", "pre_migration.2"],
    )
    def test_validate_snapshot_name_accepts_safe_names(self, valid_name: str) -> None:
        assert validate_snapshot_name(valid_name) == valid_name

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "snap..evil",
            "has space",
            ".hidden",
            "-leading-dash",
            "x" * 65,
        ],
    )
    def test_validate_snapshot_name_rejects_traversal_and_bad_chars(self, bad_name: str) -> None:
        with pytest.raises(ValueError):
            validate_snapshot_name(bad_name)

    @pytest.mark.parametrize(
        "valid_ident",
        ["localprod", "postgres", "wagtail_blog", "_app_db_1", "my-db"],
    )
    def test_validate_pg_ident_accepts_safe_identifiers(self, valid_ident: str) -> None:
        assert validate_pg_ident(valid_ident) == valid_ident

    @pytest.mark.parametrize(
        "bad_ident",
        [
            "",
            "foo; DROP TABLE users;--",
            "db' OR '1'='1",
            "1leadingdigit",
            "db name",
            'db"quote',
            "db\nnewline",
            "a" * 64,
        ],
    )
    def test_validate_pg_ident_rejects_sql_injection(self, bad_ident: str) -> None:
        with pytest.raises(ValueError):
            validate_pg_ident(bad_ident)

    def test_validate_container_media_path_guards(self) -> None:
        assert validate_container_media_path("/app/media") == "/app/media"
        assert validate_container_media_path("/srv/media/") == "/srv/media"
        for bad in ("/", "relative/path", "/app/../etc", "/app/media;rm -rf /", ""):
            with pytest.raises(ValueError):
                validate_container_media_path(bad)


class TestDbAndMediaOps:
    """Tests for Postgres `pg_dump -Fc`, `pg_terminate_backend` + `pg_restore`, reset, & media."""

    def test_snapshot_postgres_runs_pg_dump_fc_and_writes_binary(self, tmp_path: Path) -> None:
        text_calls: list[list[str]] = []
        bin_calls: list[tuple[list[str], bytes | None]] = []

        def fake_text(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            text_calls.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="pg_cid_123\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        def fake_bin(
            cmd: list[str],
            stdin_bytes: bytes | None,
            timeout_s: float,
        ) -> subprocess.CompletedProcess[bytes]:
            _ = timeout_s
            bin_calls.append((cmd, stdin_bytes))
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=b"PGDMP\x01\x0e\x00binary",
                stderr=b"",
            )

        ops = DbAndMediaOps(
            snapshot_dir=tmp_path / "snaps",
            command_runner=fake_text,
            binary_runner=fake_bin,
        )
        dump_path = ops.snapshot_postgres(
            "localprod_blog",
            "before-upgrade",
            db_name="wagtail_db",
            db_user="localprod",
        )

        assert dump_path == (tmp_path / "snaps" / "before-upgrade.dump").resolve()
        assert dump_path.read_bytes() == b"PGDMP\x01\x0e\x00binary"
        assert len(bin_calls) == 1
        assert bin_calls[0][0] == [
            "docker",
            "exec",
            "pg_cid_123",
            "pg_dump",
            "-U",
            "localprod",
            "-Fc",
            "-d",
            "wagtail_db",
        ]

    def test_snapshot_postgres_raises_on_empty_dump_or_nonzero_exit(self, tmp_path: Path) -> None:
        def fake_text(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            return subprocess.CompletedProcess(cmd, 0, stdout="pg_cid_123\n", stderr="")

        def empty_bin(
            cmd: list[str],
            stdin_bytes: bytes | None,
            timeout_s: float,
        ) -> subprocess.CompletedProcess[bytes]:
            _ = (stdin_bytes, timeout_s)
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        ops_empty = DbAndMediaOps(
            snapshot_dir=tmp_path / "snaps",
            command_runner=fake_text,
            binary_runner=empty_bin,
        )
        with pytest.raises(DockerError, match="empty"):
            ops_empty.snapshot_postgres("localprod_blog", "empty-snap")

        def fail_bin(
            cmd: list[str],
            stdin_bytes: bytes | None,
            timeout_s: float,
        ) -> subprocess.CompletedProcess[bytes]:
            _ = (stdin_bytes, timeout_s)
            return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"role missing")

        ops_fail = DbAndMediaOps(
            snapshot_dir=tmp_path / "snaps",
            command_runner=fake_text,
            binary_runner=fail_bin,
        )
        with pytest.raises(DockerError, match="role missing"):
            ops_fail.snapshot_postgres("localprod_blog", "fail-snap")

    def test_restore_postgres_terminates_connections_before_pg_restore(
        self,
        tmp_path: Path,
    ) -> None:
        snaps_dir = tmp_path / "snaps"
        snaps_dir.mkdir(parents=True)
        dump_file = snaps_dir / "seed.dump"
        dump_file.write_bytes(b"PGDMP-test-payload")

        call_order: list[str] = []
        recorded_stdin: list[bytes | None] = []
        recorded_cmds: list[list[str]] = []

        def fake_text(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            recorded_cmds.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                call_order.append("ps")
                return subprocess.CompletedProcess(cmd, 0, stdout="pg_cid_99\n", stderr="")
            if "psql" in cmd:
                call_order.append("terminate")
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="pg_terminate_backend\n",
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        def fake_bin(
            cmd: list[str],
            stdin_bytes: bytes | None,
            timeout_s: float,
        ) -> subprocess.CompletedProcess[bytes]:
            _ = timeout_s
            recorded_cmds.append(cmd)
            recorded_stdin.append(stdin_bytes)
            call_order.append("pg_restore")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        ops = DbAndMediaOps(
            snapshot_dir=snaps_dir,
            command_runner=fake_text,
            binary_runner=fake_bin,
        )
        ops.restore_postgres("localprod_blog", "seed", db_name="blog_db", db_user="localprod")

        assert call_order == ["ps", "terminate", "pg_restore"]
        terminate_cmd = recorded_cmds[1]
        assert "pg_terminate_backend(pid)" in terminate_cmd[-1]
        assert "datname = 'blog_db'" in terminate_cmd[-1]
        assert "pid <> pg_backend_pid()" in terminate_cmd[-1]

        restore_cmd = recorded_cmds[2]
        assert restore_cmd == [
            "docker",
            "exec",
            "-i",
            "pg_cid_99",
            "pg_restore",
            "-U",
            "localprod",
            "--clean",
            "--if-exists",
            "--no-owner",
            "-d",
            "blog_db",
        ]
        assert recorded_stdin == [b"PGDMP-test-payload"]

    def test_reset_postgres_requires_confirmation(self, tmp_path: Path) -> None:
        calls: list[list[str]] = []

        def fake_text(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            calls.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="pg_cid_7\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        ops = DbAndMediaOps(snapshot_dir=tmp_path / "snaps", command_runner=fake_text)
        with pytest.raises(ValueError, match="confirmation"):
            ops.reset_postgres("localprod_blog", confirmed=False)
        assert calls == []

        ops.reset_postgres("localprod_blog", db_name="blog_db", db_user="localprod", confirmed=True)
        assert len(calls) == 3
        assert "pg_terminate_backend" in calls[1][-1]
        assert "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;" in calls[2][-1]

    def test_media_snapshot_restore_reset_and_list_snapshots(self, tmp_path: Path) -> None:
        snaps_dir = tmp_path / "snaps"
        text_cmds: list[list[str]] = []
        bin_cmds: list[tuple[list[str], bytes | None]] = []

        def fake_text(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            text_cmds.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="app_cid_42\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        def fake_bin(
            cmd: list[str],
            stdin_bytes: bytes | None,
            timeout_s: float,
        ) -> subprocess.CompletedProcess[bytes]:
            _ = timeout_s
            bin_cmds.append((cmd, stdin_bytes))
            if "-cf" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=b"TAR-ARCHIVE-BYTES", stderr=b"")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        ops = DbAndMediaOps(
            snapshot_dir=snaps_dir,
            command_runner=fake_text,
            binary_runner=fake_bin,
        )
        media_tar = ops.snapshot_media("localprod_blog", "snap1", media_path="/app/media")
        assert media_tar.name == "snap1.media.tar"
        assert media_tar.read_bytes() == b"TAR-ARCHIVE-BYTES"
        assert bin_cmds[0][0] == [
            "docker",
            "exec",
            "app_cid_42",
            "tar",
            "-C",
            "/app/media",
            "-cf",
            "-",
            ".",
        ]

        # Seed a companion postgres dump and verify list_snapshots metadata.
        (snaps_dir / "snap1.dump").write_bytes(b"PGDMP12345")
        listed = ops.list_snapshots("blog")
        kinds = {(item["name"], item["kind"]): item["size_bytes"] for item in listed}
        assert kinds == {("snap1", "postgres"): 10, ("snap1", "media"): 17}
        assert all(item["created_at"].endswith("Z") for item in listed)

        # Reset media refuses without confirmation.
        with pytest.raises(ValueError, match="confirmation"):
            ops.reset_media("localprod_blog", confirmed=False)
        ops.reset_media("localprod_blog", media_path="/app/media", confirmed=True)
        assert any("find" in " ".join(cmd) and "/app/media" in cmd for cmd in text_cmds)

        # Restore media clears target then pipes tar archive via stdin.
        ops.restore_media("localprod_blog", "snap1", media_path="/app/media")
        assert bin_cmds[1][0] == [
            "docker",
            "exec",
            "-i",
            "app_cid_42",
            "tar",
            "-C",
            "/app/media",
            "-xf",
            "-",
        ]
        assert bin_cmds[1][1] == b"TAR-ARCHIVE-BYTES"


class TestToxiproxyClient:
    """Tests for ToxiproxyClient profiles (`off`, `4g`, `3g`) over mocked HTTP transport."""

    def test_apply_profiles_off_4g_3g_and_status(self) -> None:
        fake = _FakeToxiproxyServer()
        client = fake.make_client()

        # Status before creation returns exists=False.
        initial = client.get_status("localprod_app")
        assert initial["exists"] is False
        assert initial["toxics"] == []

        # Apply 4G profile (50ms jitter 10, 1500 KB/s).
        res_4g = client.apply_profile("4g", upstream="app:8000")
        assert res_4g["mode"] == "4g"
        assert res_4g["profile"] == THROTTLING_PROFILES["4g"]
        toxics_4g = {t["type"]: t for t in res_4g["toxics"]}
        assert toxics_4g["latency"]["stream"] == "downstream"
        assert toxics_4g["latency"]["attributes"] == {"latency": 50, "jitter": 10}
        assert toxics_4g["bandwidth"]["stream"] == "downstream"
        assert toxics_4g["bandwidth"]["attributes"] == {"rate": 1500}

        # Apply 3G profile replaces previous toxics (300ms jitter 25, 100 KB/s).
        res_3g = client.apply_profile("3g", upstream="app:8000")
        assert res_3g["mode"] == "3g"
        toxics_3g = {t["type"]: t for t in res_3g["toxics"]}
        assert toxics_3g["latency"]["attributes"] == {"latency": 300, "jitter": 25}
        assert toxics_3g["bandwidth"]["attributes"] == {"rate": 100}

        status_3g = client.get_status("localprod_app")
        assert status_3g["exists"] is True
        assert len(status_3g["toxics"]) == 2

        # Apply Off removes all toxics.
        res_off = client.apply_profile("off", upstream="app:8000")
        assert res_off["mode"] == "off"
        assert res_off["toxics"] == []
        assert client.get_status("localprod_app")["toxics"] == []

    def test_toxiproxy_validation_and_port_resolution(self) -> None:
        assert validate_proxy_name("localprod_app") == "localprod_app"
        assert validate_endpoint("app:8000") == "app:8000"

        with pytest.raises(ValueError):
            validate_proxy_name("../bad")
        with pytest.raises(ValueError):
            validate_endpoint("app:99999")

        fake = _FakeToxiproxyServer()
        client = fake.make_client()
        with pytest.raises(ValueError):
            client.apply_profile("5g")  # type: ignore[arg-type]

        def fake_docker(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            if cmd[:2] == ["docker", "ps"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="toxi_cid_1\n", stderr="")
            if cmd[:2] == ["docker", "port"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="127.0.0.1:49155\n", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        assert resolve_toxiproxy_admin_url("localprod_blog", command_runner=fake_docker) == (
            "http://127.0.0.1:49155"
        )


class TestServicesApiRoutes:
    """Tests for `/db/snapshots`, `/db/snapshot`, `/db/restore`, `/db/reset`, and throttling."""

    def _setup_app(
        self,
        tmp_path: Path,
    ) -> tuple[TestClient, dict[str, str], _FakeToxiproxyServer, list[list[str]]]:
        home = tmp_path / "localprod_home"
        repo = tmp_path / "demo_repo"
        repo.mkdir(parents=True)

        store = ProjectStore(localprod_home=home)
        store.save_project(
            ProjectConfig(
                slug="demo-app",
                name="Demo App",
                domain="demo.internal",
                mode="managed",
                path=str(repo),
                app_port=8000,
                profiles=["postgres"],
            )
        )
        store.trust_workspace(repo)

        docker_cmds: list[list[str]] = []

        def fake_docker(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            docker_cmds.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                if "label=com.docker.compose.service=postgres" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="pg_cid_1\n", stderr="")
                if "label=com.docker.compose.service=app" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="app_cid_1\n", stderr="")
                if "label=com.docker.compose.service=caddy" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="caddy_cid_1\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        def fake_bin(
            cmd: list[str],
            stdin_bytes: bytes | None,
            timeout_s: float,
        ) -> subprocess.CompletedProcess[bytes]:
            _ = (stdin_bytes, timeout_s)
            docker_cmds.append(cmd)
            if "pg_dump" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=b"PGDMP-API-TEST", stderr=b"")
            if "-cf" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=b"TAR-API-TEST", stderr=b"")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        manager = DockerManager(
            localprod_home=home,
            project_store=store,
            command_runner=fake_docker,
            probe_cgroup_throttling=False,
        )
        db_ops = DbAndMediaOps(
            localprod_home=home,
            command_runner=fake_docker,
            binary_runner=fake_bin,
        )
        fake_toxi = _FakeToxiproxyServer()
        app = create_app(
            port=8787,
            localprod_home=home,
            project_store=store,
            docker_manager=manager,
            db_ops=db_ops,
            toxiproxy_client=fake_toxi.make_client(),
        )
        client = TestClient(app, base_url="http://127.0.0.1:8787")
        auth = app.state.session_auth
        client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)
        headers = {
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
        }
        return client, headers, fake_toxi, docker_cmds

    def test_auth_and_reset_confirmation_and_invalid_throttling(self, tmp_path: Path) -> None:
        client, headers, _, _ = self._setup_app(tmp_path)

        # Unauthenticated mutating requests -> 403.
        assert client.post("/api/projects/demo-app/db/snapshot", json={}).status_code == 403
        assert (
            client.post("/api/projects/demo-app/db/reset", json={"confirmed": True}).status_code
            == 403
        )
        assert (
            client.post(
                "/api/projects/demo-app/proxy/throttling",
                json={"mode": "3g"},
            ).status_code
            == 403
        )

        # Spoofed Host -> 403.
        assert (
            client.get(
                "/api/projects/demo-app/db/snapshots",
                headers={"Host": "evil.example.com:8787"},
            ).status_code
            == 403
        )

        # Reset with confirmed=False -> 400.
        reset_unconfirmed = client.post(
            "/api/projects/demo-app/db/reset",
            json={"confirmed": False},
            headers=headers,
        )
        assert reset_unconfirmed.status_code == 400
        assert "confirmation" in reset_unconfirmed.json()["detail"].lower()

        # Invalid throttling mode -> 422.
        bad_throttle = client.post(
            "/api/projects/demo-app/proxy/throttling",
            json={"mode": "5g"},
            headers=headers,
        )
        assert bad_throttle.status_code == 422

    def test_db_snapshot_list_restore_reset_and_throttling_routes(self, tmp_path: Path) -> None:
        client, headers, fake_toxi, docker_cmds = self._setup_app(tmp_path)

        # Create snapshot (+ media).
        snap_res = client.post(
            "/api/projects/demo-app/db/snapshot",
            json={"name": "pre-load", "include_media": True},
            headers=headers,
        )
        assert snap_res.status_code == 200
        snap_body = snap_res.json()
        assert snap_body["name"] == "pre-load"
        assert snap_body["dump_file"] == "pre-load.dump"
        assert snap_body["media_file"] == "pre-load.media.tar"

        # List snapshots.
        list_res = client.get("/api/projects/demo-app/db/snapshots")
        assert list_res.status_code == 200
        assert len(list_res.json()["snapshots"]) == 2

        # Confirmed reset.
        reset_res = client.post(
            "/api/projects/demo-app/db/reset",
            json={"confirmed": True, "include_media": True},
            headers=headers,
        )
        assert reset_res.status_code == 200
        assert reset_res.json()["reset"] is True

        # Restore snapshot.
        restore_res = client.post(
            "/api/projects/demo-app/db/restore",
            json={"name": "pre-load", "include_media": True},
            headers=headers,
        )
        assert restore_res.status_code == 200
        assert restore_res.json()["restored"] is True

        # Enable 3G throttling -> configures Toxiproxy + hot-reloads Caddy to toxiproxy:8888.
        t3g_res = client.post(
            "/api/projects/demo-app/proxy/throttling",
            json={"mode": "3g"},
            headers=headers,
        )
        assert t3g_res.status_code == 200
        t3g_body = t3g_res.json()
        assert t3g_body["throttling_mode"] == "3g"
        assert t3g_body["toxiproxy_applied"] is True
        assert t3g_body["reloaded"] is True
        assert "reverse_proxy toxiproxy:8888 {" in t3g_body["caddyfile"]
        assert len(fake_toxi.proxies["localprod_app"]["toxics"]) == 2
        assert any(
            cmd[:5] == ["docker", "exec", "caddy_cid_1", "caddy", "reload"]
            for cmd in docker_cmds
        )

        # Switch back to Off -> clears toxics and restores direct app:8000 upstream.
        toff_res = client.post(
            "/api/projects/demo-app/proxy/throttling",
            json={"mode": "off"},
            headers=headers,
        )
        assert toff_res.status_code == 200
        toff_body = toff_res.json()
        assert toff_body["throttling_mode"] == "off"
        assert "reverse_proxy app:8000 {" in toff_body["caddyfile"]
        assert fake_toxi.proxies["localprod_app"]["toxics"] == []
