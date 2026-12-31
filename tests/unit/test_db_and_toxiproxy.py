"""Unit tests for safe Postgres/media ops, ToxiproxyClient, and services API routes."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import quote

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
from localprod.docker.pg_stats import (
    normalize_sql_fingerprint,
    scrub_sql_literals,
    summarize_pg_stat_rows,
)
from localprod.docker.toxiproxy import (
    THROTTLING_PROFILES,
    ToxiproxyClient,
    resolve_toxiproxy_admin_url,
    validate_endpoint,
    validate_proxy_name,
)
from localprod.models import ProjectConfig
from localprod.recorder.scrubber import FlowScrubber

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


class TestPgStatStatements:
    """Unit tests for Postgres `pg_stat_statements` N+1 grouping, redaction, and API routes."""

    def test_summarize_pg_stat_rows_groups_n_plus_one_flags_slow_and_filters_internal(
        self,
    ) -> None:
        raw_rows = [
            # Repeated unparameterized single-key lookups should group under one fingerprint.
            {
                "query": "SELECT id, title FROM pages WHERE id = 1",
                "calls": 12,
                "total_exec_time": 12.0,
                "mean_exec_time": 1.0,
                "max_exec_time": 2.4,
                "rows": 12,
            },
            {
                "query": "SELECT   id, title\nFROM pages WHERE id = 2;",
                "calls": 8,
                "total_exec_time": 10.0,
                "mean_exec_time": 1.25,
                "max_exec_time": 3.1,
                "rows": 8,
            },
            {
                "query": "SELECT id, title FROM pages WHERE id = $1",
                "calls": 5,
                "total_exec_time": 5.5,
                "mean_exec_time": 1.1,
                "max_exec_time": 1.9,
                "rows": 5,
            },
            # Slow query (mean >= 50ms).
            {
                "query": "SELECT * FROM reports WHERE slug = 'q4''report' ORDER BY created_at DESC",
                "calls": 3,
                "total_exec_time": 240.0,
                "mean_exec_time": 80.0,
                "max_exec_time": 115.0,
                "rows": 90,
            },
            # High-call UPDATE is not flagged as N+1 (must be SELECT).
            {
                "query": "UPDATE counters SET hits = hits + 1 WHERE id = $1",
                "calls": 40,
                "total_exec_time": 20.0,
                "mean_exec_time": 0.5,
                "max_exec_time": 1.2,
                "rows": 40,
            },
            # Internal queries MUST be filtered out.
            {
                "query": "SELECT * FROM pg_stat_statements LIMIT 50",
                "calls": 100,
                "total_exec_time": 500.0,
                "mean_exec_time": 5.0,
                "max_exec_time": 10.0,
                "rows": 50,
            },
            {
                "query": "CREATE EXTENSION IF NOT EXISTS pg_stat_statements",
                "calls": 5,
                "total_exec_time": 15.0,
                "mean_exec_time": 3.0,
                "max_exec_time": 4.0,
                "rows": 0,
            },
            {
                "query": "SELECT pg_terminate_backend(pid) FROM pg_stat_activity",
                "calls": 2,
                "total_exec_time": 2.0,
                "mean_exec_time": 1.0,
                "max_exec_time": 1.0,
                "rows": 0,
            },
            {
                "query": "SELECT oid FROM pg_database WHERE datname = 'demo'",
                "calls": 10,
                "total_exec_time": 4.0,
                "mean_exec_time": 0.4,
                "max_exec_time": 0.8,
                "rows": 10,
            },
            {
                "query": "SELECT relname FROM pg_catalog.pg_class",
                "calls": 15,
                "total_exec_time": 6.0,
                "mean_exec_time": 0.4,
                "max_exec_time": 0.9,
                "rows": 15,
            },
        ]

        summary = summarize_pg_stat_rows(raw_rows, slow_query_ms=50.0, n_plus_one_calls=20)
        assert summary.extension_enabled is True
        assert summary.n_plus_one_count == 1
        assert summary.slow_query_count == 1
        assert len(summary.queries) == 3

        n1_row = next(q for q in summary.queries if q.probable_n_plus_one)
        assert n1_row.query_fingerprint == "SELECT id, title FROM pages WHERE id = ?"
        assert n1_row.calls == 25
        assert n1_row.rows == 25
        assert n1_row.total_ms == pytest.approx(27.5)
        assert n1_row.mean_ms == pytest.approx(1.1)
        assert n1_row.max_ms == pytest.approx(3.1)
        assert n1_row.is_slow is False

        slow_row = next(q for q in summary.queries if q.is_slow)
        assert slow_row.query_fingerprint == (
            "SELECT * FROM reports WHERE slug = ? ORDER BY created_at DESC"
        )
        assert slow_row.probable_n_plus_one is False

        # Ensure internal queries were excluded completely.
        all_fps = " ".join(q.query_fingerprint.lower() for q in summary.queries)
        for marker in (
            "pg_stat_statements",
            "pg_catalog",
            "pg_database",
            "pg_terminate_backend",
            "create extension",
        ):
            assert marker not in all_fps

    def test_scrub_sql_literals_redacts_env_secrets_raw_url_base64_and_sql_passwords(
        self,
    ) -> None:
        raw_secret = "Super/Secret+Token=42!"
        url_secret = quote(raw_secret, safe="")
        b64_secret = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")
        scrubber = FlowScrubber(secret_values=[raw_secret], secret_keys=["STRIPE_SECRET"])

        sql_samples = [
            "ALTER USER app WITH ENCRYPTED PASSWORD 'plain-role-pass''99'",
            f"SELECT * FROM hooks WHERE raw = '{raw_secret}'",
            f"SELECT * FROM hooks WHERE encoded = '{url_secret}'",
            f"SELECT * FROM hooks WHERE b64 = '{b64_secret}'",
            "SELECT /* Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig */ id FROM sessions WHERE id = 1",
            "UPDATE users SET api_key = 'sk_live_987654', passwd = 'mypassword' WHERE id = 7",
            "SELECT /* access_token=tok_unquoted_9988 */ 1",
        ]

        for sample in sql_samples:
            scrubbed = scrub_sql_literals(sample, scrubber=scrubber)
            fp = normalize_sql_fingerprint(scrubbed)
            assert "[REDACTED]" in scrubbed
            assert "[REDACTED]" in fp
            for forbidden in (
                raw_secret,
                url_secret,
                b64_secret,
                "plain-role-pass",
                "eyJhbGciOiJIUzI1NiJ9",
                "sk_live_987654",
                "mypassword",
                "tok_unquoted_9988",
            ):
                assert forbidden not in scrubbed
                assert forbidden not in fp

    def test_pg_stats_api_routes_auth_collect_and_reset(self, tmp_path: Path) -> None:
        home = tmp_path / "localprod_home"
        repo = tmp_path / "demo_repo"
        repo.mkdir(parents=True)

        store = ProjectStore(localprod_home=home)
        store.save_project(
            ProjectConfig(
                slug="pg-demo",
                name="PG Demo",
                domain="pgdemo.internal",
                mode="managed",
                path=str(repo),
                app_port=8000,
                profiles=["postgres"],
            ),
            secret_updates={"DB_API_SECRET": "top-secret-db-val-7711"},
        )
        store.trust_workspace(repo)

        pg_running = True
        docker_cmds: list[list[str]] = []
        raw_pg_rows = [
            {
                "query": "SELECT id FROM items WHERE id = $1",
                "calls": 24,
                "total_exec_time": 18.0,
                "mean_exec_time": 0.75,
                "max_exec_time": 2.1,
                "rows": 24,
            },
            {
                "query": "SET application_name = 'top-secret-db-val-7711'",
                "calls": 1,
                "total_exec_time": 75.0,
                "mean_exec_time": 75.0,
                "max_exec_time": 75.0,
                "rows": 0,
            },
        ]

        def fake_docker(cmd: list[str], timeout_s: float) -> subprocess.CompletedProcess[str]:
            _ = timeout_s
            docker_cmds.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                out = "pg_cid_55\n" if pg_running else ""
                return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
            if "psql" in cmd:
                sql_arg = cmd[-1]
                if "pg_stat_statements_reset" in sql_arg:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "CREATE EXTENSION" in sql_arg:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "json_agg" in sql_arg:
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(raw_pg_rows) + "\n", stderr=""
                    )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        manager = DockerManager(
            localprod_home=home,
            project_store=store,
            command_runner=fake_docker,
            probe_cgroup_throttling=False,
        )
        app = create_app(
            port=8787,
            localprod_home=home,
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

        # GET /db/pg-stats returns redacted summary with N+1 + slow counts.
        res = client.get("/api/projects/pg-demo/db/pg-stats")
        assert res.status_code == 200
        body = res.json()
        assert body["slug"] == "pg-demo"
        pg_stats = body["pg_stats"]
        assert pg_stats["extension_enabled"] is True
        assert pg_stats["n_plus_one_count"] == 1
        assert pg_stats["slow_query_count"] == 1
        serialized = json.dumps(body)
        assert "top-secret-db-val-7711" not in serialized
        assert "[REDACTED]" in serialized

        # POST /db/pg-stats/reset rejects unauthenticated requests with 403.
        assert client.post("/api/projects/pg-demo/db/pg-stats/reset", json={}).status_code == 403

        # Authenticated POST /db/pg-stats/reset succeeds and returns empty summary.
        reset_res = client.post(
            "/api/projects/pg-demo/db/pg-stats/reset",
            json={},
            headers=headers,
        )
        assert reset_res.status_code == 200
        reset_body = reset_res.json()
        assert reset_body["reset"] is True
        assert reset_body["pg_stats"]["slow_query_count"] == 0
        assert reset_body["pg_stats"]["n_plus_one_count"] == 0
        assert reset_body["pg_stats"]["queries"] == []
        assert any("pg_stat_statements_reset" in cmd[-1] for cmd in docker_cmds if "psql" in cmd)

        # Missing/stopped postgres container maps cleanly to HTTP 502.
        pg_running = False
        err_res = client.get("/api/projects/pg-demo/db/pg-stats")
        assert err_res.status_code == 502
