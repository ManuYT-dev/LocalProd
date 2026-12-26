"""Unit tests for WorkerInspector, MailpitClient, Compose profile invariants, and profile APIs."""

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
from localprod.config.compose import build_compose_dict
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.docker.profiles import (
    CELERY_BEAT_TODO,
    MailpitClient,
    MailpitError,
    WorkerInspector,
    resolve_mailpit_web_url,
    validate_celery_app,
    validate_chaos_code,
    validate_chaos_probability,
    validate_redis_url,
)
from localprod.models import ProjectConfig, ResourceLimits

pytestmark = pytest.mark.unit


class _FakeMailpitServer:
    """In-memory Mailpit REST API simulator attached to `httpx.MockTransport`."""

    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = [
            {"ID": "msg-1", "Subject": "Hello Parity", "From": {"Address": "a@example.test"}}
        ]
        self.chaos: dict[str, Any] = {
            "Sender": {"ErrorCode": 0, "Probability": 0},
            "Recipient": {"ErrorCode": 0, "Probability": 0},
            "Authentication": {"ErrorCode": 0, "Probability": 0},
        }
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] | None = None
        if request.content:
            body = json.loads(request.content.decode("utf-8"))
        self.requests.append((request.method, request.url.path, body))

        if request.method == "GET" and request.url.path == "/api/v1/info":
            return httpx.Response(200, json={"Version": "v1.24.0", "Messages": len(self.messages)})

        if request.method == "GET" and request.url.path == "/api/v1/messages":
            limit = int(request.url.params.get("limit", "50"))
            sliced = self.messages[:limit]
            return httpx.Response(
                200,
                json={"total": len(self.messages), "count": len(sliced), "messages": sliced},
            )

        if request.method == "DELETE" and request.url.path == "/api/v1/messages":
            self.messages.clear()
            return httpx.Response(200, json={})

        if request.method == "GET" and request.url.path == "/api/v1/chaos":
            return httpx.Response(200, json=self.chaos)

        if request.method == "PUT" and request.url.path == "/api/v1/chaos":
            assert body is not None
            self.chaos = body
            return httpx.Response(200, json=self.chaos)

        return httpx.Response(404, json={"error": "not found"})

    def make_client(self) -> MailpitClient:
        transport = httpx.MockTransport(self.handler)
        http_client = httpx.Client(base_url="http://127.0.0.1:8025", transport=transport)
        return MailpitClient(base_url="http://127.0.0.1:8025", http_client=http_client)


def _cp(
    cmd: list[str],
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class TestProfileValidation:
    """Validation guards for Mailpit chaos codes/probabilities and worker CLI inputs."""

    @pytest.mark.parametrize("code", [0, 400, 421, 451, 500, 550, 599])
    def test_valid_chaos_codes(self, code: int) -> None:
        assert validate_chaos_code(code) == code

    @pytest.mark.parametrize("bad_code", [-1, 1, 200, 399, 600, True, False, "451"])
    def test_invalid_chaos_codes_rejected(self, bad_code: Any) -> None:
        with pytest.raises(ValueError):
            validate_chaos_code(bad_code)

    @pytest.mark.parametrize("prob", [0, 1, 50, 100])
    def test_valid_chaos_probabilities(self, prob: int) -> None:
        assert validate_chaos_probability(prob) == prob

    @pytest.mark.parametrize("bad_prob", [-1, 101, True, False, "50"])
    def test_invalid_chaos_probabilities_rejected(self, bad_prob: Any) -> None:
        with pytest.raises(ValueError):
            validate_chaos_probability(bad_prob)

    def test_celery_app_and_redis_url_validation(self) -> None:
        assert validate_celery_app("myproj.celery:app") == "myproj.celery:app"
        with pytest.raises(ValueError):
            validate_celery_app("app; rm -rf /")

        assert validate_redis_url("redis://redis:6379/0") == "redis://redis:6379/0"
        with pytest.raises(ValueError):
            validate_redis_url("http://evil.example/0")


class TestWorkerInspector:
    """Celery JSON parsing, RQ summary fallback, error handling, and Beat TODO marker."""

    def test_celery_active_json_parsing_and_recommendations(self) -> None:
        calls: list[list[str]] = []

        def runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            if cmd[:2] == ["docker", "ps"]:
                return _cp(cmd, stdout="worker-cid-1\n")
            if "celery" in cmd:
                payload = {
                    "celery@worker1": [
                        {
                            "id": "task-123",
                            "name": "blog.tasks.generate_thumb",
                            "args": [42],
                            "kwargs": {},
                            "time_start": 1700000000.5,
                        }
                    ]
                }
                return _cp(cmd, stdout=json.dumps(payload))
            return _cp(cmd, returncode=1, stderr="unexpected")

        inspector = WorkerInspector(command_runner=runner)
        result = inspector.inspect_active("localprod_demo", celery_app="config.celery")

        assert result["kind"] == "celery"
        assert len(result["active_tasks"]) == 1
        assert result["active_tasks"][0]["id"] == "task-123"
        assert result["active_tasks"][0]["worker"] == "celery@worker1"
        assert result["recommendations"]["task_serializer"] == "json"
        assert result["recommendations"]["result_serializer"] == "json"
        assert result["recommendations"]["worker_max_tasks_per_child"] > 0
        assert result["recommendations"]["broker_url"] == "redis://redis:6379/0"
        assert result["recommendations"]["result_backend"] == "redis://redis:6379/1"
        assert result["recommendations"]["celery_beat_todo"] == CELERY_BEAT_TODO
        assert "TODO" in result["recommendations"]["celery_beat_todo"]
        assert calls[1] == [
            "docker",
            "exec",
            "worker-cid-1",
            "celery",
            "-A",
            "config.celery",
            "inspect",
            "active",
            "--json",
        ]

    def test_rq_summary_fallback_when_celery_unavailable(self) -> None:
        rq_output = (
            "high         |██████████| 3\n"
            "default      |██        | 1\n"
            "worker-01    busy (default)\n"
        )

        def runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "ps"]:
                return _cp(cmd, stdout="worker-rq-1\n")
            if "celery" in cmd:
                return _cp(cmd, returncode=127, stderr="celery: not found")
            if "rq" in cmd:
                return _cp(cmd, stdout=rq_output)
            return _cp(cmd, returncode=1)

        inspector = WorkerInspector(command_runner=runner)
        result = inspector.inspect_active("localprod_demo", kind="auto")

        assert result["kind"] == "rq"
        assert "high" in result["raw_summary"]
        assert len(result["active_tasks"]) == 3
        assert result["recommendations"]["celery_beat_todo"] == CELERY_BEAT_TODO

    def test_missing_worker_container_and_failures(self) -> None:
        def no_container(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            return _cp(cmd, stdout="")

        missing = WorkerInspector(command_runner=no_container).inspect_active("localprod_demo")
        assert missing["kind"] == "unknown"
        assert missing["active_tasks"] == []
        assert "No running worker container" in missing["raw_summary"]

        def both_fail(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "ps"]:
                return _cp(cmd, stdout="cid-1\n")
            return _cp(cmd, returncode=1, stderr="boom")

        failed = WorkerInspector(command_runner=both_fail).inspect_active("localprod_demo")
        assert failed["kind"] == "unknown"
        assert "celery exited 1" in failed["raw_summary"]
        assert "rq exited 1" in failed["raw_summary"]


class TestMailpitClient:
    """REST client coverage for inbox management, dynamic Chaos toggles, and validation."""

    def test_mailpit_rest_operations(self) -> None:
        server = _FakeMailpitServer()
        client = server.make_client()

        info = client.health()
        assert info["Messages"] == 1

        inbox = client.list_messages(limit=25)
        assert inbox["total"] == 1
        assert inbox["messages"][0]["Subject"] == "Hello Parity"

        enabled_cfg = client.set_chaos(
            enabled=True,
            sender_code=451,
            sender_probability=100,
            recipient_code=550,
            recipient_probability=25,
            auth_code=535,
            auth_probability=10,
        )
        assert enabled_cfg == {
            "Sender": {"ErrorCode": 451, "Probability": 100},
            "Recipient": {"ErrorCode": 550, "Probability": 25},
            "Authentication": {"ErrorCode": 535, "Probability": 10},
        }
        assert client.get_chaos() == enabled_cfg

        disabled_cfg = client.set_chaos(enabled=False)
        assert disabled_cfg == {
            "Sender": {"ErrorCode": 0, "Probability": 0},
            "Recipient": {"ErrorCode": 0, "Probability": 0},
            "Authentication": {"ErrorCode": 0, "Probability": 0},
        }

        client.delete_all_messages()
        assert client.list_messages()["total"] == 0

    def test_mailpit_set_chaos_validation_and_http_errors(self) -> None:
        server = _FakeMailpitServer()
        client = server.make_client()

        with pytest.raises(ValueError):
            client.set_chaos(enabled=True, sender_code=200, sender_probability=100)
        with pytest.raises(ValueError):
            client.set_chaos(enabled=True, sender_code=451, sender_probability=101)
        with pytest.raises(ValueError):
            client.list_messages(limit=0)

        def failing_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="chaos disabled")

        broken = MailpitClient(
            base_url="http://127.0.0.1:8025",
            http_client=httpx.Client(
                base_url="http://127.0.0.1:8025",
                transport=httpx.MockTransport(failing_handler),
            ),
        )
        with pytest.raises(MailpitError):
            broken.get_chaos()

    def test_resolve_mailpit_web_url(self) -> None:
        def runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "ps"]:
                return _cp(cmd, stdout="mp-cid-99\n")
            if cmd[:2] == ["docker", "port"]:
                return _cp(cmd, stdout="127.0.0.1:18025\n")
            return _cp(cmd, returncode=1)

        assert resolve_mailpit_web_url("localprod_demo", command_runner=runner) == (
            "http://127.0.0.1:18025"
        )


class TestComposeProfileInvariants:
    """Verify worker Redis DB 0/1 & shared caps plus always-on MP_ENABLE_CHAOS=true."""

    def test_worker_and_mailpit_compose_invariants(self) -> None:
        project = ProjectConfig(
            slug="parity-app",
            name="Parity App",
            domain="parity.internal",
            mode="managed",
            app_port=8000,
            profiles=["redis", "worker", "mailpit"],
            resources=ResourceLimits(preset="small", cpus=1.0, memory_mb=1024, swap_lock=True),
        )
        compose = build_compose_dict(
            project,
            mailpit_smtp_port=11025,
            mailpit_web_port=18025,
        )
        app_svc = compose["services"]["app"]
        worker_svc = compose["services"]["worker"]
        assert worker_svc["environment"]["REDIS_BROKER_URL"] == "redis://redis:6379/0"
        assert worker_svc["environment"]["REDIS_RESULT_BACKEND"] == "redis://redis:6379/1"
        assert worker_svc["environment"]["CELERY_BROKER_URL"] == "redis://redis:6379/0"
        assert worker_svc["environment"]["CELERY_RESULT_BACKEND"] == "redis://redis:6379/1"
        assert worker_svc["environment"]["RQ_REDIS_URL"] == "redis://redis:6379/0"
        assert (
            worker_svc["deploy"]["resources"]["limits"]
            == app_svc["deploy"]["resources"]["limits"]
        )
        assert worker_svc["mem_limit"] == app_svc["mem_limit"]
        assert worker_svc["memswap_limit"] == app_svc["memswap_limit"]

        mailpit_svc = compose["services"]["mailpit"]
        assert mailpit_svc["environment"]["MP_ENABLE_CHAOS"] == "true"
        assert mailpit_svc["environment"]["MP_SMTP_AUTH_ACCEPT_ANY"] == "1"
        assert mailpit_svc["environment"]["MP_SMTP_AUTH_ALLOW_INSECURE"] == "1"
        assert mailpit_svc["ports"] == ["127.0.0.1:11025:1025", "127.0.0.1:18025:8025"]


class TestProfilesApiRoutes:
    """FastAPI route tests for auth enforcement, 422 validation, and Mailpit/worker responses."""

    def test_profile_routes_auth_validation_and_roundtrip(self, tmp_path: Path) -> None:
        store = ProjectStore(localprod_home=tmp_path)
        store.save_project(
            ProjectConfig(
                slug="demo-profiles",
                name="Demo Profiles",
                domain="profiles.internal",
                mode="attach",
                app_port=8000,
                profiles=["redis", "worker", "mailpit"],
            )
        )
        fake_mailpit = _FakeMailpitServer()

        def fake_runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["docker", "ps"]:
                return _cp(cmd, stdout="worker-api-1\n")
            if "celery" in cmd:
                return _cp(cmd, stdout=json.dumps({"celery@api": []}))
            return _cp(cmd, returncode=1)

        manager = DockerManager(localprod_home=tmp_path, project_store=store)
        inspector = WorkerInspector(command_runner=fake_runner)
        app = create_app(
            localprod_home=tmp_path,
            project_store=store,
            docker_manager=manager,
            worker_inspector=inspector,
            mailpit_client=fake_mailpit.make_client(),
        )
        auth = app.state.session_auth
        auth_headers = {
            TOKEN_HEADER_NAME: auth.token,
            CSRF_HEADER_NAME: auth.csrf_token,
        }
        client = TestClient(app, base_url="http://127.0.0.1:8787")
        client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)

        # Worker inspect
        w_resp = client.get("/api/projects/demo-profiles/worker/inspect")
        assert w_resp.status_code == 200
        w_body = w_resp.json()
        assert w_body["kind"] == "celery"
        assert "TODO" in w_body["recommendations"]["celery_beat_todo"]

        # Mailpit list messages
        m_resp = client.get("/api/projects/demo-profiles/mailpit/messages?limit=10")
        assert m_resp.status_code == 200
        assert m_resp.json()["total"] == 1

        # Unauthenticated mutations return 403
        unauth_put = client.put(
            "/api/projects/demo-profiles/mailpit/chaos",
            json={"enabled": True},
        )
        assert unauth_put.status_code == 403
        unauth_del = client.delete("/api/projects/demo-profiles/mailpit/messages")
        assert unauth_del.status_code == 403

        # Validation failures return 422
        bad_code = client.put(
            "/api/projects/demo-profiles/mailpit/chaos",
            headers=auth_headers,
            json={"enabled": True, "sender_code": 200, "sender_probability": 100},
        )
        assert bad_code.status_code == 422
        bad_prob = client.put(
            "/api/projects/demo-profiles/mailpit/chaos",
            headers=auth_headers,
            json={"enabled": True, "sender_code": 451, "sender_probability": 150},
        )
        assert bad_prob.status_code == 422

        # Authenticated dynamic Chaos ON -> GET -> Chaos OFF
        on_resp = client.put(
            "/api/projects/demo-profiles/mailpit/chaos",
            headers=auth_headers,
            json={"enabled": True, "sender_code": 451, "sender_probability": 100},
        )
        assert on_resp.status_code == 200
        assert on_resp.json()["chaos_enabled"] is True
        assert on_resp.json()["config"]["Sender"]["ErrorCode"] == 451

        get_resp = client.get("/api/projects/demo-profiles/mailpit/chaos")
        assert get_resp.status_code == 200
        assert get_resp.json()["chaos_enabled"] is True

        off_resp = client.put(
            "/api/projects/demo-profiles/mailpit/chaos",
            headers=auth_headers,
            json={"enabled": False},
        )
        assert off_resp.status_code == 200
        assert off_resp.json()["chaos_enabled"] is False
        assert off_resp.json()["config"]["Sender"]["ErrorCode"] == 0

        # Authenticated clear inbox
        del_resp = client.delete(
            "/api/projects/demo-profiles/mailpit/messages",
            headers=auth_headers,
        )
        assert del_resp.status_code == 200
        assert del_resp.json()["cleared"] is True
        assert client.get("/api/projects/demo-profiles/mailpit/messages").json()["total"] == 0
