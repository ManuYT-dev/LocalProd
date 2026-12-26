"""Live Docker integration test for Mailpit SMTP capture and dynamic Chaos without restart."""

from __future__ import annotations

import json
import secrets
import smtplib
import socket
import subprocess
import time
from email.message import EmailMessage
from pathlib import Path

import httpx
import pytest
import yaml

from localprod.config.compose import build_compose_dict
from localprod.docker.profiles import MailpitClient
from localprod.models import ProjectConfig

pytestmark = pytest.mark.docker


def _pick_free_port(exclude: set[int] | None = None) -> int:
    """Allocate a free ephemeral TCP port on `127.0.0.1`."""
    blocked = exclude or set()
    for _ in range(10):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if port not in blocked:
            return port
    raise RuntimeError("Could not allocate a free loopback TCP port.")


def _run_docker(args: list[str], timeout_s: float = 60.0) -> subprocess.CompletedProcess[str]:
    """Run a `docker` CLI command safely with `shell=False`."""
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


def _send_test_email(smtp_port: int, subject: str) -> None:
    """Send a minimal plain-text SMTP message to Mailpit on loopback."""
    msg = EmailMessage()
    msg["From"] = "sender@localprod.test"
    msg["To"] = "recipient@localprod.test"
    msg["Subject"] = subject
    msg.set_content(f"Body for {subject}")
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10.0) as smtp:
        smtp.send_message(msg)


def _wait_for_mailpit(client: MailpitClient, timeout_s: float = 35.0) -> None:
    """Poll Mailpit `/api/v1/info` until ready."""
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            client.health()
            return
        except (httpx.HTTPError, Exception) as exc:
            last_err = str(exc)
        time.sleep(0.3)
    raise TimeoutError(f"Mailpit API did not become ready: {last_err}")


def test_mailpit_smtp_and_dynamic_chaos_without_restart(tmp_path: Path) -> None:
    """Verify real SMTP capture, dynamic Chaos 451 fault injection, zero restart, and recovery."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    smtp_port = _pick_free_port()
    web_port = _pick_free_port(exclude={smtp_port})

    project = ProjectConfig(
        slug=f"mail-{short_id}",
        name="Mailpit Chaos Test",
        domain="mail.internal",
        mode="attach",
        app_port=8000,
        profiles=["mailpit"],
    )
    full_compose = build_compose_dict(
        project,
        mailpit_smtp_port=smtp_port,
        mailpit_web_port=web_port,
    )
    # Run only the Mailpit service in this ephemeral Compose stack.
    minimal_compose = {
        "services": {"mailpit": full_compose["services"]["mailpit"]},
        "networks": full_compose["networks"],
        "volumes": {"mailpit_data": {}},
    }
    assert minimal_compose["services"]["mailpit"]["environment"]["MP_ENABLE_CHAOS"] == "true"

    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(
        yaml.safe_dump(minimal_compose, sort_keys=False),
        encoding="utf-8",
        newline="\n",
    )

    try:
        up_res = _run_docker(
            ["compose", "-p", compose_project, "-f", str(compose_file), "up", "-d"],
            timeout_s=180.0,
        )
        assert up_res.returncode == 0, f"compose up failed: {up_res.stderr or up_res.stdout}"

        ps_res = _run_docker(
            [
                "ps",
                "--filter",
                f"label=com.docker.compose.project={compose_project}",
                "--filter",
                "label=com.docker.compose.service=mailpit",
                "--format",
                "{{.ID}}",
            ]
        )
        cid = ps_res.stdout.strip().splitlines()[0].strip()
        assert cid

        inspect_before = json.loads(_run_docker(["inspect", cid]).stdout)[0]
        started_at_before = inspect_before["State"]["StartedAt"]
        container_id_before = inspect_before["Id"]

        with MailpitClient(base_url=f"http://127.0.0.1:{web_port}") as mailpit:
            _wait_for_mailpit(mailpit)

            # 1. Baseline SMTP email arrives in Mailpit inbox.
            _send_test_email(smtp_port, "Baseline OK")
            inbox_before = mailpit.list_messages(limit=20)
            subjects_before = [str(m.get("Subject", "")) for m in inbox_before.get("messages", [])]
            assert "Baseline OK" in subjects_before

            # 2. Dynamically enable Chaos mode (451 Sender fault, 100%) with ZERO restart.
            chaos_on = mailpit.set_chaos(
                enabled=True,
                sender_code=451,
                sender_probability=100,
            )
            assert chaos_on["Sender"]["ErrorCode"] == 451
            assert chaos_on["Sender"]["Probability"] == 100

            inspect_after_on = json.loads(_run_docker(["inspect", cid]).stdout)[0]
            assert inspect_after_on["Id"] == container_id_before
            assert inspect_after_on["State"]["StartedAt"] == started_at_before

            # 3. Second SMTP message MUST fail with 451.
            with pytest.raises(smtplib.SMTPException) as exc_info:
                _send_test_email(smtp_port, "Should Fail 451")
            assert "451" in str(exc_info.value), f"Expected 451 SMTP error, got: {exc_info.value}"

            # 4. Disable Chaos mode and verify third email succeeds with ZERO restart.
            # Note: Mailpit retains its last valid ErrorCode (e.g. 451) when disabled via
            # ErrorCode=0/Probability=0; fault injection is off when Probability == 0.
            chaos_off = mailpit.set_chaos(enabled=False)
            assert chaos_off["Sender"]["Probability"] == 0
            assert chaos_off["Recipient"]["Probability"] == 0
            assert chaos_off["Authentication"]["Probability"] == 0

            inspect_after_off = json.loads(_run_docker(["inspect", cid]).stdout)[0]
            assert inspect_after_off["Id"] == container_id_before
            assert inspect_after_off["State"]["StartedAt"] == started_at_before

            _send_test_email(smtp_port, "Recovered OK")
            inbox_after = mailpit.list_messages(limit=20)
            subjects_after = [str(m.get("Subject", "")) for m in inbox_after.get("messages", [])]
            assert "Recovered OK" in subjects_after
    finally:
        _run_docker(
            [
                "compose",
                "-p",
                compose_project,
                "-f",
                str(compose_file),
                "down",
                "-v",
                "--remove-orphans",
            ],
            timeout_s=60.0,
        )

    # Confirm zero leftover containers, networks, or volumes.
    rem_c = _run_docker(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_c.stdout.strip() == ""
    rem_n = _run_docker(
        ["network", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_n.stdout.strip() == ""
    rem_v = _run_docker(
        ["volume", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_v.stdout.strip() == ""
