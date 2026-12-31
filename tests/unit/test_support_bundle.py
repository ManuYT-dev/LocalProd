"""Unit tests for pre-scrubbed debug `.zip` support bundle export (API, CLI, and core builder)."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.cli import app as cli_app
from localprod.config.store import ProjectStore
from localprod.history.store import HistoryStore
from localprod.models import EnvVarItem, ProjectConfig
from localprod.support.bundle import (
    USER_HOME_PLACEHOLDER,
    build_support_bundle,
    redact_home_paths,
)

pytestmark = pytest.mark.unit


def _seed_project_with_secrets(
    tmp_path: Path, secret_value: str
) -> tuple[ProjectStore, ProjectConfig, Path]:
    """Create a temp project with secrets, runtime configs, artifacts, and excluded files."""
    home = tmp_path / "localprod_home"
    repo_dir = tmp_path / "my-app"
    repo_dir.mkdir(parents=True, exist_ok=True)
    store = ProjectStore(localprod_home=home)
    project = ProjectConfig(
        slug="bundle-app",
        name="Bundle App",
        domain="bundle.internal",
        mode="managed",
        path=str(repo_dir),
        framework="wagtail",
        app_port=8000,
        env_vars=[
            EnvVarItem(key="DJANGO_ENV", value="production", is_secret=False),
            EnvVarItem(
                key="PAYMENT_API_KEY",
                value=secret_value,
                is_secret=True,
                storage_target=".env.secrets",
            ),
        ],
    )
    store.save_project(project)
    config_dir = repo_dir / ".localprod"

    # Excluded files that must NEVER enter the archive.
    (home / "auth.token").write_text("auth-file-secret-value\n", encoding="utf-8")
    (home / "session.token").write_text("session-file-secret-value\n", encoding="utf-8")
    rec_files = config_dir / "recordings" / "files"
    rec_files.mkdir(parents=True, exist_ok=True)
    (rec_files / "secret.bin").write_bytes(b"RAW-UPLOAD-BYTES")
    (config_dir / "backup.dump").write_bytes(b"PGDUMP-BYTES")
    (config_dir / "backup.media.tar").write_bytes(b"MEDIA-TAR-BYTES")

    # Runtime configs (with a leaked home path and secret to test redaction).
    runtime_dir = config_dir / "runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    user_home_str = str(Path.home())
    (runtime_dir / "Caddyfile").write_text(
        f"bundle.internal {{\n  tls internal\n  # loaded from {user_home_str}\n"
        f"  request_body {{\n    max_size 10MB\n  }}\n}}\n",
        encoding="utf-8",
    )
    (runtime_dir / "docker-compose.yml").write_text(
        f"services:\n  app:\n    image: python:3.12\n    # home: {user_home_str}\n",
        encoding="utf-8",
    )

    # History artifact flamegraph SVG.
    artifacts_dir = config_dir / "history" / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "prof-latest.svg").write_text(
        f'<svg><text>func at {user_home_str}/app.py token={secret_value}</text></svg>\n',
        encoding="utf-8",
    )

    return store, store.get_project(project.slug, mask_secrets=True), config_dir


def test_build_support_bundle_allowlist_and_total_redaction(tmp_path: Path) -> None:
    """Every zip member must be allowlisted and scrubbed of secrets, tokens, and home paths."""
    secret_val = "sk_live+99/Abc=Secret!"
    secret_url = quote(secret_val, safe="")
    secret_b64 = base64.b64encode(secret_val.encode("utf-8")).decode("ascii")
    session_token = "sess-launch-token-XYZ987654"
    session_csrf = "csrf-launch-token-QWE123456"
    user_home = str(Path.home())
    user_home_posix = user_home.replace("\\", "/")
    user_home_json = user_home.replace("\\", "\\\\")
    user_home_url = quote(user_home, safe="")

    store, project, config_dir = _seed_project_with_secrets(tmp_path, secret_val)
    secret_keys = store.read_secret_keys(project.slug)
    secret_values = [store.reveal_secret(project.slug, k) for k in secret_keys]

    dirty_logs = {
        "app": "\n".join(
            [
                f"Authorization: Bearer {secret_val}",
                "Cookie: sessionid=super-session-42; csrftoken=csrf-cookie-99",
                f"Set-Cookie: auth={secret_url}; HttpOnly",
                f"base64_leak={secret_b64}",
                f"raw_session={session_token} raw_csrf={session_csrf}",
                f"Reading {user_home}\\projects\\app",
                f"Posix {user_home_posix}/projects/app",
                f'JsonPath {{"p": "{user_home_json}\\\\file.py"}}',
                f"UrlHome {user_home_url}",
                "password=hunter2_not_for_export",
            ]
        )
    }
    stage1_audit = {
        "kind": "smoke",
        "summary": f"Loaded from {user_home} with {secret_val}",
        "detail": f"Authorization: Bearer {session_token}",
    }
    stage2_load = {
        "kind": "load",
        "rps": 142.5,
        "summary": f"Peak load from {user_home_posix}, url={secret_url}",
        "sample": {"Cookie": "sessionid=load-secret"},
    }

    result = build_support_bundle(
        project,
        secret_values=secret_values,
        secret_keys=secret_keys,
        extra_secret_values=[session_token, session_csrf],
        config_dir=config_dir,
        logs_by_service=dirty_logs,
        stage1_audit=stage1_audit,
        stage2_load_summary=stage2_load,
    )

    assert result.filename == "localprod-support-bundle-app.zip"
    expected_entries = {
        "manifest.json",
        "config/project.yaml",
        "config/Caddyfile",
        "config/docker-compose.yml",
        "logs/app.log",
        "diagnostics/stage1_audit.json",
        "diagnostics/stage2_load_summary.json",
        "diagnostics/spark_flamegraph.svg",
    }

    with zipfile.ZipFile(io.BytesIO(result.zip_bytes), mode="r") as zf:
        names = set(zf.namelist())
        assert expected_entries.issubset(names)

        # Strict exclusion checks.
        for name in names:
            low = name.lower()
            assert ".env.secrets" not in low
            assert "auth.token" not in low
            assert "session.token" not in low
            assert "recordings/files/" not in low
            assert not low.endswith(".dump")
            assert not low.endswith(".media.tar")

        # Inspect EVERY decompressed member for zero leakage.
        forbidden = [
            secret_val,
            secret_url,
            secret_b64,
            session_token,
            session_csrf,
            "super-session-42",
            "hunter2_not_for_export",
            "RAW-UPLOAD-BYTES",
            "PGDUMP-BYTES",
            "MEDIA-TAR-BYTES",
            "auth-file-secret-value",
            "session-file-secret-value",
            user_home,
            user_home_posix,
            user_home_json,
            user_home_url,
        ]
        all_text_parts: list[str] = []
        for member_name in sorted(names):
            decoded = zf.read(member_name).decode("utf-8")
            all_text_parts.append(decoded)
            for needle in forbidden:
                assert needle.lower() not in decoded.lower(), (
                    f"Leaked forbidden value {needle!r} inside archive member {member_name}"
                )

        combined = "\n".join(all_text_parts)
        assert "[REDACTED]" in combined
        assert USER_HOME_PLACEHOLDER in combined

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["project_slug"] == "bundle-app"
        assert manifest["framework"] == "wagtail"
        assert manifest["mode"] == "managed"
        assert set(manifest["included_entries"]) == names
        assert sum(manifest["redaction_counts"].values()) > 0
        assert "path" not in manifest
        # Diagnostics members must remain valid JSON after redaction.
        audit_doc = json.loads(zf.read("diagnostics/stage1_audit.json").decode("utf-8"))
        load_doc = json.loads(zf.read("diagnostics/stage2_load_summary.json").decode("utf-8"))
        assert audit_doc["kind"] == "smoke"
        assert load_doc["kind"] == "load"


def test_redact_home_paths_variants() -> None:
    """Verify native, POSIX, JSON-escaped, and URL-encoded synthetic home paths are scrubbed."""
    fake_home = r"C:\Users\TestUser"
    raw = (
        r"native=C:\Users\TestUser\app "
        "posix=c:/users/testuser/app "
        r'json="C:\\Users\\TestUser\\app" '
        f"url={quote(fake_home, safe='')}"
    )
    cleaned, count = redact_home_paths(raw, extra_home_dirs=[fake_home])
    assert count == 4
    assert "testuser" not in cleaned.lower()
    assert cleaned.count(USER_HOME_PLACEHOLDER) == 4


def test_support_bundle_api_auth_and_zip_response(tmp_path: Path) -> None:
    """Verify POST /api/projects/{slug}/support-bundle enforces 403 and returns scrubbed zip."""
    secret_val = "api-bundle-secret-777!"
    store, project, _ = _seed_project_with_secrets(tmp_path, secret_val)
    hstore = HistoryStore(store)
    hstore.save_entry(
        project.slug,
        kind="smoke",
        label="Audit Run",
        summary=f"Checked {Path.home()}",
        metrics={"passed": 10, "failed": 0},
        run_id="smoke-1",
    )
    hstore.save_entry(
        project.slug,
        kind="load",
        label="Load Run",
        summary="Completed cleanly",
        metrics={"rps": 99.0, "p95_ms": 110.0},
        run_id="load-1",
    )

    app = create_app(
        localprod_home=store.localprod_home,
        project_store=store,
        history_store=hstore,
    )
    auth = app.state.session_auth
    headers = {TOKEN_HEADER_NAME: auth.token, CSRF_HEADER_NAME: auth.csrf_token}
    cookies = {CSRF_COOKIE_NAME: auth.csrf_token}

    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        unauth = client.post(f"/api/projects/{project.slug}/support-bundle")
        assert unauth.status_code == 403

        resp = client.post(
            f"/api/projects/{project.slug}/support-bundle",
            headers=headers,
            cookies=cookies,
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/zip"
        assert f"localprod-support-{project.slug}.zip" in resp.headers["content-disposition"]
        assert "x-localprod-redactions" in {k.lower() for k in resp.headers}

        with zipfile.ZipFile(io.BytesIO(resp.content), mode="r") as zf:
            names = set(zf.namelist())
            assert "manifest.json" in names
            assert "config/project.yaml" in names
            assert "diagnostics/stage1_audit.json" in names
            assert "diagnostics/stage2_load_summary.json" in names
            assert "diagnostics/spark_flamegraph.svg" in names
            for member in names:
                content = zf.read(member).decode("utf-8")
                assert secret_val not in content
                assert auth.token not in content
                assert auth.csrf_token not in content
                assert str(Path.home()) not in content


def test_support_bundle_cli_help_and_export(tmp_path: Path) -> None:
    """Verify `localprod support-bundle --help` and writing a scrubbed `.zip` via CLI."""
    runner = CliRunner()
    help_res = runner.invoke(cli_app, ["support-bundle", "--help"])
    assert help_res.exit_code == 0
    assert "--path" in help_res.output
    assert "--slug" in help_res.output
    assert "--out" in help_res.output

    secret_val = "cli-bundle-secret-4242!"
    store, project, _ = _seed_project_with_secrets(tmp_path, secret_val)
    repo_dir = Path(project.path or "")
    out_zip = tmp_path / "exported" / "debug.zip"

    run_res = runner.invoke(
        cli_app,
        ["support-bundle", "--path", str(repo_dir), "--out", str(out_zip)],
    )
    assert run_res.exit_code == 0, run_res.output
    assert out_zip.is_file()

    with zipfile.ZipFile(out_zip, mode="r") as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert "config/project.yaml" in names
        assert "diagnostics/spark_flamegraph.svg" in names
        for member in names:
            text = zf.read(member).decode("utf-8")
            assert secret_val not in text
            assert str(Path.home()) not in text
