"""Unit tests for Commit 09: canonical .localprod store, path guards, trust, and secret-split."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_HEADER_NAME, TOKEN_HEADER_NAME, SessionAuth
from localprod.config.paths import (
    REQUIRED_GITIGNORE_ENTRIES,
    ensure_localprod_gitignore,
    get_localprod_home,
    safe_join,
    validate_project_path,
    validate_slug,
)
from localprod.config.store import (
    BIND_MOUNT_ERROR_MSG,
    MASKED_SECRET_PLACEHOLDER,
    ProjectStore,
    format_env_secrets,
    parse_env_secrets,
)
from localprod.models import ProjectConfig

pytestmark = pytest.mark.unit

EXTERNAL_URL_PATTERN = re.compile(r"https?://", re.IGNORECASE)


def _auth_headers(auth: SessionAuth, origin: str = "http://127.0.0.1:8787") -> dict[str, str]:
    """Build valid loopback token, CSRF, and Origin headers for mutating API tests."""
    return {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
        "Origin": origin,
    }


def _make_client(tmp_path: Path) -> tuple[TestClient, SessionAuth, ProjectStore]:
    """Create an isolated FastAPI TestClient backed by a temp `LOCALPROD_HOME`."""
    home = tmp_path / "localprod_home"
    store = ProjectStore(localprod_home=home)
    app = create_app(
        host="127.0.0.1",
        port=8787,
        localprod_home=home,
        project_store=store,
    )
    auth: SessionAuth = app.state.session_auth
    client = TestClient(app, base_url="http://127.0.0.1:8787")
    assert client.get("/").status_code == 200
    return client, auth, store


def test_get_localprod_home_precedence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`get_localprod_home` prefers explicit override > LOCALPROD_HOME > ~/.localprod."""
    override_dir = tmp_path / "explicit_home"
    env_dir = tmp_path / "env_home"
    monkeypatch.setenv("LOCALPROD_HOME", str(env_dir))

    assert get_localprod_home(override_dir) == override_dir.resolve()
    assert get_localprod_home() == env_dir.resolve()

    monkeypatch.delenv("LOCALPROD_HOME", raising=False)
    assert get_localprod_home() == (Path.home() / ".localprod").resolve()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "C:\\projects\\bad\x00path",
        "/",
        "C:\\",
        "D:\\",
        "C:",
        "~",
        "C:\\Windows",
        "C:\\Windows\\System32",
        "c:/windows/temp",
        "C:\\Program Files",
        "C:\\Program Files\\VendorApp",
        "C:\\Program Files (x86)",
        "C:\\Program Files (x86)\\VendorApp",
        "C:\\ProgramData",
        "C:\\ProgramData\\Docker",
        "/etc",
        "/etc/nginx",
        "/usr",
        "/usr/local/bin",
        "/var",
        "/var/www",
        "/System",
        "/System/Library",
        "/bin",
        "/sbin",
        "/lib",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/root",
        "/tmp/../etc",
        "C:\\Users\\demo\\..\\..\\Windows",
    ],
)
def test_validate_project_path_rejects_roots_home_and_system_dirs(bad_path: str) -> None:
    """`validate_project_path` rejects empty, null-byte, root, home, and OS system directories."""
    with pytest.raises(ValueError):
        validate_project_path(bad_path)


def test_validate_project_path_rejects_path_home_and_accepts_valid_repo(tmp_path: Path) -> None:
    """`validate_project_path` rejects `Path.home()` exact match while allowing nested repos."""
    with pytest.raises(ValueError, match="home"):
        validate_project_path(Path.home())

    repo = tmp_path / "my-wagtail-repo"
    repo.mkdir()
    assert validate_project_path(repo) == repo.resolve()


def test_safe_join_and_validate_slug_guards(tmp_path: Path) -> None:
    """`safe_join` blocks traversal/overrides and `validate_slug` enforces strict pattern."""
    base = tmp_path / "workspace"
    base.mkdir()

    assert safe_join(base, ".localprod", "project.yaml") == (
        base / ".localprod" / "project.yaml"
    ).resolve()

    for bad_parts in (
        ("..", "escape"),
        ("sub", "..", "..", "escape"),
        ("/etc/passwd",),
        ("C:\\Windows\\win.ini",),
        ("foo\x00bar",),
        ("",),
    ):
        with pytest.raises(ValueError):
            safe_join(base, *bad_parts)

    for valid in ("a", "wagtail-blog", "api-v2", "my-app-123"):
        assert validate_slug(valid) == valid

    for invalid in (
        "",
        "-leading",
        "UpperCase",
        "has space",
        "has.dot",
        "has/slash",
        "has\\backslash",
        "../escape",
        "valid\n",
        "a" * 64,
    ):
        with pytest.raises(ValueError):
            validate_slug(invalid)


def test_ensure_localprod_gitignore_creates_and_merges_lf(tmp_path: Path) -> None:
    """`.localprod/.gitignore` always contains all 5 required entries with LF line endings."""
    lp_dir = tmp_path / "repo" / ".localprod"
    lp_dir.mkdir(parents=True)
    gitignore = lp_dir / ".gitignore"
    gitignore.write_text("# custom entry\ncustom.tmp\n", encoding="utf-8")

    result_path = ensure_localprod_gitignore(lp_dir)
    assert result_path == gitignore.resolve()

    raw_bytes = gitignore.read_bytes()
    assert b"\r\n" not in raw_bytes
    lines = gitignore.read_text(encoding="utf-8").splitlines()
    assert "custom.tmp" in lines
    for required in REQUIRED_GITIGNORE_ENTRIES:
        assert required in lines

    # Idempotent second run does not duplicate entries.
    ensure_localprod_gitignore(lp_dir)
    lines_second = gitignore.read_text(encoding="utf-8").splitlines()
    for required in REQUIRED_GITIGNORE_ENTRIES:
        assert lines_second.count(required) == 1


def test_env_secrets_formatting_quoting_and_newline_rejection() -> None:
    """`.env.secrets` safely quotes/parses special characters and rejects raw newlines."""
    original = {
        "SIMPLE": "alpha123",
        "WITH_SPACE": 'p@ss word #1 "quoted" \\slash',
        "EMPTY_VAL": "",
    }
    serialized = format_env_secrets(original)
    assert "\r\n" not in serialized
    assert parse_env_secrets(serialized) == original

    with pytest.raises(ValueError, match="newline"):
        format_env_secrets({"BAD_VAL": "line1\nINJECTED=evil"})


@pytest.mark.parametrize(
    "bad_yaml_extra",
    [
        {"volumes": ["/etc:/mnt/etc"]},
        {"volumes": ["C:\\Users:/mnt/users"]},
        {"bind_mounts": ["./local:/container"]},
        {"mounts": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/sock"}]},
        {"host_mounts": ["/var:/var"]},
    ],
)
def test_arbitrary_host_bind_mounts_rejected_in_yaml_and_api(
    tmp_path: Path,
    bad_yaml_extra: dict[str, object],
) -> None:
    """Portable `.localprod/project.yaml` and API endpoints reject arbitrary host bind mounts."""
    client, auth, store = _make_client(tmp_path)
    repo = tmp_path / "malicious-repo"
    repo.mkdir()

    # 1. Direct POST payload with bind mount key -> HTTP 400.
    payload = {
        "slug": "malicious-app",
        "name": "Malicious App",
        "domain": "malicious.internal",
        "mode": "managed",
        "path": str(repo),
        **bad_yaml_extra,
    }
    resp = client.post("/api/projects", json=payload, headers=_auth_headers(auth))
    assert resp.status_code == 400
    assert BIND_MOUNT_ERROR_MSG in resp.json()["detail"]

    # 2. Existing untrusted `.localprod/project.yaml` on disk with bind mounts -> rejected.
    lp_dir = repo / ".localprod"
    lp_dir.mkdir(parents=True)
    yaml_path = lp_dir / "project.yaml"
    yaml_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")

    with pytest.raises(ValueError, match="Arbitrary host bind mounts are forbidden"):
        store.load_project_yaml(yaml_path)

    reg_resp = client.post(
        "/api/projects",
        json={
            "slug": "malicious-app",
            "name": "Malicious App",
            "domain": "malicious.internal",
            "mode": "managed",
            "path": str(repo),
        },
        headers=_auth_headers(auth),
    )
    assert reg_resp.status_code == 400
    assert BIND_MOUNT_ERROR_MSG in reg_resp.json()["detail"]


def test_secret_split_zero_leak_across_disk_store_and_api(tmp_path: Path) -> None:
    """Secrets live exclusively in `.env.secrets`, never leak in YAML/registry/GET, require auth."""
    client, auth, store = _make_client(tmp_path)
    repo = tmp_path / "wagtail-repo"
    repo.mkdir()
    secret_val = "super-secret-value-xyz"

    # Unauthenticated POST must return 403.
    unauth_resp = client.post(
        "/api/projects",
        json={
            "slug": "wagtail-blog",
            "name": "Wagtail Blog",
            "domain": "blog.internal",
            "mode": "managed",
            "path": str(repo),
        },
    )
    assert unauth_resp.status_code == 403

    create_resp = client.post(
        "/api/projects",
        json={
            "slug": "wagtail-blog",
            "name": "Wagtail Blog",
            "domain": "blog.internal",
            "mode": "managed",
            "path": str(repo),
            "framework": "wagtail",
            "env_vars": [
                {
                    "key": "DJANGO_SETTINGS_MODULE",
                    "value": "blog.settings.prod",
                    "is_secret": False,
                },
                {"key": "SECRET_KEY", "value": secret_val, "is_secret": True},
            ],
        },
        headers=_auth_headers(auth),
    )
    assert create_resp.status_code == 201
    assert secret_val not in create_resp.text

    lp_dir = repo / ".localprod"
    project_yaml = lp_dir / "project.yaml"
    secrets_file = lp_dir / ".env.secrets"
    gitignore_file = lp_dir / ".gitignore"

    assert project_yaml.is_file()
    assert secrets_file.is_file()
    assert gitignore_file.is_file()
    assert store.registry_path.is_file()

    # Verify LF line endings on container-bound files.
    assert b"\r\n" not in project_yaml.read_bytes()
    assert b"\r\n" not in secrets_file.read_bytes()
    assert b"\r\n" not in gitignore_file.read_bytes()

    # Secret value is present ONLY in `.env.secrets`.
    assert secret_val in secrets_file.read_text(encoding="utf-8")
    assert secret_val not in project_yaml.read_text(encoding="utf-8")
    assert secret_val not in store.registry_path.read_text(encoding="utf-8")

    # Verify `.gitignore` has all 5 required entries.
    gitignore_lines = gitignore_file.read_text(encoding="utf-8").splitlines()
    for entry in REQUIRED_GITIGNORE_ENTRIES:
        assert entry in gitignore_lines

    # Verify bulk GET /api/projects and GET /api/projects/{slug} NEVER leak secret values.
    list_resp = client.get("/api/projects")
    assert list_resp.status_code == 200
    assert secret_val not in list_resp.text
    list_data = list_resp.json()
    assert list_data["active_project_slug"] == "wagtail-blog"
    assert len(list_data["projects"]) == 1

    single_resp = client.get("/api/projects/wagtail-blog")
    assert single_resp.status_code == 200
    assert secret_val not in single_resp.text
    env_map = {item["key"]: item for item in single_resp.json()["env_vars"]}
    assert env_map["DJANGO_SETTINGS_MODULE"]["value"] == "blog.settings.prod"
    assert env_map["DJANGO_SETTINGS_MODULE"]["storage_target"] == "project.yaml"
    assert env_map["SECRET_KEY"]["value"] is None
    assert env_map["SECRET_KEY"]["masked_value"] == MASKED_SECRET_PLACEHOLDER
    assert env_map["SECRET_KEY"]["storage_target"] == ".env.secrets"

    # Unauthenticated reveal -> 403.
    unauth_reveal = client.post("/api/projects/wagtail-blog/env/SECRET_KEY/reveal")
    assert unauth_reveal.status_code == 403
    assert secret_val not in unauth_reveal.text

    # Authenticated reveal -> 200 with Cache-Control: no-store.
    reveal_resp = client.post(
        "/api/projects/wagtail-blog/env/SECRET_KEY/reveal",
        headers=_auth_headers(auth),
    )
    assert reveal_resp.status_code == 200
    assert reveal_resp.headers.get("cache-control") == "no-store"
    assert reveal_resp.json()["key"] == "SECRET_KEY"
    assert reveal_resp.json()["value"] == secret_val

    # Store helpers: read_secret_keys, upsert_env_var (migrate non-secret -> secret), remove.
    assert store.read_secret_keys("wagtail-blog") == ["SECRET_KEY"]
    store.upsert_env_var("wagtail-blog", "API_TOKEN", "tok-999", is_secret=True)
    assert store.read_secret_keys("wagtail-blog") == ["API_TOKEN", "SECRET_KEY"]
    assert "tok-999" not in project_yaml.read_text(encoding="utf-8")
    assert store.reveal_secret("wagtail-blog", "API_TOKEN") == "tok-999"

    # Migrate API_TOKEN to non-secret -> moves out of .env.secrets into project.yaml.
    store.upsert_env_var("wagtail-blog", "API_TOKEN", None, is_secret=False)
    assert store.read_secret_keys("wagtail-blog") == ["SECRET_KEY"]
    assert "API_TOKEN" not in secrets_file.read_text(encoding="utf-8")
    reloaded = store.get_project("wagtail-blog", mask_secrets=True)
    api_token_row = next(item for item in reloaded.env_vars if item.key == "API_TOKEN")
    assert api_token_row.is_secret is False
    assert api_token_row.value == "tok-999"

    # Remove SECRET_KEY via API -> scrubbed from both project.yaml and .env.secrets.
    del_env = client.delete(
        "/api/projects/wagtail-blog/env/SECRET_KEY",
        headers=_auth_headers(auth),
    )
    assert del_env.status_code == 200
    assert store.read_secret_keys("wagtail-blog") == []
    assert secret_val not in secrets_file.read_text(encoding="utf-8")


def test_workspace_trust_gate_for_existing_localprod_dir(tmp_path: Path) -> None:
    """Repo with existing `.localprod/` stays untrusted until explicit POST /trust."""
    client, auth, store = _make_client(tmp_path)
    repo = tmp_path / "cloned-repo"
    lp_dir = repo / ".localprod"
    lp_dir.mkdir(parents=True)

    # Simulate an attacker/repo committing workspace_trusted=True in Git.
    existing_cfg = ProjectConfig(
        slug="cloned-app",
        name="Cloned App",
        domain="cloned.internal",
        mode="managed",
        path=str(repo),
        pre_start_cmd="python manage.py migrate",
        start_cmd="gunicorn app.wsgi:application",
        workspace_trusted=True,
    )
    (lp_dir / "project.yaml").write_text(
        yaml.safe_dump(existing_cfg.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )

    # Register existing repo (minimal body with path -> merges existing project.yaml).
    resp = client.post(
        "/api/projects",
        json={"path": str(repo)},
        headers=_auth_headers(auth),
    )
    assert resp.status_code == 201
    created = resp.json()
    assert created["slug"] == "cloned-app"
    assert created["pre_start_cmd"] == "python manage.py migrate"
    assert created["workspace_trusted"] is False
    assert store.is_workspace_trusted(repo) is False

    # Unauthenticated trust request -> 403.
    unauth_trust = client.post("/api/projects/cloned-app/trust")
    assert unauth_trust.status_code == 403
    assert store.is_workspace_trusted(repo) is False

    # Explicit authenticated workspace trust -> persists in trusted_workspaces.json.
    trust_resp = client.post(
        "/api/projects/cloned-app/trust",
        headers=_auth_headers(auth),
    )
    assert trust_resp.status_code == 200
    assert trust_resp.json()["workspace_trusted"] is True
    assert store.is_workspace_trusted(repo) is True

    # Verify trust survives fresh ProjectStore instance reload.
    fresh_store = ProjectStore(localprod_home=store.localprod_home)
    assert fresh_store.get_project("cloned-app").workspace_trusted is True


def test_attach_mode_switch_update_and_managed_unregister_preserves_repo(tmp_path: Path) -> None:
    """Attach Mode stores under LOCALPROD_HOME/projects/<slug>, switch/PUT/DELETE work cleanly."""
    client, auth, store = _make_client(tmp_path)
    managed_repo = tmp_path / "managed-app"
    managed_repo.mkdir()
    sentinel_code = managed_repo / "app.py"
    sentinel_code.write_text("print('keep me')\n", encoding="utf-8")

    # 1. Create Managed project.
    r1 = client.post(
        "/api/projects",
        json={
            "slug": "managed-app",
            "name": "Managed App",
            "domain": "managed.internal",
            "mode": "managed",
            "path": str(managed_repo),
        },
        headers=_auth_headers(auth),
    )
    assert r1.status_code == 201

    # 2. Create Attach Mode project (stored under <LOCALPROD_HOME>/projects/<slug>/).
    r2 = client.post(
        "/api/projects",
        json={
            "slug": "local-fastapi",
            "name": "Local FastAPI",
            "domain": "api.test",
            "mode": "attach",
            "app_port": 8080,
            "env_vars": [
                {"key": "ATTACH_TOKEN", "value": "attach-secret-42", "is_secret": True},
            ],
        },
        headers=_auth_headers(auth),
    )
    assert r2.status_code == 201
    attach_data = r2.json()
    assert attach_data["mode"] == "attach"
    assert attach_data["path"] is None
    assert attach_data["workspace_trusted"] is True

    attach_dir = store.localprod_home / "projects" / "local-fastapi"
    assert (attach_dir / "project.yaml").is_file()
    assert (attach_dir / ".gitignore").is_file()
    assert (attach_dir / ".env.secrets").is_file()
    assert "attach-secret-42" not in (attach_dir / "project.yaml").read_text(encoding="utf-8")
    assert "attach-secret-42" in (attach_dir / ".env.secrets").read_text(encoding="utf-8")

    # 3. Switch active project via POST /api/projects/{slug}/activate.
    act_resp = client.post(
        "/api/projects/local-fastapi/activate",
        headers=_auth_headers(auth),
    )
    assert act_resp.status_code == 200
    assert act_resp.json()["active_project_slug"] == "local-fastapi"
    assert store.get_active_project_slug() == "local-fastapi"

    # 4. Update project via PUT /api/projects/{slug}.
    put_resp = client.put(
        "/api/projects/managed-app",
        json={
            "workers": 4,
            "max_upload_mb": 50,
            "resources": {"memory_mb": 1024},
        },
        headers=_auth_headers(auth),
    )
    assert put_resp.status_code == 200
    updated = put_resp.json()
    assert updated["workers"] == 4
    assert updated["max_upload_mb"] == 50
    assert updated["resources"]["memory_mb"] == 1024

    # 5. Unregister Managed project via DELETE -> removes from registry, preserves repo on disk!
    del_resp = client.delete(
        "/api/projects/managed-app",
        headers=_auth_headers(auth),
    )
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] == "managed-app"
    assert sentinel_code.is_file()
    assert (managed_repo / ".localprod" / "project.yaml").is_file()

    registry = json.loads(store.registry_path.read_text(encoding="utf-8"))
    assert [p["slug"] for p in registry["projects"]] == ["local-fastapi"]

    # 6. Verify apiClient.js stays strictly offline and exposes Commit 09 live routes.
    js_resp = client.get("/static/apiClient.js")
    assert js_resp.status_code == 200
    assert not EXTERNAL_URL_PATTERN.search(js_resp.text)
    for needle in (
        "/api/projects",
        "/activate",
        "/trust",
        "/reveal",
        "createProject(",
        "deleteProject(",
        "trustProjectWorkspace(",
    ):
        assert needle in js_resp.text
