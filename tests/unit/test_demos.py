"""Unit tests for the 6 built-in multi-framework demo apps and `/api/demos` endpoints."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.routes.demos import DEMO_CATALOG
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.caddy import render_caddyfile
from localprod.config.compose import build_compose_dict
from localprod.config.detect import detect_project
from localprod.config.paths import REQUIRED_GITIGNORE_ENTRIES
from localprod.config.store import ProjectStore
from localprod.models import ProjectConfig

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
EXAMPLES_ROOT = REPO_ROOT / "examples"


def _auth_headers(app_client: TestClient) -> dict[str, str]:
    auth = app_client.app.state.session_auth  # type: ignore[attr-defined]
    app_client.cookies.set(CSRF_COOKIE_NAME, auth.csrf_token)
    return {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
    }


@pytest.mark.parametrize(
    ("demo_id", "folder", "expected_framework", "expected_port", "expected_domain"),
    [
        ("demo-wagtail", "wagtail_django", "wagtail", 8000, "wagtail-demo.internal"),
        ("demo-flask", "flask", "flask", 5000, "flask-demo.internal"),
        ("demo-fastapi", "fastapi", "fastapi", 8001, "fastapi-demo.internal"),
        ("demo-node", "node", "node", 3000, "node-demo.internal"),
        ("demo-go", "go", "go", 8080, "go-demo.internal"),
        ("demo-buggy", "buggy-demo", "fastapi", 8002, "buggy-demo.internal"),
    ],
)
def test_demo_manifest_dockerfile_detect_and_compose(
    demo_id: str,
    folder: str,
    expected_framework: str,
    expected_port: int,
    expected_domain: str,
) -> None:
    """Every demo ships a non-root LF Dockerfile, `.localprod/.gitignore`, and valid config."""
    demo_dir = EXAMPLES_ROOT / folder
    assert demo_dir.is_dir(), f"Missing demo directory: {demo_dir}"

    dockerfile_path = demo_dir / "Dockerfile"
    assert dockerfile_path.is_file()
    df_text = dockerfile_path.read_bytes().decode("utf-8")
    assert "\r\n" not in df_text
    assert "USER appuser" in df_text
    assert "/srv/static/app.txt" in df_text
    assert "/srv/media" in df_text

    gitignore_path = demo_dir / ".localprod" / ".gitignore"
    assert gitignore_path.is_file()
    gi_lines = {line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()}
    for required in REQUIRED_GITIGNORE_ENTRIES:
        assert required in gi_lines, f"{folder}: missing .gitignore entry {required}"

    yaml_path = demo_dir / ".localprod" / "project.yaml"
    assert yaml_path.is_file()
    raw_yaml = ProjectStore.load_project_yaml(ProjectStore(), yaml_path)
    project = ProjectConfig.model_validate(raw_yaml)
    assert project.slug == demo_id
    assert project.domain == expected_domain
    assert project.app_port == expected_port
    assert project.mode == "managed"
    assert project.path is None
    assert project.custom_dockerfile is True
    assert project.use_custom_dockerfile is True
    assert project.workspace_trusted is False
    assert all(not env.is_secret for env in project.env_vars)

    detection = detect_project(demo_dir)
    assert detection.framework == expected_framework
    assert detection.custom_dockerfile is True

    compose = build_compose_dict(project, project_dir=demo_dir)
    assert "caddy" in compose["services"]
    assert "app" in compose["services"]
    assert compose["services"]["app"]["build"]["dockerfile"] == "Dockerfile"

    caddyfile = render_caddyfile(project)
    assert expected_domain in caddyfile
    assert "tls internal" in caddyfile
    assert "request_body {" in caddyfile


def test_api_demos_list_and_non_mutating_launch(tmp_path: Path) -> None:
    """`GET /api/demos` lists 6 demos; `POST /launch` guards auth and preserves repo YAML."""
    yaml_before = {
        folder: (EXAMPLES_ROOT / folder / ".localprod" / "project.yaml").read_bytes()
        for _, folder in DEMO_CATALOG
    }
    home_dir = tmp_path / "localprod_home"
    app = create_app(
        host="127.0.0.1",
        port=8787,
        localprod_home=home_dir,
        examples_root=EXAMPLES_ROOT,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8787")

    # 1. List demos returns all 6 catalog items.
    list_resp = client.get("/api/demos")
    assert list_resp.status_code == 200
    demos = list_resp.json()["demos"]
    assert len(demos) == 6
    assert [item["id"] for item in demos] == [info.id for info, _ in DEMO_CATALOG]

    # 2. Launch requires X-LocalProd-Token + CSRF.
    unauth = client.post("/api/demos/demo-flask/launch")
    assert unauth.status_code == 403

    headers = _auth_headers(client)

    # 3. Unknown demo ID returns 404.
    missing = client.post("/api/demos/demo-unknown/launch", headers=headers)
    assert missing.status_code == 404

    # 4. Launch all 6 demos cleanly into isolated tmp_path registry without rewriting YAML.
    store = ProjectStore(localprod_home=home_dir)
    for info, folder in DEMO_CATALOG:
        resp = client.post(f"/api/demos/{info.id}/launch", headers=headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "launched"
        assert data["switched_slug"] == info.id
        assert data["project"]["domain"] == info.domain
        assert data["project"]["workspace_trusted"] is True
        assert store.get_active_project_slug() == info.id
        # Tracked repo project.yaml stays byte-for-byte untouched.
        assert (EXAMPLES_ROOT / folder / ".localprod" / "project.yaml").read_bytes() == (
            yaml_before[folder]
        )
