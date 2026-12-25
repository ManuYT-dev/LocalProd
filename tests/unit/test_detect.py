"""Unit tests for Commit 10: framework, packaging, custom Dockerfile detection & presets."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.routes.detect import PRESETS_DIR
from localprod.api.security import CSRF_HEADER_NAME, TOKEN_HEADER_NAME, SessionAuth
from localprod.config.detect import (
    REQUIRED_DOCKERIGNORE_ENTRIES,
    DetectionResult,
    detect_project,
    render_dockerfile_prod,
    render_dockerignore,
    validate_apt_packages,
    write_build_files,
)
from localprod.config.store import ProjectStore

pytestmark = pytest.mark.unit


def _auth_headers(auth: SessionAuth, origin: str = "http://127.0.0.1:8787") -> dict[str, str]:
    """Build valid loopback token, CSRF, and Origin headers for mutating API tests."""
    return {
        TOKEN_HEADER_NAME: auth.token,
        CSRF_HEADER_NAME: auth.csrf_token,
        "Origin": origin,
    }


def _make_client(tmp_path: Path) -> tuple[TestClient, SessionAuth]:
    """Create an isolated FastAPI TestClient backed by a temporary `LOCALPROD_HOME`."""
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
    return client, auth


# ---------------------------------------------------------------------------
# apt package allowlist validation
# ---------------------------------------------------------------------------


def test_validate_apt_packages_accepts_valid_and_deduplicates() -> None:
    """Valid Debian package names pass and duplicates are removed in order."""
    result = validate_apt_packages(
        [
            "libpq-dev",
            "libjpeg62-turbo-dev",
            "libcairo2",
            "ffmpeg",
            "g++",
            "libpq-dev",
            "python3.12-dev",
        ]
    )
    assert result == [
        "libpq-dev",
        "libjpeg62-turbo-dev",
        "libcairo2",
        "ffmpeg",
        "g++",
        "python3.12-dev",
    ]


@pytest.mark.parametrize(
    "bad_pkg",
    [
        "libpq-dev; whoami",
        "libpq-dev; rm -rf /",
        "curl && sh",
        "$(id)",
        "../pkg",
        "LIBPQ",
        "`ls`",
        "",
        "   ",
        " libpq-dev",
        "libpq-dev ",
        "foo bar",
        "-leading-dash",
        ".leading-dot",
        "+leading-plus",
        "pkg\nnewline",
        "pkg|cat",
    ],
)
def test_validate_apt_packages_rejects_invalid_and_injection_tokens(bad_pkg: str) -> None:
    """Strict allowlist rejects shell injection, uppercase, whitespace, and path traversal."""
    with pytest.raises(ValueError) as exc_info:
        validate_apt_packages(["libpq-dev", bad_pkg])
    assert repr(bad_pkg) in str(exc_info.value)


def test_render_dockerfile_prod_fails_fast_on_invalid_apt() -> None:
    """`render_dockerfile_prod` rejects malformed apt tokens before emitting Dockerfile text."""
    detection = DetectionResult(framework="django", packager="requirements", suggested_port=8000)
    with pytest.raises(ValueError, match="libpq-dev; rm -rf /"):
        render_dockerfile_prod(detection, apt_packages=["libpq-dev; rm -rf /"])


# ---------------------------------------------------------------------------
# Framework detection (all 6 frameworks + unknown)
# ---------------------------------------------------------------------------


def test_detect_wagtail_project(tmp_path: Path) -> None:
    """Detects Wagtail with manage.py and discovers its WSGI module."""
    repo = tmp_path / "wagtail_site"
    (repo / "mysite").mkdir(parents=True)
    (repo / "mysite" / "wsgi.py").write_text("application = object()\n", encoding="utf-8")
    (repo / "manage.py").write_text(
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "mysite.settings.production")\n',
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text(
        "Django>=5.1\nwagtail>=6.3\ngunicorn\n",
        encoding="utf-8",
    )

    result = detect_project(repo)
    assert result.framework == "wagtail"
    assert result.packager == "requirements"
    assert result.suggested_port == 8000
    assert result.wsgi_or_asgi_module == "mysite.wsgi:application"
    assert "gunicorn mysite.wsgi:application" in result.start_cmd
    assert "migrate" in result.pre_start_cmd
    assert result.custom_dockerfile is False


def test_detect_django_project_via_pyproject_and_manage_py(tmp_path: Path) -> None:
    """Detects Django from pyproject.toml and extracts settings module from manage.py."""
    repo = tmp_path / "django_site"
    repo.mkdir()
    (repo / "manage.py").write_text(
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings.prod')\n",
        encoding="utf-8",
    )
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["django>=5.1", "gunicorn>=23"]\n',
        encoding="utf-8",
    )

    result = detect_project(repo)
    assert result.framework == "django"
    assert result.packager == "pyproject"
    assert result.suggested_port == 8000
    assert result.wsgi_or_asgi_module == "core.wsgi:application"
    assert "migrate" in result.pre_start_cmd


def test_detect_flask_project_from_app_py(tmp_path: Path) -> None:
    """Detects Flask when `app.py` imports Flask without a requirements file."""
    repo = tmp_path / "flask_app"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n",
        encoding="utf-8",
    )

    result = detect_project(repo)
    assert result.framework == "flask"
    assert result.suggested_port == 8000
    assert result.wsgi_or_asgi_module == "app:app"
    assert "gunicorn app:app" in result.start_cmd


def test_detect_flask_project_from_wsgi_and_requirements(tmp_path: Path) -> None:
    """Prefers `wsgi:app` when `wsgi.py` is present in a Flask repository."""
    repo = tmp_path / "flask_wsgi"
    repo.mkdir()
    (repo / "wsgi.py").write_text("from app import app\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("Flask==3.1.0\ngunicorn\n", encoding="utf-8")

    result = detect_project(repo)
    assert result.framework == "flask"
    assert result.packager == "requirements"
    assert result.wsgi_or_asgi_module == "wsgi:app"


def test_detect_fastapi_project_nested_app_main(tmp_path: Path) -> None:
    """Detects FastAPI and picks `app.main:app` when `app/main.py` exists."""
    repo = tmp_path / "fastapi_svc"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("fastapi>=0.115\nuvicorn[standard]\n", encoding="utf-8")

    result = detect_project(repo)
    assert result.framework == "fastapi"
    assert result.packager == "requirements"
    assert result.suggested_port == 8000
    assert result.wsgi_or_asgi_module == "app.main:app"
    assert "uvicorn app.main:app" in result.start_cmd


def test_detect_node_project(tmp_path: Path) -> None:
    """Detects Node.js via `package.json` with port 3000 and `npm start`."""
    repo = tmp_path / "node_app"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"name": "demo-node", "scripts": {"start": "node server.js"}}),
        encoding="utf-8",
    )

    result = detect_project(repo)
    assert result.framework == "node"
    assert result.packager == "npm"
    assert result.suggested_port == 3000
    assert result.start_cmd == "npm start"
    assert result.warnings == []


def test_detect_go_project(tmp_path: Path) -> None:
    """Detects Go via `go.mod` with port 8080 and `./server`."""
    repo = tmp_path / "go_app"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/demo\n\ngo 1.23\n", encoding="utf-8")

    result = detect_project(repo)
    assert result.framework == "go"
    assert result.packager == "go_mod"
    assert result.suggested_port == 8080
    assert result.start_cmd == "./server"


def test_detect_unknown_project_and_missing_dir(tmp_path: Path) -> None:
    """Returns `unknown` with warning for empty dir; raises for missing directory."""
    empty = tmp_path / "empty_repo"
    empty.mkdir()
    result = detect_project(empty)
    assert result.framework == "unknown"
    assert result.packager == "unknown"
    assert result.warnings

    with pytest.raises(FileNotFoundError):
        detect_project(tmp_path / "does_not_exist")


# ---------------------------------------------------------------------------
# Python packager priority & Dockerfile.prod rendering
# ---------------------------------------------------------------------------


def test_detect_packager_priority_uv_beats_poetry_pyproject_requirements(tmp_path: Path) -> None:
    """`uv.lock` > `poetry.lock` > `pyproject.toml` > `requirements.txt`."""
    repo = tmp_path / "priority_repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    assert detect_project(repo).packager == "requirements"

    (repo / "pyproject.toml").write_text(
        '[project]\nname = "p"\ndependencies = ["fastapi"]\n', encoding="utf-8"
    )
    assert detect_project(repo).packager == "pyproject"

    (repo / "poetry.lock").write_text("# poetry lock\n", encoding="utf-8")
    assert detect_project(repo).packager == "poetry"

    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    assert detect_project(repo).packager == "uv"


def test_detect_custom_dockerfile_ignores_dockerfile_prod(tmp_path: Path) -> None:
    """Detects root `Dockerfile`, while ignoring LocalProd's own `Dockerfile.prod`."""
    repo = tmp_path / "custom_df"
    repo.mkdir()
    (repo / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (repo / "Dockerfile.prod").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    assert detect_project(repo).custom_dockerfile is False

    (repo / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    assert detect_project(repo).custom_dockerfile is True


def test_render_dockerfile_prod_uv_spec_tokens_and_lf() -> None:
    """`uv` Dockerfile emits pinned uv image, env flags, locked sync, non-root user, and LF."""
    detection = DetectionResult(
        framework="fastapi",
        packager="uv",
        suggested_port=8000,
        start_cmd="uvicorn main:app --host 0.0.0.0 --port 8000 --workers 2",
    )
    df = render_dockerfile_prod(detection, apt_packages=["libpq-dev", "ffmpeg"])
    assert "\r\n" not in df
    assert "ghcr.io/astral-sh/uv:0.6" in df
    assert "UV_NO_DEV=1" in df
    assert "UV_COMPILE_BYTECODE=1" in df
    assert "uv sync --locked" in df
    assert "apt-get install -y --no-install-recommends" in df
    assert "libpq-dev" in df
    assert "ffmpeg" in df
    assert "USER appuser" in df
    expected_cmd = (
        'CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]'
    )
    assert expected_cmd in df


def test_render_dockerfile_prod_poetry_spec_tokens_no_apt() -> None:
    """`poetry` Dockerfile emits exact install flags and omits `apt-get` when list is empty."""
    detection = DetectionResult(
        framework="django",
        packager="poetry",
        suggested_port=8000,
        start_cmd="gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers 2",
    )
    df = render_dockerfile_prod(detection, apt_packages=[])
    assert "\r\n" not in df
    assert "poetry install --only main --no-root --no-interaction --no-ansi" in df
    assert "apt-get" not in df
    assert "USER appuser" in df


def test_render_dockerfile_prod_pyproject_requirements_node_go() -> None:
    """Renders non-root LF Dockerfiles for pyproject, requirements, node, and go."""
    pyproject_df = render_dockerfile_prod(
        DetectionResult(framework="flask", packager="pyproject", suggested_port=8000)
    )
    req_df = render_dockerfile_prod(
        DetectionResult(framework="flask", packager="requirements", suggested_port=8000)
    )
    node_df = render_dockerfile_prod(
        DetectionResult(framework="node", packager="npm", suggested_port=3000)
    )
    go_df = render_dockerfile_prod(
        DetectionResult(framework="go", packager="go_mod", suggested_port=8080)
    )
    go_apt_df = render_dockerfile_prod(
        DetectionResult(framework="go", packager="go_mod", suggested_port=8080),
        apt_packages=["ca-certificates"],
    )

    for content in (pyproject_df, req_df, node_df, go_df, go_apt_df):
        assert "\r\n" not in content
        assert "USER appuser" in content
        assert content.endswith("\n")

    assert "pip install --no-cache-dir ." in pyproject_df
    assert "pip install --no-cache-dir -r requirements.txt" in req_df
    assert "FROM node:22-slim" in node_df
    assert "npm ci --omit=dev" in node_df
    assert "FROM golang:1.23-alpine AS builder" in go_df
    assert "FROM alpine:3.21" in go_df
    assert "apt-get" not in go_df
    assert "FROM debian:bookworm-slim" in go_apt_df
    assert "apt-get install -y --no-install-recommends" in go_apt_df
    assert "ca-certificates" in go_apt_df


def test_render_dockerignore_and_write_build_files(tmp_path: Path) -> None:
    """`write_build_files` writes LF `Dockerfile.prod` and merges `.dockerignore` entries."""
    repo = tmp_path / "build_repo"
    repo.mkdir()
    (repo / ".dockerignore").write_text("custom_cache\n.venv\n", encoding="utf-8")

    detection = DetectionResult(
        framework="fastapi",
        packager="uv",
        suggested_port=8000,
        start_cmd="uvicorn main:app --host 0.0.0.0 --port 8000",
    )
    written = write_build_files(repo, detection, apt_packages=["libpq-dev"])
    assert written["dockerfile_prod"].is_file()
    assert written["dockerignore"].is_file()

    df_bytes = written["dockerfile_prod"].read_bytes()
    di_bytes = written["dockerignore"].read_bytes()
    assert b"\r\n" not in df_bytes
    assert b"\r\n" not in di_bytes

    ignore_lines = di_bytes.decode("utf-8").splitlines()
    assert "custom_cache" in ignore_lines
    assert ignore_lines.count(".venv") == 1
    for entry in REQUIRED_DOCKERIGNORE_ENTRIES:
        assert entry in ignore_lines

    # Also verify standalone helper returns all entries.
    standalone = render_dockerignore()
    assert ".venv" in standalone.splitlines()
    assert ".localprod/.env.secrets" in standalone.splitlines()


# ---------------------------------------------------------------------------
# Presets YAML files
# ---------------------------------------------------------------------------


def test_builtin_preset_yaml_files_are_safe_and_lf() -> None:
    """All 4 presets exist, use LF endings, and parse cleanly via `yaml.safe_load`."""
    for name in ("wagtail", "django", "flask", "fastapi"):
        preset_path = PRESETS_DIR / f"{name}.yaml"
        assert preset_path.is_file()
        raw_bytes = preset_path.read_bytes()
        assert b"\r\n" not in raw_bytes
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        assert isinstance(parsed, dict)
        assert parsed["framework"] == name
        assert validate_apt_packages(parsed["apt_packages"]) == parsed["apt_packages"]


# ---------------------------------------------------------------------------
# FastAPI routes: /api/detect, /api/presets, /api/detect/dockerfile-preview
# ---------------------------------------------------------------------------


def test_detect_api_auth_and_endpoints(tmp_path: Path) -> None:
    """API routes enforce auth, reject bad paths & bad apt tokens, and return valid payloads."""
    client, auth = _make_client(tmp_path)
    headers = _auth_headers(auth)

    repo = tmp_path / "api_wagtail"
    repo.mkdir()
    (repo / "manage.py").write_text(
        'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "sitecfg.settings.prod")\n',
        encoding="utf-8",
    )
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "api-wagtail"\ndependencies = ["wagtail>=6.3", "django>=5.1"]\n',
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (repo / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")

    # Unauthenticated POSTs must return 403.
    assert client.post("/api/detect", json={"path": str(repo)}).status_code == 403
    assert (
        client.post("/api/detect/dockerfile-preview", json={"path": str(repo)}).status_code == 403
    )

    # GET /api/presets returns all 4 built-in presets.
    presets_resp = client.get("/api/presets")
    assert presets_resp.status_code == 200
    presets = presets_resp.json()["presets"]
    assert [p["framework"] for p in presets] == ["wagtail", "django", "flask", "fastapi"]

    # Authenticated POST /api/detect detects Wagtail + uv + custom Dockerfile.
    detect_resp = client.post("/api/detect", json={"path": str(repo)}, headers=headers)
    assert detect_resp.status_code == 200
    detected = detect_resp.json()
    assert detected["framework"] == "wagtail"
    assert detected["packager"] == "uv"
    assert detected["custom_dockerfile"] is True
    assert detected["wsgi_or_asgi_module"] == "sitecfg.wsgi:application"

    # Rejects system path via validate_project_path.
    bad_path_resp = client.post("/api/detect", json={"path": "C:\\Windows"}, headers=headers)
    assert bad_path_resp.status_code == 400

    # Authenticated preview renders valid uv Dockerfile.prod with apt packages.
    preview_resp = client.post(
        "/api/detect/dockerfile-preview",
        json={"path": str(repo), "apt_packages": ["libpq-dev", "libwebp-dev"]},
        headers=headers,
    )
    assert preview_resp.status_code == 200
    preview = preview_resp.json()
    assert preview["custom_dockerfile"] is True
    assert preview["apt_packages"] == ["libpq-dev", "libwebp-dev"]
    assert "ghcr.io/astral-sh/uv:0.6" in preview["dockerfile"]
    assert "uv sync --locked" in preview["dockerfile"]
    assert "\r\n" not in preview["dockerfile"]
    assert ".venv" in preview["dockerignore"].splitlines()

    # Rejects malformed apt package names with 422.
    bad_apt_resp = client.post(
        "/api/detect/dockerfile-preview",
        json={"path": str(repo), "apt_packages": ["libpq-dev; id"]},
        headers=headers,
    )
    assert bad_apt_resp.status_code == 422
    assert "libpq-dev; id" in bad_apt_resp.json()["detail"]
