"""Unit tests for project-scoped history persistence, secret scrubbing, diffing, and exports."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from localprod.api.app import create_app
from localprod.api.security import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, TOKEN_HEADER_NAME
from localprod.config.store import ProjectStore
from localprod.history.exporter import export_report, format_junit_xml
from localprod.history.store import HistoryStore, compare_runs, validate_run_id
from localprod.models import EnvVarItem, ProjectConfig, SmokeCheckItem

pytestmark = pytest.mark.unit


def _make_project(
    tmp_path: Path,
    secret_val: str = "TopSecretHistoryToken99!",
) -> tuple[ProjectStore, ProjectConfig]:
    home = tmp_path / "localprod_home"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    store = ProjectStore(localprod_home=home)
    project = ProjectConfig(
        slug="hist-app",
        name="History Target",
        domain="hist.internal",
        mode="managed",
        path=str(repo_dir),
        framework="wagtail",
        app_port=8000,
        workers=2,
        env_vars=[
            EnvVarItem(key="APP_ENV", value="production", is_secret=False),
            EnvVarItem(
                key="SECRET_KEY",
                value=secret_val,
                is_secret=True,
                storage_target=".env.secrets",
            ),
        ],
    )
    store.save_project(project)
    return store, store.get_project(project.slug, mask_secrets=True)


def test_history_store_persists_scrubs_secrets_and_rejects_traversal(tmp_path: Path) -> None:
    """Snapshots persist under git-ignored `.localprod/history/` with zero raw secrets."""
    secret_val = "TopSecretHistoryToken99!"
    store, project = _make_project(tmp_path, secret_val=secret_val)
    hstore = HistoryStore(store)

    saved = hstore.save_entry(
        project.slug,
        kind="load",
        label=f"Run leaking {secret_val}",
        summary=f"Summary with {secret_val}",
        metrics={"rps": 140.5, "p95_ms": 380.0, "workers": 2, "note": secret_val},
        run_id="run-safe-1",
    )
    hist_file = Path(project.path or "") / ".localprod" / "history" / "run-safe-1.json"
    assert hist_file.is_file()
    raw_disk = hist_file.read_text(encoding="utf-8")
    assert secret_val not in raw_disk
    assert "[REDACTED]" in raw_disk
    assert saved.id == "run-safe-1"

    art_path = hstore.save_artifact(project.slug, "run-safe-1", "svg", f"<svg>{secret_val}</svg>")
    assert art_path.is_file()
    assert secret_val not in art_path.read_text(encoding="utf-8")

    # .localprod/.gitignore must ignore history/.
    gitignore = (Path(project.path or "") / ".localprod" / ".gitignore").read_text(encoding="utf-8")
    assert "history" in gitignore

    for bad_id in ("../escape", "a/b", "run with spaces", ""):
        with pytest.raises(ValueError):
            validate_run_id(bad_id)
        with pytest.raises(ValueError):
            hstore.get_entry(project.slug, bad_id)


def test_compare_runs_and_export_formats_xss_safe(tmp_path: Path) -> None:
    """Verify Run A vs B semantic deltas and XSS-safe HTML/Markdown/JSON/JUnit exports."""
    store, project = _make_project(tmp_path)
    hstore = HistoryStore(store)

    run_a = hstore.save_entry(
        project.slug,
        kind="load",
        label="Run A <script>alert(1)</script> (2 workers)",
        metrics={
            "rps": 120.0,
            "p50_ms": 50.0,
            "p95_ms": 400.0,
            "error_rate_pct": 1.5,
            "workers": 2,
        },
        run_id="run-a",
        created_at="2026-12-27T10:00:00Z",
    )
    run_b = hstore.save_entry(
        project.slug,
        kind="load",
        label="Run B (4 workers)",
        metrics={
            "rps": 240.0,
            "p50_ms": 25.0,
            "p95_ms": 140.0,
            "error_rate_pct": 0.0,
            "workers": 4,
        },
        run_id="run-b",
        created_at="2026-12-27T11:00:00Z",
    )

    rows = {row["key"]: row for row in compare_runs(run_a, run_b)}
    assert rows["rps"]["delta"] == 120.0
    assert rows["rps"]["improved"] is True
    assert rows["p95_ms"]["delta"] == -260.0
    assert rows["p95_ms"]["improved"] is True
    assert rows["error_rate_pct"]["improved"] is True
    assert rows["workers"]["delta"] == 2.0

    html_rep = export_report(project.slug, run_a, run_b, "html")
    assert html_rep["filename"].endswith(".html")
    assert "<script>" not in html_rep["content"]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_rep["content"]
    assert not re.search(r"https?://", html_rep["content"], re.IGNORECASE)

    md_rep = export_report(project.slug, run_a, run_b, "markdown")
    assert md_rep["filename"].endswith(".md")
    assert "| `p95 ms` | 400.0 | 140.0 | -260 |" in md_rep["content"]

    json_rep = export_report(project.slug, run_a, run_b, "json")
    parsed = json.loads(json_rep["content"])
    assert parsed["run_a"]["id"] == "run-a"
    assert parsed["run_b"]["id"] == "run-b"

    junit = format_junit_xml(
        "localprod-smoke",
        [
            SmokeCheckItem(
                id="c1",
                category="TLS",
                title="Redirect",
                status="pass",
                duration_ms=12.0,
            ),
            SmokeCheckItem(
                id="c2",
                category="Security",
                title="DEBUG",
                status="fail",
                detail="DEBUG=True detected",
                duration_ms=5.0,
            ),
        ],
    )
    assert 'tests="2"' in junit
    assert 'failures="1"' in junit
    assert "<failure " in junit


def test_history_api_routes_auth_compare_and_export(tmp_path: Path) -> None:
    """Verify 403 auth guards plus POST create -> GET list -> compare -> export API flow."""
    store, project = _make_project(tmp_path)
    app = create_app(localprod_home=store.localprod_home, project_store=store)
    auth = app.state.session_auth
    headers = {TOKEN_HEADER_NAME: auth.token, CSRF_HEADER_NAME: auth.csrf_token}
    cookies = {CSRF_COOKIE_NAME: auth.csrf_token}

    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        assert client.post(f"/api/projects/{project.slug}/history", json={}).status_code == 403
        assert (
            client.post(f"/api/projects/{project.slug}/history/compare", json={}).status_code == 403
        )
        assert (
            client.post(f"/api/projects/{project.slug}/history/export", json={}).status_code == 403
        )

        r1 = client.post(
            f"/api/projects/{project.slug}/history",
            json={
                "run_id": "run-1",
                "kind": "load",
                "label": "Baseline 2w",
                "metrics": {"rps": 100.0, "p95_ms": 300.0, "workers": 2},
            },
            headers=headers,
            cookies=cookies,
        )
        assert r1.status_code == 201
        r2 = client.post(
            f"/api/projects/{project.slug}/history",
            json={
                "run_id": "run-2",
                "kind": "load",
                "label": "Tuned 4w",
                "metrics": {"rps": 195.0, "p95_ms": 120.0, "workers": 4},
            },
            headers=headers,
            cookies=cookies,
        )
        assert r2.status_code == 201

        listed = client.get(f"/api/projects/{project.slug}/history")
        assert listed.status_code == 200
        assert len(listed.json()["history"]) == 2

        compared = client.post(
            f"/api/projects/{project.slug}/history/compare",
            json={"run_a_id": "run-1", "run_b_id": "run-2"},
            headers=headers,
            cookies=cookies,
        )
        assert compared.status_code == 200
        row_map = {row["key"]: row for row in compared.json()["rows"]}
        assert row_map["p95_ms"]["delta"] == -180.0

        exported = client.post(
            f"/api/projects/{project.slug}/history/export",
            json={"run_id": "run-1", "run_b_id": "run-2", "format": "markdown"},
            headers=headers,
            cookies=cookies,
        )
        assert exported.status_code == 200
        assert exported.json()["format"] == "markdown"
        assert "Baseline 2w" in exported.json()["content"]
