"""Live Docker integration test for zero-sudo `localprod check --ci` and `load --ci`."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from localprod import cli as cli_module
from localprod.models import EnvVarItem, ProjectConfig, ResourceLimits

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"
runner = CliRunner()


def _docker_ps_test_count() -> str:
    res = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=localprod_test_", "-q"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=10.0,
        check=False,
    )
    return res.stdout.strip()


def test_cli_check_ci_and_load_ci_headless_no_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `check --ci` exit 2/0, JUnit report, `load --ci` exit 0, and clean repo/Docker."""
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )
    lp_dir = app_dir / ".localprod"
    lp_dir.mkdir(parents=True, exist_ok=True)
    project = ProjectConfig(
        slug="ci-minimal",
        name="CI Minimal Target",
        domain="test-ci.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        health_path="/health",
        resources=ResourceLimits(preset="tiny", cpus=0.5, memory_mb=512, swap_lock=True),
        env_vars=[
            EnvVarItem(
                key="APP_API_SECRET",
                value=None,
                is_secret=True,
                storage_target=".env.secrets",
            )
        ],
    )
    (lp_dir / "project.yaml").write_text(
        yaml.safe_dump(project.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
        newline="\n",
    )

    # 1. Missing required CI secret -> exit code 2 without booting Docker.
    monkeypatch.delenv("APP_API_SECRET", raising=False)
    missing_res = runner.invoke(cli_module.app, ["check", "--path", str(app_dir), "--ci"])
    assert missing_res.exit_code == 2
    assert "APP_API_SECRET" in missing_res.output

    # 2. Secret injected via env -> `check --ci` exits 0 and writes JUnit XML.
    monkeypatch.setenv("APP_API_SECRET", "ci-live-secret-token")
    junit_path = tmp_path / "ci-junit.xml"
    check_res = runner.invoke(
        cli_module.app,
        [
            "check",
            "--path",
            str(app_dir),
            "--ci",
            "--report",
            "junit",
            "--report-out",
            str(junit_path),
        ],
    )
    assert check_res.exit_code == 0, check_res.output
    assert junit_path.is_file()
    assert 'failures="0"' in junit_path.read_text(encoding="utf-8")
    assert not (lp_dir / ".env.secrets").exists()
    assert not (lp_dir / "runtime").exists()

    # 3. Headless `load --ci` exits 0 with generous p95 ceiling.
    load_res = runner.invoke(
        cli_module.app,
        [
            "load",
            "--path",
            str(app_dir),
            "--ci",
            "--duration",
            "3",
            "--vus",
            "2",
            "--p95-max",
            "2000",
        ],
    )
    assert load_res.exit_code == 0, load_res.output
    assert _docker_ps_test_count() == ""
