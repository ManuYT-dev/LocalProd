"""Unit tests for headless Typer `localprod` CLI, CI secret validation, reports, and teardown."""

from __future__ import annotations

import json
import subprocess
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from localprod import cli as cli_module
from localprod.cli_runner import (
    CliConfigError,
    load_cli_project,
    resolve_required_secrets,
    uninstall_localprod_state,
    write_ci_report,
)
from localprod.config.store import ProjectStore
from localprod.models import EnvVarItem, LoadTestSnapshot, ProjectConfig, SmokeCheckItem

pytestmark = pytest.mark.unit
runner = CliRunner()


def _write_repo_project(
    repo_dir: Path,
    *,
    with_secret: bool = False,
    domain: str = "cli-app.internal",
) -> ProjectConfig:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8", newline="\n")
    env_vars = [EnvVarItem(key="APP_ENV", value="production", is_secret=False)]
    if with_secret:
        env_vars.append(
            EnvVarItem(
                key="APP_API_SECRET",
                value=None,
                is_secret=True,
                storage_target=".env.secrets",
            )
        )
    project = ProjectConfig(
        slug="cli-app",
        name="CLI App",
        domain=domain,
        mode="managed",
        path=str(repo_dir),
        framework="fastapi",
        packager="requirements",
        app_port=8000,
        env_vars=env_vars,
    )
    lp_dir = repo_dir / ".localprod"
    lp_dir.mkdir(parents=True, exist_ok=True)
    (lp_dir / "project.yaml").write_text(
        yaml.safe_dump(project.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
        newline="\n",
    )
    return project


def test_init_and_trust_cert_and_no_color(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`localprod init` creates portable `.localprod/project.yaml` and honors `NO_COLOR=1`."""
    home = tmp_path / ".localprod"
    monkeypatch.setenv("LOCALPROD_HOME", str(home))
    monkeypatch.setenv("NO_COLOR", "1")

    repo_dir = tmp_path / "demo_fastapi"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("fastapi\nuvicorn\n", encoding="utf-8", newline="\n")
    (repo_dir / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n",
        encoding="utf-8",
        newline="\n",
    )

    init_res = runner.invoke(cli_module.app, ["init", str(repo_dir), "--domain", "demo.internal"])
    assert init_res.exit_code == 0, init_res.output
    assert "\x1b[" not in init_res.output
    assert (repo_dir / ".localprod" / "project.yaml").is_file()
    assert (repo_dir / ".localprod" / ".gitignore").is_file()

    trust_res = runner.invoke(cli_module.app, ["trust-cert", "--path", str(repo_dir)])
    assert trust_res.exit_code == 0, trust_res.output
    assert "Import-Certificate" in trust_res.output
    assert "update-ca-certificates" in trust_res.output
    assert "\x1b[" not in trust_res.output


def test_forbidden_bind_mount_and_missing_secret_exit_2(tmp_path: Path) -> None:
    """Forbidden bind mounts and missing required secrets fail fast with `CliConfigError`."""
    bad_repo = tmp_path / "bad_repo"
    lp_dir = bad_repo / ".localprod"
    lp_dir.mkdir(parents=True)
    (lp_dir / "project.yaml").write_text(
        yaml.safe_dump(
            {
                "slug": "bad-app",
                "name": "Bad App",
                "domain": "bad.internal",
                "mode": "managed",
                "volumes": ["/etc:/host_etc"],
            }
        ),
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(CliConfigError, match="bind mounts"):
        load_cli_project(bad_repo)

    sec_repo = tmp_path / "sec_repo"
    project = _write_repo_project(sec_repo, with_secret=True)
    with pytest.raises(CliConfigError, match="APP_API_SECRET"):
        resolve_required_secrets(project, sec_repo / ".localprod", environ={})

    resolved = resolve_required_secrets(
        project,
        sec_repo / ".localprod",
        environ={"APP_API_SECRET": "ci-injected-value"},
    )
    assert resolved["APP_API_SECRET"] == "ci-injected-value"


def test_check_ci_exit_codes_and_junit_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`localprod check --ci` exits 0 (pass), 1 (failed check), and 2 (missing secret)."""
    repo_dir = tmp_path / "app"
    _write_repo_project(repo_dir, with_secret=True)
    monkeypatch.delenv("APP_API_SECRET", raising=False)

    # Missing secret -> exit code 2
    res_missing = runner.invoke(cli_module.app, ["check", "--path", str(repo_dir), "--ci"])
    assert res_missing.exit_code == 2
    assert "APP_API_SECRET" in res_missing.output

    @contextmanager
    def _fake_stack(*args: Any, **kwargs: Any):
        yield {
            "compose_project": "localprod_test_fake",
            "http_port": 18080,
            "https_port": 18443,
            "ca_cert_path": tmp_path / "root.crt",
        }

    monkeypatch.setattr(cli_module, "ci_ephemeral_stack", _fake_stack)
    monkeypatch.setenv("APP_API_SECRET", "super-secret-ci-val")

    # Passing checks -> exit 0 + valid JUnit XML
    monkeypatch.setattr(
        cli_module,
        "run_smoke_test",
        lambda *a, **kw: [
            SmokeCheckItem(
                id="h1",
                category="Health",
                title="/health",
                status="pass",
                duration_ms=4.0,
            )
        ],
    )
    junit_out = tmp_path / "reports" / "junit.xml"
    res_pass = runner.invoke(
        cli_module.app,
        [
            "check",
            "--path",
            str(repo_dir),
            "--ci",
            "--report",
            "junit",
            "--report-out",
            str(junit_out),
        ],
    )
    assert res_pass.exit_code == 0, res_pass.output
    assert junit_out.is_file()
    assert 'failures="0"' in junit_out.read_text(encoding="utf-8")

    # Failing check -> exit 1
    monkeypatch.setattr(
        cli_module,
        "run_smoke_test",
        lambda *a, **kw: [
            SmokeCheckItem(
                id="h1",
                category="Health",
                title="/health",
                status="fail",
                detail="HTTP 500",
                duration_ms=4.0,
            )
        ],
    )
    res_fail = runner.invoke(cli_module.app, ["check", "--path", str(repo_dir), "--ci"])
    assert res_fail.exit_code == 1


def test_load_and_breakpoint_ci_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`load --ci` and `breakpoint --ci` return exit 0 when healthy and 1 on threshold breach."""
    repo_dir = tmp_path / "load_repo"
    _write_repo_project(repo_dir, with_secret=False)

    @contextmanager
    def _fake_stack(*args: Any, **kwargs: Any):
        yield {
            "compose_project": "localprod_test_load",
            "http_port": 18080,
            "https_port": 18443,
            "ca_cert_path": tmp_path / "root.crt",
        }

    monkeypatch.setattr(cli_module, "ci_ephemeral_stack", _fake_stack)

    class _FakeLoadMgr:
        snap = LoadTestSnapshot(
            state="completed",
            rps=120.0,
            p50_ms=20.0,
            p95_ms=80.0,
            p99_ms=100.0,
            error_rate_pct=0.0,
            active_vus=2,
        )
        tripped = False

        def prewarm(self) -> None:
            return None

        def shutdown(self) -> None:
            return None

        def start(self, *args: Any, **kwargs: Any) -> LoadTestSnapshot:
            return self.snap

        def wait_for_completion(self, *args: Any, **kwargs: Any) -> LoadTestSnapshot:
            return self.snap

        def get_last_result(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {
                "breakpoint_tripped": self.tripped,
                "breakpoint_reason": "p95 exceeded" if self.tripped else "",
            }

    monkeypatch.setattr(cli_module, "LoadTestManager", _FakeLoadMgr)

    ok_res = runner.invoke(
        cli_module.app,
        [
            "load",
            "--path",
            str(repo_dir),
            "--ci",
            "--duration",
            "2",
            "--vus",
            "2",
            "--p95-max",
            "200",
        ],
    )
    assert ok_res.exit_code == 0, ok_res.output

    _FakeLoadMgr.snap = LoadTestSnapshot(
        state="completed",
        rps=80.0,
        p50_ms=50.0,
        p95_ms=420.0,
        p99_ms=500.0,
        error_rate_pct=1.0,
        active_vus=4,
    )
    _FakeLoadMgr.tripped = True
    bp_fail = runner.invoke(
        cli_module.app,
        ["breakpoint", "--path", str(repo_dir), "--ci", "--duration", "2", "--p95-max", "200"],
    )
    assert bp_fail.exit_code == 1


def test_load_cli_max_rss_slope_and_soak_warmup_options(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `--max-rss-slope` and `--soak-warmup` flags and exit code 1 on RSS leak breach."""
    monkeypatch.setenv("NO_COLOR", "1")
    help_load = runner.invoke(cli_module.app, ["load", "--help"])
    assert help_load.exit_code == 0
    assert "--max-rss-slope" in help_load.output
    assert "--soak-warmup" in help_load.output

    help_bp = runner.invoke(cli_module.app, ["breakpoint", "--help"])
    assert help_bp.exit_code == 0
    assert "--max-rss-slope" in help_bp.output
    assert "--soak-warmup" in help_bp.output

    repo_dir = tmp_path / "soak_repo"
    _write_repo_project(repo_dir, with_secret=False)

    @contextmanager
    def _fake_stack(*args: Any, **kwargs: Any):
        yield {
            "compose_project": "localprod_test_soak",
            "http_port": 18080,
            "https_port": 18443,
            "ca_cert_path": tmp_path / "root.crt",
        }

    monkeypatch.setattr(cli_module, "ci_ephemeral_stack", _fake_stack)
    captured: dict[str, Any] = {}

    class _FakeSoakMgr:
        snap = LoadTestSnapshot(
            state="completed",
            rps=90.0,
            p50_ms=15.0,
            p95_ms=45.0,
            p99_ms=60.0,
            error_rate_pct=0.0,
            active_vus=2,
            rss_slope_mb_per_min=3.2,
            rss_r_squared=0.88,
            rss_eta_oom_s=4200.0,
            memory_leak_suspected=False,
        )

        def prewarm(self) -> None:
            return None

        def shutdown(self) -> None:
            return None

        def start(self, *args: Any, **kwargs: Any) -> LoadTestSnapshot:
            captured["config"] = args[2]
            captured["telemetry_fn"] = kwargs.get("telemetry_fn")
            return self.snap

        def wait_for_completion(self, *args: Any, **kwargs: Any) -> LoadTestSnapshot:
            return self.snap

        def get_last_result(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return {"breakpoint_tripped": False, "breakpoint_reason": ""}

    monkeypatch.setattr(cli_module, "LoadTestManager", _FakeSoakMgr)

    # Under --max-rss-slope -> exit 0.
    ok_res = runner.invoke(
        cli_module.app,
        [
            "load",
            "--path",
            str(repo_dir),
            "--ci",
            "--duration",
            "5",
            "--soak-warmup",
            "2.5",
            "--max-rss-slope",
            "5.0",
        ],
    )
    assert ok_res.exit_code == 0, ok_res.output
    assert captured["config"].soak_warmup_s == 2.5
    assert callable(captured["telemetry_fn"])
    assert "rss_slope=+3.20MB/min" in ok_res.output

    # Exceeding --max-rss-slope -> exit 1.
    _FakeSoakMgr.snap = LoadTestSnapshot(
        state="completed",
        rps=90.0,
        p50_ms=15.0,
        p95_ms=45.0,
        p99_ms=60.0,
        error_rate_pct=0.0,
        active_vus=2,
        rss_slope_mb_per_min=19.5,
        rss_r_squared=0.96,
        rss_eta_oom_s=900.0,
        memory_leak_suspected=True,
    )
    breach_res = runner.invoke(
        cli_module.app,
        [
            "load",
            "--path",
            str(repo_dir),
            "--ci",
            "--duration",
            "5",
            "--max-rss-slope",
            "5.0",
        ],
    )
    assert breach_res.exit_code == 1
    assert "rss_slope=" in breach_res.output


def test_write_ci_reports_and_uninstall_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify JSON/Markdown/HTML report output and `uninstall` confirmation guard."""
    checks = [
        SmokeCheckItem(id="c1", category="TLS", title="TLS", status="pass", duration_ms=10.0),
    ]
    json_str = write_ci_report(
        "json", tmp_path / "r.json", slug="s", suite_name="st", checks=checks
    )
    assert json.loads(json_str)["slug"] == "s"
    md_str = write_ci_report(
        "markdown", tmp_path / "r.md", slug="s", suite_name="st", checks=checks
    )
    assert "LocalProd Run Comparison Report" in md_str
    html_str = write_ci_report(
        "html", tmp_path / "r.html", slug="s", suite_name="st", checks=checks
    )
    assert "<!doctype html>" in html_str.lower()

    # uninstall without --yes refuses with exit 2.
    refuse = runner.invoke(cli_module.app, ["uninstall"])
    assert refuse.exit_code == 2

    # uninstall helper cleans `.localprod` and invokes docker down without sudo.
    fake_home = tmp_path / ".localprod"
    ProjectStore(localprod_home=fake_home).localprod_home.mkdir(parents=True, exist_ok=True)
    calls: list[list[str]] = []

    def _fake_runner(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[0] == "ps":
            return subprocess.CompletedProcess(
                args, 0, stdout="com.docker.compose.project=localprod_myapp\n", stderr=""
            )
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    res = uninstall_localprod_state(localprod_home=fake_home, docker_runner=_fake_runner)
    assert res["removed_projects"] == ["localprod_myapp"]
    assert res["home_removed"] is True
    assert not fake_home.exists()
    assert any("localprod_caddy_pki" in c for c in calls)
    assert "windows" in res["os_cleanup_hints"]
    assert "linux" in res["os_cleanup_hints"]
