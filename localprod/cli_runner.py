"""Headless & zero-sudo `--ci` orchestration helpers for the `localprod` Typer CLI."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal

import httpx

from localprod.api.security import write_owner_only_file
from localprod.audit.transport import build_loopback_client
from localprod.config.detect import detect_project
from localprod.config.paths import (
    ensure_localprod_gitignore,
    get_localprod_home,
    safe_join,
    validate_project_path,
    validate_slug,
)
from localprod.config.store import (
    ENV_SECRETS_FILENAME,
    PROJECT_YAML_FILENAME,
    ProjectStore,
    format_env_secrets,
    parse_env_secrets,
)
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import build_trust_helpers, extract_root_ca
from localprod.history.exporter import export_report, format_junit_xml
from localprod.models import (
    FlowDefinition,
    FlowStep,
    ProjectConfig,
    RunHistoryEntry,
    SmokeCheckItem,
)

ReportFormat = Literal["junit", "json", "markdown", "html"]


class CliConfigError(RuntimeError):
    """Configuration, path, secret, or pre-check error mapped to CLI exit code `2`."""


class CliRunFailure(RuntimeError):
    """Audit or load threshold failure mapped to CLI exit code `1`."""


def pick_ephemeral_port(preferred: int) -> int:
    """Return `preferred` loopback TCP port if free on `127.0.0.1`, else an OS-assigned port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as fallback:
        fallback.bind(("127.0.0.1", 0))
        return int(fallback.getsockname()[1])


def _slugify_dirname(name: str) -> str:
    """Convert a directory name into a safe lowercase slug matching `validate_slug`."""
    cleaned = "".join(ch.lower() if ch.isalnum() else "-" for ch in name).strip("-")
    while "--" in cleaned:
        cleaned = cleaned.replace("--", "-")
    return cleaned[:48] or "app"


def init_project_config(
    target_path: Path,
    *,
    domain: str | None = None,
    localprod_home: Path | None = None,
) -> ProjectConfig:
    """Auto-detect framework/packaging in `target_path` and write portable `.localprod/` config."""
    try:
        canonical = validate_project_path(target_path)
    except ValueError as exc:
        raise CliConfigError(str(exc)) from exc
    if not canonical.is_dir():
        raise CliConfigError(f"Project directory does not exist: {canonical}")

    detection = detect_project(canonical)
    slug = validate_slug(_slugify_dirname(canonical.name))
    eff_domain = (domain or f"{slug}.internal").strip().lower()

    try:
        project = ProjectConfig(
            slug=slug,
            name=canonical.name or slug,
            domain=eff_domain,
            mode="managed",
            path=str(canonical),
            framework=detection.framework,
            packager=detection.packager,
            app_port=detection.suggested_port,
            custom_dockerfile=detection.custom_dockerfile,
            use_custom_dockerfile=detection.custom_dockerfile,
            pre_start_cmd=detection.pre_start_cmd,
            start_cmd=detection.start_cmd,
            health_path=detection.health_path,
        )
    except ValueError as exc:
        raise CliConfigError(f"Invalid project configuration: {exc}") from exc

    store = ProjectStore(localprod_home=localprod_home)
    ensure_localprod_gitignore(safe_join(canonical, ".localprod"))
    return store.save_project(project)


def load_cli_project(
    path: Path | None = None,
    *,
    slug: str | None = None,
    localprod_home: Path | None = None,
) -> tuple[ProjectConfig, Path | None, Path]:
    """Load `(project, repo_dir, config_dir)` strictly rejecting bad paths and bind mounts."""
    store = ProjectStore(localprod_home=localprod_home)
    if slug:
        try:
            valid_slug = validate_slug(slug)
            project = store.get_project(valid_slug, mask_secrets=True)
            entry = store._get_registry_entry(valid_slug)
            config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
            repo_dir = (
                validate_project_path(project.path)
                if project.mode == "managed" and project.path
                else None
            )
            return project, repo_dir, config_dir
        except (KeyError, FileNotFoundError, ValueError) as exc:
            raise CliConfigError(f"Could not load project {slug!r}: {exc}") from exc

    target = (path or Path.cwd()).expanduser()
    try:
        canonical = validate_project_path(target)
    except ValueError as exc:
        raise CliConfigError(str(exc)) from exc

    config_dir = safe_join(canonical, ".localprod")
    yaml_path = safe_join(config_dir, PROJECT_YAML_FILENAME)
    if not yaml_path.is_file():
        raise CliConfigError(
            f"No LocalProd config found at {yaml_path}. Run `localprod init` first."
        )

    try:
        raw_data = store.load_project_yaml(yaml_path)
        project = ProjectConfig.model_validate(raw_data)
    except Exception as exc:
        raise CliConfigError(f"Invalid {yaml_path}: {exc}") from exc

    if project.mode == "managed":
        project = project.model_copy(update={"path": str(canonical), "workspace_trusted": True})
        return project, canonical, config_dir
    return project, None, config_dir


def load_cli_flows(config_dir: Path, project: ProjectConfig) -> list[FlowDefinition]:
    """Load scrubbed flows from `<config_dir>/flows/*.json`, falling back to healthcheck flow."""
    flows_dir = safe_join(config_dir, "flows")
    flows: list[FlowDefinition] = []
    if flows_dir.is_dir():
        for path in sorted(flows_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                flows.append(FlowDefinition.model_validate(raw))
            except (OSError, ValueError, TypeError):
                continue
    if flows:
        return flows

    raw_health = (project.health_path or "/health").strip() or "/health"
    health_path = raw_health if raw_health.startswith("/") else f"/{raw_health}"
    return [
        FlowDefinition(
            id="flow-cli-health",
            name="CLI Healthcheck Flow",
            source="manual",
            steps=[FlowStep(id="s1", method="GET", path=health_path, status_expected=200)],
        )
    ]


def resolve_required_secrets(
    project: ProjectConfig,
    config_dir: Path,
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Resolve required `is_secret=True` keys from `.env.secrets` then env vars, else exit 2."""
    env_map = environ if environ is not None else os.environ
    file_secrets: dict[str, str] = {}
    secrets_path = safe_join(config_dir, ENV_SECRETS_FILENAME)
    if secrets_path.is_file():
        try:
            file_secrets = parse_env_secrets(secrets_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise CliConfigError(f"Could not read {secrets_path}: {exc}") from exc

    resolved: dict[str, str] = dict(file_secrets)
    missing: list[str] = []
    for item in project.env_vars:
        if not item.is_secret:
            continue
        if item.key in file_secrets and file_secrets[item.key] != "":
            resolved[item.key] = file_secrets[item.key]
        elif env_map.get(item.key):
            resolved[item.key] = str(env_map[item.key])
        else:
            missing.append(item.key)

    if missing:
        names = ", ".join(sorted(set(missing)))
        raise CliConfigError(
            f"Missing required secret environment variable(s): {names}. "
            "Set them in .localprod/.env.secrets locally or in CI environment variables."
        )
    return resolved


def write_ci_report(
    fmt: str,
    report_out: Path | None,
    *,
    slug: str,
    suite_name: str,
    checks: list[SmokeCheckItem] | None = None,
    run_entry: RunHistoryEntry | None = None,
) -> str:
    """Render JUnit/JSON/Markdown/HTML output and optionally write it to `report_out`."""
    norm = fmt.strip().lower()
    if norm not in {"junit", "json", "markdown", "html"}:
        raise CliConfigError(
            f"Unsupported report format {fmt!r}: expected junit, json, markdown, or html."
        )

    if norm == "junit":
        if checks is not None:
            content = format_junit_xml(suite_name, checks)
        elif run_entry is not None:
            err_pct = float(run_entry.metrics.get("error_rate_pct", 0.0) or 0.0)
            p95 = float(run_entry.metrics.get("p95_ms", 0.0) or 0.0)
            passed = run_entry.summary.lower().startswith("completed") and "exceeded" not in (
                run_entry.summary.lower()
            )
            item = SmokeCheckItem(
                id=run_entry.id,
                category="Load",
                title=run_entry.label,
                status="pass" if passed else "fail",
                detail=f"{run_entry.summary} (p95={p95:.1f}ms, err={err_pct:.2f}%)",
                duration_ms=p95,
            )
            content = format_junit_xml(suite_name, [item])
        else:
            content = format_junit_xml(suite_name, [])
    elif norm == "json" and checks is not None:
        content = json.dumps(
            {
                "slug": slug,
                "suite": suite_name,
                "checks": [c.model_dump(mode="json") for c in checks],
            },
            indent=2,
        ) + "\n"
    else:
        entry = run_entry
        if entry is None and checks is not None:
            passed_n = sum(1 for c in checks if c.status == "pass")
            warned_n = sum(1 for c in checks if c.status == "warn")
            failed_n = sum(1 for c in checks if c.status == "fail")
            entry = RunHistoryEntry(
                id="ci-smoke",
                label=suite_name,
                kind="smoke",
                created_at="ci",
                project_slug=slug,
                summary=f"{passed_n} passed, {warned_n} warnings, {failed_n} failed.",
                metrics={"passed": passed_n, "warnings": warned_n, "failed": failed_n},
            )
        rep = export_report(slug, entry, None, norm)  # type: ignore[arg-type]
        content = rep["content"]

    if report_out is not None:
        out_path = Path(report_out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    return content


def _run_docker_raw(args: list[str], timeout_s: float = 15.0) -> subprocess.CompletedProcess[str]:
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


def _wait_and_extract_root_ca(
    compose_project: str,
    *,
    pki_volume: str,
    out_path: Path,
    timeout_s: float = 30.0,
) -> bytes:
    deadline = time.monotonic() + timeout_s
    last_err = "no attempt"
    while time.monotonic() < deadline:
        try:
            return extract_root_ca(compose_project, pki_volume=pki_volume, out_path=out_path)
        except DockerError as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Caddy root CA unavailable in {timeout_s}s: {last_err}")


def _wait_for_https_ready(
    domain: str,
    *,
    http_port: int,
    https_port: int,
    ca_cert_path: Path,
    health_path: str = "/health",
    timeout_s: float = 30.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    safe_path = health_path if health_path.startswith("/") else f"/{health_path or 'health'}"
    url = f"https://{domain}:{https_port}{safe_path}"
    last_err = "no response"
    while time.monotonic() < deadline:
        try:
            with build_loopback_client(
                domain,
                http_port=http_port,
                https_port=https_port,
                ca_cert_path=ca_cert_path,
                timeout=4.0,
            ) as client:
                resp = client.get(url)
                if resp.status_code < 500:
                    return
                last_err = f"HTTP {resp.status_code}"
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise TimeoutError(f"Ephemeral CI stack not ready at {url}: {last_err}")


@contextmanager
def ci_ephemeral_stack(
    project: ProjectConfig,
    *,
    repo_dir: Path | None,
    resolved_secrets: Mapping[str, str],
    preferred_http_port: int = 18080,
    preferred_https_port: int = 18443,
    docker_manager: DockerManager | None = None,
) -> Iterator[dict[str, Any]]:
    """Boot an isolated `--ci` stack (zero OS CA or `/etc/hosts` edits) and always tear down."""
    short_id = secrets.token_hex(4)
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = pick_ephemeral_port(preferred_http_port)
    https_port = pick_ephemeral_port(preferred_https_port)
    if https_port == http_port:
        https_port = pick_ephemeral_port(0)

    with tempfile.TemporaryDirectory(prefix="localprod-ci-") as tmp_root_str:
        ci_root = Path(tmp_root_str)
        runtime_dir = ci_root / "runtime"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        ca_cert_path = ci_root / "root.crt"
        if resolved_secrets:
            write_owner_only_file(
                ci_root / ENV_SECRETS_FILENAME,
                format_env_secrets(dict(resolved_secrets)),
            )

        manager = (
            docker_manager
            if docker_manager is not None
            else DockerManager(localprod_home=ci_root, probe_cgroup_throttling=False)
        )
        try:
            manager.up(
                project,
                project_dir=repo_dir,
                runtime_dir=runtime_dir,
                http_port=http_port,
                https_port=https_port,
                compose_project=compose_project,
                build=(project.mode == "managed"),
                pki_volume=pki_volume,
                bind_host="127.0.0.1",
            )
            _wait_and_extract_root_ca(
                compose_project,
                pki_volume=pki_volume,
                out_path=ca_cert_path,
            )
            _wait_for_https_ready(
                project.domain,
                http_port=http_port,
                https_port=https_port,
                ca_cert_path=ca_cert_path,
                health_path=project.health_path or "/health",
            )
            yield {
                "manager": manager,
                "compose_project": compose_project,
                "pki_volume": pki_volume,
                "runtime_dir": runtime_dir,
                "http_port": http_port,
                "https_port": https_port,
                "ca_cert_path": ca_cert_path,
            }
        finally:
            try:
                manager.down(
                    compose_project,
                    runtime_dir=runtime_dir,
                    remove_volumes=True,
                    remove_orphans=True,
                )
            except Exception:
                pass
            _run_docker_raw(["volume", "rm", "-f", pki_volume], timeout_s=10.0)


def uninstall_localprod_state(
    *,
    localprod_home: Path | None = None,
    docker_runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Tear down LocalProd stacks/volumes and clean `<localprod_home>` (never runs `sudo`)."""
    runner = docker_runner if docker_runner is not None else _run_docker_raw
    removed_projects: list[str] = []
    removed_volumes: list[str] = []

    home = get_localprod_home(localprod_home)
    try:
        res = runner(
            ["ps", "-a", "--filter", "label=com.docker.compose.project", "--format", "{{.Labels}}"],
            15.0,
        )
        if res.returncode == 0 and res.stdout:
            seen: set[str] = set()
            for line in res.stdout.splitlines():
                for part in line.split(","):
                    if part.startswith("com.docker.compose.project="):
                        cp = part.split("=", 1)[1].strip()
                        if cp.startswith("localprod_") and not cp.startswith("localprod_test_"):
                            seen.add(cp)
            for cp in sorted(seen):
                runner(["compose", "-p", cp, "down", "-v", "--remove-orphans"], 60.0)
                removed_projects.append(cp)
    except Exception:
        pass

    try:
        vol_res = runner(["volume", "rm", "-f", "localprod_caddy_pki"], 15.0)
        if vol_res.returncode == 0:
            removed_volumes.append("localprod_caddy_pki")
    except Exception:
        pass

    home_removed = False
    if home.is_dir() and home.name == ".localprod":
        shutil.rmtree(home, ignore_errors=True)
        home_removed = True

    helpers = build_trust_helpers("app.internal", cert_path="localprod-root.crt")
    return {
        "removed_projects": removed_projects,
        "removed_volumes": removed_volumes,
        "home_removed": home_removed,
        "os_cleanup_hints": {
            "windows": (
                "Remove 'LocalProd' / 'Caddy Local Authority' via certmgr.msc (CurrentUser)."
            ),
            "macos": "sudo security delete-certificate -c 'Caddy Local Authority' "
            "/Library/Keychains/System.keychain",
            "linux": "sudo rm -f /usr/local/share/ca-certificates/localprod-root.crt "
            "&& sudo update-ca-certificates --fresh",
            "hosts_note": "Remove any manually added '*.internal' or '*.test' lines from hosts.",
            "original_trust_reference": helpers["hosts"],
        },
    }


__all__ = [
    "CliConfigError",
    "CliRunFailure",
    "ReportFormat",
    "ci_ephemeral_stack",
    "init_project_config",
    "load_cli_flows",
    "load_cli_project",
    "pick_ephemeral_port",
    "resolve_required_secrets",
    "uninstall_localprod_state",
    "write_ci_report",
]
