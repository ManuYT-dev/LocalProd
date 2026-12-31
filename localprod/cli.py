"""Typer headless CLI and Mission Control UI launcher for LocalProd."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Annotated, Literal

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from localprod import __version__
from localprod.api.app import create_app
from localprod.api.routes.load import _build_container_telemetry_fn
from localprod.audit.security import run_security_audit
from localprod.audit.smoke import run_smoke_test, summarize_smoke_checks
from localprod.cli_runner import (
    CliConfigError,
    CliRunFailure,
    ci_ephemeral_stack,
    init_project_config,
    load_cli_flows,
    load_cli_project,
    resolve_required_secrets,
    uninstall_localprod_state,
    write_ci_report,
)
from localprod.config.paths import safe_join
from localprod.config.store import ENV_SECRETS_FILENAME, parse_env_secrets
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import build_trust_helpers, extract_root_ca
from localprod.load.manager import LoadTestManager
from localprod.models import LoadTestConfig, PersonaConfig, RunHistoryEntry, SmokeCheckItem
from localprod.profiler.manager import ProfilerError, ProfilerManager
from localprod.support.bundle import build_support_bundle

app = typer.Typer(
    name="localprod",
    help="Lightweight local production parity tester for web frameworks.",
    no_args_is_help=True,
)


def _make_console() -> Console:
    """Build a Rich Console respecting `NO_COLOR=1` and non-TTY piping cleanly."""
    no_color = bool(os.environ.get("NO_COLOR", "").strip())
    return Console(no_color=no_color, highlight=not no_color)


def _render_checks_table(console: Console, checks: list[SmokeCheckItem], title: str) -> None:
    """Render Stage 1 smoke/security check verdicts as a compact Mission Control table."""
    table = Table(title=title, show_lines=False)
    table.add_column("Status", width=6)
    table.add_column("Category", style="cyan")
    table.add_column("Check")
    table.add_column("Duration", justify="right")
    table.add_column("Detail")
    color_map = {"pass": "green", "warn": "yellow", "fail": "red", "pending": "dim"}
    for item in checks:
        color = color_map.get(item.status, "white")
        table.add_row(
            f"[{color}]{item.status.upper()}[/{color}]",
            item.category,
            item.title,
            f"{item.duration_ms:.1f}ms",
            item.detail[:90],
        )
    console.print(table)


@app.callback()
def main() -> None:
    """LocalProd command-line interface."""


@app.command()
def ui(
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help="Loopback host interface to bind (default: 127.0.0.1).",
    ),
    port: int = typer.Option(
        8787,
        "--port",
        min=1,
        max=65535,
        help="TCP port for the Mission Control Web UI.",
    ),
) -> None:
    """Launch the LocalProd Mission Control Web UI on loopback."""
    console = _make_console()
    if host not in {"127.0.0.1", "localhost"}:
        console.print(
            f"[bold red]Refusing non-loopback bind host '{host}'.[/bold red] "
            "Use 127.0.0.1 or localhost."
        )
        raise typer.Exit(code=2)

    url = f"http://{host}:{port}"
    console.print(
        Panel.fit(
            f"[bold cyan]LocalProd v{__version__}[/bold cyan]\n"
            f"Mission Control UI: [bold green]{url}[/bold green]\n"
            "[dim]Offline-first · Loopback-only · Press Ctrl+C to stop[/dim]",
            border_style="cyan",
        )
    )
    fastapi_app = create_app(host=host, port=port, persist_token=True)
    uvicorn.run(fastapi_app, host=host, port=port)


@app.command()
def init(
    path: Annotated[Path | None, typer.Argument(help="Target repository directory.")] = None,
    domain: str | None = typer.Option(None, "--domain", help="Private .internal/.test domain."),
) -> None:
    """Auto-detect framework/packaging and create canonical `.localprod/project.yaml`."""
    console = _make_console()
    try:
        project = init_project_config(path or Path.cwd(), domain=domain)
    except CliConfigError as exc:
        console.print(f"[bold red]Config error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        Panel.fit(
            f"[bold green]Initialized {project.slug}[/bold green]\n"
            f"Domain: [cyan]{project.domain}[/cyan] · Framework: {project.framework} "
            f"· Packager: {project.packager}\n"
            f"Config: [dim]{project.path}/.localprod/project.yaml[/dim]",
            border_style="green",
        )
    )


@app.command("trust-cert")
def trust_cert(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    out: Annotated[
        Path, typer.Option("--out", help="Output CA cert path.")
    ] = Path("localprod-root.crt"),
    export: bool = typer.Option(False, "--export", help="Extract root.crt from Caddy PKI volume."),
) -> None:
    """Print OS Root CA trust & hosts setup snippets (optionally exporting `root.crt`)."""
    console = _make_console()
    try:
        project, _, _ = load_cli_project(path, slug=slug)
        if export:
            manager = DockerManager()
            cp = manager.compose_project_name(project.slug)
            extract_root_ca(cp, out_path=out)
            console.print(f"[green]Exported local CA certificate to {out}[/green]")
    except (CliConfigError, DockerError, ValueError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    helpers = build_trust_helpers(project.domain, cert_path=str(out))
    for label, cmd in (
        ("Windows", helpers["windows"]),
        ("macOS", helpers["macos"]),
        ("Linux", helpers["linux"]),
        ("hosts", helpers["hosts"]),
    ):
        console.print(f"[bold cyan]{label}:[/bold cyan] {cmd}")


@app.command()
def up(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    http_port: int = typer.Option(80, "--http-port", min=1, max=65535),
    https_port: int = typer.Option(443, "--https-port", min=1, max=65535),
    build: bool = typer.Option(True, "--build/--no-build"),
) -> None:
    """Start the local production parity stack for a project."""
    console = _make_console()
    try:
        project, repo_dir, _ = load_cli_project(path, slug=slug)
        manager = DockerManager()
        services = manager.up(
            project,
            project_dir=repo_dir,
            http_port=http_port,
            https_port=https_port,
            build=build,
        )
    except (CliConfigError, DockerError, ValueError) as exc:
        console.print(f"[bold red]Failed to start stack:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        f"[bold green]Started {project.slug}[/bold green] "
        f"({len(services)} services) at [cyan]{project.domain}[/cyan]"
    )


@app.command()
def down(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    volumes: bool = typer.Option(False, "--volumes", "-v", help="Remove named volumes."),
) -> None:
    """Stop and tear down a project's Docker Compose stack."""
    console = _make_console()
    try:
        project, _, _ = load_cli_project(path, slug=slug)
        manager = DockerManager()
        cp = manager.compose_project_name(project.slug)
        manager.down(cp, remove_volumes=volumes, remove_orphans=True)
    except (CliConfigError, DockerError, ValueError) as exc:
        console.print(f"[bold red]Failed to stop stack:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(f"[yellow]Stopped stack {project.slug}[/yellow]")


@app.command()
def check(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    ci: bool = typer.Option(False, "--ci", help="Zero-mutation ephemeral CI mode."),
    security: bool = typer.Option(False, "--security", help="Include expanded security audit."),
    http_port: int = typer.Option(80, "--http-port", min=1, max=65535),
    https_port: int = typer.Option(443, "--https-port", min=1, max=65535),
    report: str | None = typer.Option(None, "--report", help="junit|json|markdown|html"),
    report_out: Annotated[
        Path | None, typer.Option("--report-out", help="Write report to file.")
    ] = None,
) -> None:
    """Run Stage 1 smoke test (and optional security audit) headless."""
    console = _make_console()
    try:
        project, repo_dir, config_dir = load_cli_project(path, slug=slug)
        resolved_secrets = resolve_required_secrets(project, config_dir)

        if ci:
            with ci_ephemeral_stack(
                project,
                repo_dir=repo_dir,
                resolved_secrets=resolved_secrets,
            ) as ctx:
                checks = run_smoke_test(
                    project,
                    http_port=ctx["http_port"],
                    https_port=ctx["https_port"],
                    ca_cert_path=ctx["ca_cert_path"],
                )
                if security:
                    checks.extend(
                        run_security_audit(
                            project,
                            http_port=ctx["http_port"],
                            https_port=ctx["https_port"],
                            ca_cert_path=ctx["ca_cert_path"],
                            compose_project=ctx["compose_project"],
                        )
                    )
        else:
            checks = run_smoke_test(project, http_port=http_port, https_port=https_port)
            if security:
                checks.extend(
                    run_security_audit(project, http_port=http_port, https_port=https_port)
                )

        summary = summarize_smoke_checks(checks)
        _render_checks_table(console, checks, f"LocalProd Check — {project.slug}")
        if report:
            out_text = write_ci_report(
                report,
                report_out,
                slug=project.slug,
                suite_name=f"localprod-check-{project.slug}",
                checks=checks,
            )
            if report_out is None:
                console.print(out_text)
        if summary["failed"] > 0:
            raise CliRunFailure(f"{summary['failed']} check(s) failed.")
    except CliConfigError as exc:
        console.print(f"[bold red]Config/Secret error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc
    except CliRunFailure as exc:
        console.print(f"[bold red]Check failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (DockerError, TimeoutError, ValueError) as exc:
        console.print(f"[bold red]Pre-check/Docker error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc


def _run_load_command(
    *,
    mode: Literal["mix", "breakpoint"],
    path: Path | None,
    slug: str | None,
    ci: bool,
    duration: int,
    vus: int,
    step_users: int,
    step_interval: int,
    p95_max: float,
    error_max: float,
    max_rss_slope: float | None,
    soak_warmup: float,
    https_port: int,
    report: str | None,
    report_out: Path | None,
) -> None:
    console = _make_console()
    try:
        project, repo_dir, config_dir = load_cli_project(path, slug=slug)
        resolved_secrets = resolve_required_secrets(project, config_dir)
        flows = load_cli_flows(config_dir, project)
        load_cfg = LoadTestConfig(
            mode=mode,
            ramp_up_s=0,
            duration_s=duration,
            step_users=step_users,
            step_interval_s=step_interval,
            p95_threshold_ms=p95_max,
            error_rate_threshold_pct=error_max,
            soak_warmup_s=soak_warmup,
            personas=[
                PersonaConfig(
                    id="cli-default",
                    name="CLI Virtual Users",
                    flow_id=flows[0].id,
                    virtual_users=vus,
                    think_time_s=0.05,
                )
            ],
        )
        load_manager = LoadTestManager()
        load_manager.prewarm()
        try:
            if ci:
                with ci_ephemeral_stack(
                    project,
                    repo_dir=repo_dir,
                    resolved_secrets=resolved_secrets,
                ) as ctx:
                    ci_docker_manager = ctx.get("manager")
                    if ci_docker_manager is None:
                        ci_docker_manager = DockerManager(probe_cgroup_throttling=False)
                    telemetry_fn = _build_container_telemetry_fn(
                        ci_docker_manager,
                        project,
                        ctx["compose_project"],
                    )
                    load_manager.start(
                        project.slug,
                        project,
                        load_cfg,
                        flows,
                        https_port=ctx["https_port"],
                        ca_cert_path=ctx["ca_cert_path"],
                        secret_values=list(resolved_secrets.values()),
                        secret_keys=list(resolved_secrets.keys()),
                        telemetry_fn=telemetry_fn,
                        snapshot_interval_s=0.5,
                    )
                    snap = load_manager.wait_for_completion(
                        project.slug, timeout_s=max(240.0, float(duration) + 240.0)
                    )
                    result = load_manager.get_last_result(project.slug) or {}
            else:
                docker_manager = DockerManager(probe_cgroup_throttling=False)
                compose_project = docker_manager.resolve_compose_project(project.slug)
                telemetry_fn = _build_container_telemetry_fn(
                    docker_manager,
                    project,
                    compose_project,
                )
                load_manager.start(
                    project.slug,
                    project,
                    load_cfg,
                    flows,
                    https_port=https_port,
                    secret_values=list(resolved_secrets.values()),
                    secret_keys=list(resolved_secrets.keys()),
                    telemetry_fn=telemetry_fn,
                    snapshot_interval_s=0.5,
                )
                snap = load_manager.wait_for_completion(
                    project.slug, timeout_s=max(240.0, float(duration) + 240.0)
                )
                result = load_manager.get_last_result(project.slug) or {}
        finally:
            load_manager.shutdown()

        rss_suffix = ""
        if snap.rss_slope_mb_per_min != 0.0 or snap.memory_leak_suspected:
            eta_part = (
                f" eta_oom={snap.rss_eta_oom_s:.0f}s"
                if snap.rss_eta_oom_s is not None
                else ""
            )
            rss_suffix = (
                f" rss_slope={snap.rss_slope_mb_per_min:+.2f}MB/min"
                f" R2={snap.rss_r_squared:.2f}{eta_part}"
            )
        console.print(
            f"[cyan]{mode.title()} result:[/cyan] RPS={snap.rps:.2f} "
            f"p50={snap.p50_ms:.1f}ms p95={snap.p95_ms:.1f}ms p99={snap.p99_ms:.1f}ms "
            f"err={snap.error_rate_pct:.2f}% VUs={snap.active_vus}{rss_suffix}"
        )
        rss_breached = (
            max_rss_slope is not None and snap.rss_slope_mb_per_min > max_rss_slope
        )
        breached = (
            snap.p95_ms > p95_max
            or snap.error_rate_pct > error_max
            or bool(result.get("breakpoint_tripped", False))
            or rss_breached
        )
        summary = f"{snap.state}: {snap.rps:.1f} RPS, p95 {snap.p95_ms:.1f} ms"
        if breached and result.get("breakpoint_reason"):
            summary = f"{summary} ({result['breakpoint_reason']})"
        elif rss_breached and max_rss_slope is not None:
            summary = (
                f"{summary} (rss_slope {snap.rss_slope_mb_per_min:.2f}MB/min "
                f"exceeded {max_rss_slope:.2f}MB/min)"
            )

        if report:
            entry = RunHistoryEntry(
                id=f"cli-{mode}",
                label=f"CLI {mode.title()} ({project.slug})",
                kind="load",
                created_at="ci",
                project_slug=project.slug,
                summary=summary,
                metrics={
                    "rps": snap.rps,
                    "p50_ms": snap.p50_ms,
                    "p95_ms": snap.p95_ms,
                    "p99_ms": snap.p99_ms,
                    "error_rate_pct": snap.error_rate_pct,
                    "active_vus": snap.active_vus,
                    "rss_slope_mb_per_min": snap.rss_slope_mb_per_min,
                    "rss_r_squared": snap.rss_r_squared,
                },
            )
            out_text = write_ci_report(
                report,
                report_out,
                slug=project.slug,
                suite_name=f"localprod-{mode}-{project.slug}",
                run_entry=entry,
            )
            if report_out is None:
                console.print(out_text)

        if breached:
            rss_detail = (
                f", rss_slope={snap.rss_slope_mb_per_min:.2f}MB/min/{max_rss_slope:.2f}MB/min"
                if rss_breached and max_rss_slope is not None
                else ""
            )
            raise CliRunFailure(
                f"Threshold breached (p95={snap.p95_ms:.1f}ms/{p95_max:.1f}ms, "
                f"err={snap.error_rate_pct:.2f}%/{error_max:.2f}%{rss_detail})"
            )
    except CliConfigError as exc:
        console.print(f"[bold red]Config/Secret error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc
    except CliRunFailure as exc:
        console.print(f"[bold red]Load threshold failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (DockerError, TimeoutError, ValueError) as exc:
        console.print(f"[bold red]Pre-check/Docker error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc


@app.command()
def load(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    ci: bool = typer.Option(False, "--ci", help="Zero-mutation ephemeral CI mode."),
    duration: int = typer.Option(10, "--duration", min=1),
    vus: int = typer.Option(5, "--vus", min=1),
    p95_max: float = typer.Option(500.0, "--p95-max", min=0.001),
    error_max: float = typer.Option(2.0, "--error-max", min=0.0, max=100.0),
    max_rss_slope: float | None = typer.Option(
        None,
        "--max-rss-slope",
        min=0.0,
        help="Fail if post-warmup RSS leak slope exceeds MB/min.",
    ),
    soak_warmup: float = typer.Option(
        5.0,
        "--soak-warmup",
        min=0.0,
        help="Seconds excluded before RSS regression.",
    ),
    https_port: int = typer.Option(443, "--https-port", min=1, max=65535),
    report: str | None = typer.Option(None, "--report", help="junit|json|markdown|html"),
    report_out: Annotated[
        Path | None, typer.Option("--report-out", help="Write report to file.")
    ] = None,
) -> None:
    """Run a Stage 2 Traffic Mix load test headless."""
    _run_load_command(
        mode="mix",
        path=path,
        slug=slug,
        ci=ci,
        duration=duration,
        vus=vus,
        step_users=5,
        step_interval=5,
        p95_max=p95_max,
        error_max=error_max,
        max_rss_slope=max_rss_slope,
        soak_warmup=soak_warmup,
        https_port=https_port,
        report=report,
        report_out=report_out,
    )


@app.command()
def breakpoint(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    ci: bool = typer.Option(False, "--ci", help="Zero-mutation ephemeral CI mode."),
    duration: int = typer.Option(20, "--duration", min=1),
    vus: int = typer.Option(2, "--vus", min=1),
    step_users: int = typer.Option(5, "--step-users", min=1),
    step_interval: int = typer.Option(5, "--step-interval", min=1),
    p95_max: float = typer.Option(500.0, "--p95-max", min=0.001),
    error_max: float = typer.Option(2.0, "--error-max", min=0.0, max=100.0),
    max_rss_slope: float | None = typer.Option(
        None,
        "--max-rss-slope",
        min=0.0,
        help="Fail if post-warmup RSS leak slope exceeds MB/min.",
    ),
    soak_warmup: float = typer.Option(
        5.0,
        "--soak-warmup",
        min=0.0,
        help="Seconds excluded before RSS regression.",
    ),
    https_port: int = typer.Option(443, "--https-port", min=1, max=65535),
    report: str | None = typer.Option(None, "--report", help="junit|json|markdown|html"),
    report_out: Annotated[
        Path | None, typer.Option("--report-out", help="Write report to file.")
    ] = None,
) -> None:
    """Run a Stage 2 'Find My Limit' auto-breakpoint stress test headless."""
    _run_load_command(
        mode="breakpoint",
        path=path,
        slug=slug,
        ci=ci,
        duration=duration,
        vus=vus,
        step_users=step_users,
        step_interval=step_interval,
        p95_max=p95_max,
        error_max=error_max,
        max_rss_slope=max_rss_slope,
        soak_warmup=soak_warmup,
        https_port=https_port,
        report=report,
        report_out=report_out,
    )


@app.command()
def profile(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    tool: str = typer.Option(
        "py-spy",
        "--tool",
        help="py-spy, memray, pprof-cpu, pprof-heap, node-cpu, or node-heap",
    ),
    duration: int = typer.Option(15, "--duration", min=1, max=120),
) -> None:
    """Capture a Python, Go (`pprof`), or Node.js V8 CPU/heap profile."""
    console = _make_console()
    tool_map: dict[
        str,
        Literal["py-spy", "memray", "pprof-cpu", "pprof-heap", "node-cpu", "node-heap"],
    ] = {
        "py-spy": "py-spy",
        "memray": "memray",
        "pprof-cpu": "pprof-cpu",
        "pprof-heap": "pprof-heap",
        "node-cpu": "node-cpu",
        "node-heap": "node-heap",
    }
    selected_tool = tool_map.get(tool.strip().lower())
    if selected_tool is None:
        console.print(
            "[bold red]Unsupported profiler tool.[/bold red] "
            "Use py-spy, memray, pprof-cpu, pprof-heap, node-cpu, or node-heap."
        )
        raise typer.Exit(code=2)
    try:
        project, _, _ = load_cli_project(path, slug=slug)
        manager = DockerManager()
        profiler = ProfilerManager()
        res = profiler.capture(
            manager,
            project,
            tool=selected_tool,
            duration_s=duration,
        )
    except (CliConfigError, ProfilerError, DockerError, ValueError) as exc:
        console.print(f"[bold red]Profile error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        f"[green]Captured {res.tool} profile {res.id}[/green] "
        f"({res.total_samples} samples, {len(res.hotspots)} hotspot(s))"
    )


@app.command("support-bundle")
def support_bundle(
    path: Annotated[
        Path | None, typer.Option("--path", help="Target repository directory.")
    ] = None,
    slug: str | None = typer.Option(None, "--slug", help="Registered project slug."),
    out: Annotated[
        Path, typer.Option("--out", help="Output .zip support bundle path.")
    ] = Path("localprod-support-bundle.zip"),
) -> None:
    """Export a pre-scrubbed debug `.zip` support bundle without secrets or host paths."""
    console = _make_console()
    try:
        project, _, config_dir = load_cli_project(path, slug=slug)
        secret_map: dict[str, str] = {}
        secrets_path = safe_join(config_dir, ENV_SECRETS_FILENAME)
        if secrets_path.is_file():
            try:
                secret_map.update(parse_env_secrets(secrets_path.read_text(encoding="utf-8")))
            except OSError:
                pass
        for item in project.env_vars:
            if item.is_secret and item.key not in secret_map:
                env_val = os.environ.get(item.key, "")
                if env_val:
                    secret_map[item.key] = env_val

        stage1_audit: dict[str, object] | None = None
        stage2_load_summary: dict[str, object] | None = None
        hist_dir = safe_join(config_dir, "history")
        if hist_dir.is_dir():
            hist_entries: list[tuple[str, float, dict[str, object]]] = []
            for hist_file in hist_dir.glob("*.json"):
                try:
                    raw = json.loads(hist_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        hist_entries.append(
                            (
                                str(raw.get("created_at", "")),
                                hist_file.stat().st_mtime,
                                raw,
                            )
                        )
                except (OSError, ValueError):
                    continue
            hist_entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
            for _, _, raw in hist_entries:
                if stage1_audit is None and raw.get("kind") == "smoke":
                    stage1_audit = raw
                elif stage2_load_summary is None and raw.get("kind") == "load":
                    stage2_load_summary = raw

        docker_manager: DockerManager | None = None
        try:
            docker_manager = DockerManager()
        except Exception:
            docker_manager = None

        bundle = build_support_bundle(
            project,
            secret_values=list(secret_map.values()),
            secret_keys=list(secret_map.keys()),
            config_dir=config_dir,
            docker_manager=docker_manager,
            stage1_audit=stage1_audit,
            stage2_load_summary=stage2_load_summary,
        )

        out_path = out.expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_fd, tmp_name = tempfile.mkstemp(
            prefix=".localprod-bundle-",
            suffix=".tmp",
            dir=str(out_path.parent),
        )
        try:
            with os.fdopen(tmp_fd, "wb") as handle:
                handle.write(bundle.zip_bytes)
                handle.flush()
            os.replace(tmp_name, out_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except (CliConfigError, ValueError, OSError) as exc:
        console.print(f"[bold red]Support bundle error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    total_redactions = sum(bundle.redaction_counts.values())
    console.print(
        Panel.fit(
            f"[bold green]Exported support bundle[/bold green]\n"
            f"Path: [cyan]{out_path}[/cyan]\n"
            f"Entries: {len(bundle.entries)} · Size: {len(bundle.zip_bytes)} bytes "
            f"· Redactions: {total_redactions}",
            border_style="green",
        )
    )


@app.command()
def uninstall(
    yes: bool = typer.Option(False, "--yes", help="Confirm LocalProd teardown without prompt."),
) -> None:
    """Remove LocalProd Docker stacks/volumes and print OS CA & hosts cleanup commands."""
    console = _make_console()
    if not yes:
        console.print(
            "[bold yellow]Refusing destructive teardown without --yes confirmation.[/bold yellow]"
        )
        raise typer.Exit(code=2)

    result = uninstall_localprod_state()
    console.print(
        Panel.fit(
            f"Removed stacks: {', '.join(result['removed_projects']) or 'none'}\n"
            f"Removed volumes: {', '.join(result['removed_volumes']) or 'none'}\n"
            f"Home cleaned: {result['home_removed']}\n\n"
            "[bold cyan]Manual OS CA Cleanup (no sudo executed):[/bold cyan]\n"
            f"Windows: {result['os_cleanup_hints']['windows']}\n"
            f"macOS:   {result['os_cleanup_hints']['macos']}\n"
            f"Linux:   {result['os_cleanup_hints']['linux']}\n"
            f"Hosts:   {result['os_cleanup_hints']['hosts_note']}",
            border_style="yellow",
        )
    )
