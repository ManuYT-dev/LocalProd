"""Orchestrator for Python spark-style `py-spy` sidecar and `memray` override captures."""

from __future__ import annotations

import secrets
import tempfile
import threading
from pathlib import Path
from typing import Any, Literal

from localprod.config.paths import safe_join
from localprod.docker.client import DockerError, DockerManager
from localprod.models import ProfileResult, ProjectConfig
from localprod.profiler.memray_runner import (
    parse_memray_stats_json,
    write_memray_override,
)
from localprod.profiler.pyspy import (
    PYSPY_SERVICE_NAME,
    PYSPY_VOLUME_NAME,
    build_find_python_pid_script,
    build_pyspy_record_cmd,
    parse_speedscope_json,
    render_flamegraph_svg,
    validate_profile_id,
    write_pyspy_override,
)

SUPPORTED_PYTHON_FRAMEWORKS: frozenset[str] = frozenset(
    {"wagtail", "django", "flask", "fastapi", "python", "generic", "unknown"}
)


class ProfilerError(RuntimeError):
    """Base error raised when CPU or memory profiling fails."""


class ProfilerUnsupportedRuntimeError(ProfilerError):
    """Raised when profiling is requested for Attach Mode or non-Python runtimes."""


class ProfilerManager:
    """Runs opt-in `py-spy` and `memray` profiles and caches latest results per project slug."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._latest: dict[str, ProfileResult] = {}
        self._artifacts: dict[str, dict[str, Any]] = {}

    def _validate_target(self, project: ProjectConfig) -> None:
        """Reject Attach Mode and non-Python runtimes with explicit TODO messaging."""
        if project.mode == "attach":
            raise ProfilerUnsupportedRuntimeError(
                "Container profiling requires Managed Mode (Attach Mode targets external host "
                "processes without shared PID namespaces)."
            )
        fw = (project.framework or "").strip().lower()
        if fw in {"node", "express", "nextjs", "go", "golang", "rust", "java", "ruby"} or (
            fw and fw not in SUPPORTED_PYTHON_FRAMEWORKS
        ):
            raise ProfilerUnsupportedRuntimeError(
                f"Framework {project.framework!r} is not yet supported by LocalProd's Python "
                "profiler. TODO: Go pprof and Node --cpu-prof profilers are not yet implemented."
            )

    def get_latest(self, slug: str) -> ProfileResult | None:
        """Return the latest cached `ProfileResult` for `slug`, or `None`."""
        with self._lock:
            result = self._latest.get(slug)
            return result.model_copy(deep=True) if result is not None else None

    def get_latest_artifacts(self, slug: str) -> dict[str, Any] | None:
        """Return raw artifact payloads (Speedscope JSON / SVG) for the latest profile run."""
        with self._lock:
            art = self._artifacts.get(slug)
            return dict(art) if art is not None else None

    def _store_result(
        self,
        slug: str,
        result: ProfileResult,
        *,
        speedscope_json: str = "",
    ) -> ProfileResult:
        with self._lock:
            self._latest[slug] = result
            self._artifacts[slug] = {
                "profile_id": result.id,
                "tool": result.tool,
                "flamegraph_svg": result.flamegraph_svg,
                "speedscope_json": speedscope_json,
            }
        return result.model_copy(deep=True)

    def capture_pyspy(
        self,
        docker_manager: DockerManager,
        project: ProjectConfig,
        *,
        duration_s: int = 15,
        rate_hz: int = 100,
        include_idle: bool = False,
        compose_project: str | None = None,
        runtime_dir: Path | None = None,
        profile_id: str | None = None,
    ) -> ProfileResult:
        """Launch opt-in `py-spy` sidecar (`SYS_PTRACE`), capture Speedscope JSON, and parse SVG."""
        self._validate_target(project)
        dur = max(1, min(120, int(duration_s)))
        prof_id = validate_profile_id(profile_id or f"prof-{secrets.token_hex(4)}")
        cp_name = compose_project or docker_manager.resolve_compose_project(project.slug)
        _, resolved_runtime = docker_manager.resolve_runtime_dir(project, runtime_dir=runtime_dir)
        base_compose = safe_join(resolved_runtime, "docker-compose.yml")
        if not base_compose.is_file():
            raise ProfilerError(
                f"Base Compose file not found at {base_compose}; start the stack first."
            )

        written = write_pyspy_override(
            resolved_runtime,
            volume_name=PYSPY_VOLUME_NAME,
        )
        override_path = written["override"]
        compose_cmd = docker_manager.resolve_compose_cmd()
        output_in_container = f"/profiles/{prof_id}.speedscope.json"
        speedscope_raw = ""
        pyspy_cid: str | None = None

        try:
            docker_manager._run(
                [
                    *compose_cmd,
                    "-p",
                    cp_name,
                    "-f",
                    str(base_compose),
                    "-f",
                    str(override_path),
                    "up",
                    "-d",
                    "--build",
                    "--no-deps",
                    PYSPY_SERVICE_NAME,
                ],
                timeout_s=180.0,
            )
            pyspy_cid = docker_manager.find_running_container_id(
                project.slug,
                PYSPY_SERVICE_NAME,
                compose_project=cp_name,
            )

            pid_res = docker_manager._run(
                ["docker", "exec", pyspy_cid, "python3", "-c", build_find_python_pid_script()],
                timeout_s=10.0,
            )
            pid_line = (pid_res.stdout or "").strip().splitlines()
            if not pid_line or not pid_line[-1].strip().isdigit():
                raise ProfilerError(
                    "Could not locate target Python PID inside shared app namespace."
                )
            target_pid = int(pid_line[-1].strip())

            record_cmd = build_pyspy_record_cmd(
                target_pid=target_pid,
                duration_s=dur,
                output_path=output_in_container,
                rate_hz=rate_hz,
                subprocesses=True,
                include_idle=include_idle,
            )
            docker_manager._run(
                ["docker", "exec", pyspy_cid, *record_cmd],
                timeout_s=float(dur) + 30.0,
            )

            with tempfile.TemporaryDirectory(prefix="localprod-pyspy-") as tmp_dir:
                local_out = Path(tmp_dir) / f"{prof_id}.speedscope.json"
                docker_manager._run(
                    ["docker", "cp", f"{pyspy_cid}:{output_in_container}", str(local_out)],
                    timeout_s=20.0,
                )
                speedscope_raw = local_out.read_text(encoding="utf-8", errors="replace")
        except DockerError as exc:
            raise ProfilerError(f"py-spy capture failed: {exc}") from exc
        finally:
            if pyspy_cid is not None:
                docker_manager._try_run(["docker", "rm", "-f", pyspy_cid], timeout_s=15.0)

        total_samples, hotspots = parse_speedscope_json(speedscope_raw)
        svg = render_flamegraph_svg(hotspots, tool="py-spy", total_samples=total_samples)
        result = ProfileResult(
            id=prof_id,
            tool="py-spy",
            duration_s=dur,
            total_samples=total_samples,
            status="completed",
            hotspots=hotspots,
            flamegraph_svg=svg,
        )
        return self._store_result(project.slug, result, speedscope_json=speedscope_raw)

    def capture_memray(
        self,
        docker_manager: DockerManager,
        project: ProjectConfig,
        *,
        duration_s: int = 15,
        compose_project: str | None = None,
        runtime_dir: Path | None = None,
        profile_id: str | None = None,
        app_cmd_override: str | None = None,
    ) -> ProfileResult:
        """Capture allocation hotspots via opt-in `memray run` Compose override and restore app."""
        import time

        self._validate_target(project)
        dur = max(1, min(120, int(duration_s)))
        prof_id = validate_profile_id(profile_id or f"mem-{secrets.token_hex(4)}")
        cp_name = compose_project or docker_manager.resolve_compose_project(project.slug)
        _, resolved_runtime = docker_manager.resolve_runtime_dir(project, runtime_dir=runtime_dir)
        base_compose = safe_join(resolved_runtime, "docker-compose.yml")
        if not base_compose.is_file():
            raise ProfilerError(
                f"Base Compose file not found at {base_compose}; start the stack first."
            )

        override_path = write_memray_override(
            resolved_runtime,
            project,
            profile_id=prof_id,
            app_cmd_override=app_cmd_override,
        )
        compose_cmd = docker_manager.resolve_compose_cmd()
        stats_raw = ""
        bin_path = f"/profiles/{prof_id}.memray.bin"
        json_path = f"/profiles/{prof_id}.memray.json"

        try:
            docker_manager._run(
                [
                    *compose_cmd,
                    "-p",
                    cp_name,
                    "-f",
                    str(base_compose),
                    "-f",
                    str(override_path),
                    "up",
                    "-d",
                    "--no-deps",
                    "--force-recreate",
                    "app",
                ],
                timeout_s=120.0,
            )
            time.sleep(dur)
            app_cid = docker_manager.find_running_container_id(
                project.slug, "app", compose_project=cp_name
            )
            docker_manager._run(
                [
                    "docker",
                    "exec",
                    app_cid,
                    "sh",
                    "-c",
                    (
                        "MEMRAY_BIN=$(command -v memray || "
                        "echo /tmp/localprod-memray-venv/bin/memray); "
                        f'"$MEMRAY_BIN" stats --json -o "{json_path}" "{bin_path}"'
                    ),
                ],
                timeout_s=30.0,
            )
            with tempfile.TemporaryDirectory(prefix="localprod-memray-") as tmp_dir:
                local_json = Path(tmp_dir) / f"{prof_id}.memray.json"
                docker_manager._run(
                    ["docker", "cp", f"{app_cid}:{json_path}", str(local_json)],
                    timeout_s=20.0,
                )
                stats_raw = local_json.read_text(encoding="utf-8", errors="replace")
        except DockerError as exc:
            raise ProfilerError(f"memray capture failed: {exc}") from exc
        finally:
            # Restore normal app service without memray wrapper.
            docker_manager._try_run(
                [
                    *compose_cmd,
                    "-p",
                    cp_name,
                    "-f",
                    str(base_compose),
                    "up",
                    "-d",
                    "--no-deps",
                    "--force-recreate",
                    "app",
                ],
                timeout_s=60.0,
            )

        total_allocs, hotspots = parse_memray_stats_json(stats_raw)
        svg = render_flamegraph_svg(hotspots, tool="memray", total_samples=total_allocs)
        result = ProfileResult(
            id=prof_id,
            tool="memray",
            duration_s=dur,
            total_samples=total_allocs,
            status="completed",
            hotspots=hotspots,
            flamegraph_svg=svg,
        )
        return self._store_result(project.slug, result, speedscope_json=stats_raw)

    def capture(
        self,
        docker_manager: DockerManager,
        project: ProjectConfig,
        *,
        tool: Literal["py-spy", "memray"] = "py-spy",
        duration_s: int = 15,
        include_idle: bool = False,
        compose_project: str | None = None,
        runtime_dir: Path | None = None,
    ) -> ProfileResult:
        """Dispatch a Python `py-spy` or `memray` profile capture."""
        if tool == "memray":
            return self.capture_memray(
                docker_manager,
                project,
                duration_s=duration_s,
                compose_project=compose_project,
                runtime_dir=runtime_dir,
            )
        return self.capture_pyspy(
            docker_manager,
            project,
            duration_s=duration_s,
            include_idle=include_idle,
            compose_project=compose_project,
            runtime_dir=runtime_dir,
        )


__all__ = [
    "ProfilerError",
    "ProfilerManager",
    "ProfilerUnsupportedRuntimeError",
    "SUPPORTED_PYTHON_FRAMEWORKS",
]
