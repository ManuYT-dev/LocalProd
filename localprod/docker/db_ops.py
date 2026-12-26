"""Safe Postgres (`pg_dump -Fc` / `pg_restore`) and `/media/` snapshot, restore, and reset ops."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from localprod.config.paths import get_localprod_home, safe_join, validate_slug
from localprod.docker.client import (
    CommandRunner,
    DockerError,
    _default_run_command,
    validate_compose_project_name,
)

SNAPSHOT_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
PG_IDENT_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A[a-zA-Z_][a-zA-Z0-9_-]{0,62}\Z")
CONTAINER_PATH_PATTERN: Final[re.Pattern[str]] = re.compile(r"\A/[a-zA-Z0-9._/-]+\Z")

POSTGRES_DUMP_SUFFIX: Final[str] = ".dump"
MEDIA_TAR_SUFFIX: Final[str] = ".media.tar"

BinaryCommandRunner = Callable[
    [list[str], bytes | None, float],
    subprocess.CompletedProcess[bytes],
]


def validate_snapshot_name(name: str) -> str:
    """Validate a snapshot name against path traversal and unsafe filename characters."""
    if (
        not isinstance(name, str)
        or not SNAPSHOT_NAME_PATTERN.fullmatch(name)
        or ".." in name
    ):
        raise ValueError(
            f"Invalid snapshot name {name!r}: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,63}}$ "
            "and must not contain '..'."
        )
    return name


def validate_pg_ident(ident: str, *, label: str = "Postgres identifier") -> str:
    """Validate a Postgres database or user identifier to prevent SQL or CLI injection."""
    if not isinstance(ident, str) or not PG_IDENT_PATTERN.fullmatch(ident):
        raise ValueError(
            f"Invalid {label} {ident!r}: must match ^[a-zA-Z_][a-zA-Z0-9_-]{{0,62}}$"
        )
    return ident


def validate_container_media_path(media_path: str) -> str:
    """Validate a non-root absolute POSIX path inside the target container."""
    if not isinstance(media_path, str) or not CONTAINER_PATH_PATTERN.fullmatch(media_path):
        raise ValueError(
            f"Invalid container media_path {media_path!r}: must be a non-root absolute POSIX path."
        )
    segments = [seg for seg in media_path.split("/") if seg]
    if not segments or ".." in segments or "." in segments:
        raise ValueError(
            f"Invalid container media_path {media_path!r}: traversal and root paths are forbidden."
        )
    return "/" + "/".join(segments)


def _default_run_binary(
    cmd: list[str],
    stdin_bytes: bytes | None,
    timeout_s: float,
) -> subprocess.CompletedProcess[bytes]:
    """Run an external CLI command with raw binary stdin/stdout and `shell=False`."""
    return subprocess.run(
        cmd,
        input=stdin_bytes,
        capture_output=True,
        shell=False,
        timeout=timeout_s,
        check=False,
    )


def _decode_err(raw: bytes | str | None) -> str:
    """Decode binary or text stderr/stdout diagnostics cleanly for error messages."""
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace").strip()
    return raw.strip()


class DbAndMediaOps:
    """Safe Postgres (`pg_dump -Fc`, `pg_terminate_backend` + `pg_restore`) and `/media/` ops."""

    def __init__(
        self,
        *,
        localprod_home: Path | None = None,
        snapshot_dir: Path | None = None,
        command_runner: CommandRunner | None = None,
        binary_runner: BinaryCommandRunner | None = None,
        default_timeout_s: float = 120.0,
    ) -> None:
        """Initialize snapshot/restore/reset operations with isolated snapshot storage."""
        self.localprod_home: Path = get_localprod_home(localprod_home)
        self.snapshot_dir: Path | None = (
            Path(snapshot_dir).expanduser().resolve(strict=False)
            if snapshot_dir is not None
            else None
        )
        self._command_runner: CommandRunner | None = command_runner
        self._binary_runner: BinaryCommandRunner | None = binary_runner
        self.default_timeout_s: float = float(default_timeout_s)

    def _resolve_snapshot_dir(
        self,
        *,
        slug: str | None = None,
        compose_project: str | None = None,
        snapshot_dir: Path | None = None,
    ) -> Path:
        """Resolve the isolated host snapshot directory (never inside Git-tracked repo paths)."""
        if snapshot_dir is not None:
            return Path(snapshot_dir).expanduser().resolve(strict=False)
        if self.snapshot_dir is not None:
            return self.snapshot_dir

        if slug is not None:
            folder = validate_slug(slug)
        elif compose_project is not None:
            valid_cp = validate_compose_project_name(compose_project)
            stripped = valid_cp.removeprefix("localprod_")
            try:
                folder = validate_slug(stripped)
            except ValueError:
                folder = valid_cp
        else:
            raise ValueError("Either slug, compose_project, or snapshot_dir must be specified.")
        return safe_join(self.localprod_home, "snapshots", folder)

    def _run_text(
        self,
        cmd: list[str],
        *,
        timeout_s: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run a text-output Docker CLI command and raise `DockerError` on failure."""
        effective_timeout = timeout_s if timeout_s is not None else self.default_timeout_s
        try:
            if self._command_runner is not None:
                completed = self._command_runner(cmd, effective_timeout)
            elif self._binary_runner is not None:
                raw_res = self._binary_runner(cmd, None, effective_timeout)
                completed = subprocess.CompletedProcess(
                    args=raw_res.args,
                    returncode=raw_res.returncode,
                    stdout=(raw_res.stdout or b"").decode("utf-8", errors="replace"),
                    stderr=(raw_res.stderr or b"").decode("utf-8", errors="replace"),
                )
            else:
                completed = _default_run_command(cmd, effective_timeout)
        except FileNotFoundError as exc:
            raise DockerError(
                f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
                cmd=cmd,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise DockerError(
                f"Docker command timed out after {effective_timeout:g}s: {' '.join(cmd[:4])}",
                cmd=cmd,
            ) from exc
        except OSError as exc:
            raise DockerError(
                f"OS error while invoking Docker CLI ({cmd[0]!r}): {exc}",
                cmd=cmd,
            ) from exc

        if completed.returncode != 0:
            detail = (
                (completed.stderr or "").strip()
                or (completed.stdout or "").strip()
                or f"exit {completed.returncode}"
            )
            raise DockerError(
                f"Docker command failed (exit {completed.returncode}): {detail}",
                cmd=cmd,
                returncode=completed.returncode,
                stdout=completed.stdout or "",
                stderr=completed.stderr or "",
            )
        return completed

    def _stream_stdout_to_file(
        self,
        cmd: list[str],
        out_path: Path,
        *,
        timeout_s: float | None = None,
    ) -> Path:
        """Stream binary command stdout into `out_path`, removing partial files on error."""
        effective_timeout = timeout_s if timeout_s is not None else self.default_timeout_s
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if self._binary_runner is not None:
            try:
                completed = self._binary_runner(cmd, None, effective_timeout)
            except FileNotFoundError as exc:
                raise DockerError(
                    f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
                    cmd=cmd,
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise DockerError(
                    f"Docker command timed out after {effective_timeout:g}s: {' '.join(cmd[:4])}",
                    cmd=cmd,
                ) from exc
            except OSError as exc:
                raise DockerError(
                    f"OS error while invoking Docker CLI ({cmd[0]!r}): {exc}",
                    cmd=cmd,
                ) from exc

            if completed.returncode != 0:
                detail = _decode_err(completed.stderr) or f"exit {completed.returncode}"
                raise DockerError(
                    f"Snapshot command failed (exit {completed.returncode}): {detail}",
                    cmd=cmd,
                    returncode=completed.returncode,
                    stderr=_decode_err(completed.stderr),
                )
            payload = completed.stdout or b""
            if not payload:
                raise DockerError(
                    f"Snapshot command produced empty output: {' '.join(cmd[:5])}",
                    cmd=cmd,
                    returncode=completed.returncode,
                    stderr=_decode_err(completed.stderr),
                )
            with out_path.open("wb") as handle:
                handle.write(payload)
            return out_path

        try:
            with out_path.open("wb") as handle:
                proc = subprocess.run(
                    cmd,
                    stdout=handle,
                    stderr=subprocess.PIPE,
                    shell=False,
                    timeout=effective_timeout,
                    check=False,
                )
        except FileNotFoundError as exc:
            out_path.unlink(missing_ok=True)
            raise DockerError(
                f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
                cmd=cmd,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            out_path.unlink(missing_ok=True)
            raise DockerError(
                f"Snapshot command timed out after {effective_timeout:g}s: {' '.join(cmd[:4])}",
                cmd=cmd,
            ) from exc
        except OSError as exc:
            out_path.unlink(missing_ok=True)
            raise DockerError(
                f"OS error while creating snapshot {out_path.name!r}: {exc}",
                cmd=cmd,
            ) from exc

        if proc.returncode != 0:
            err_text = _decode_err(proc.stderr)
            out_path.unlink(missing_ok=True)
            raise DockerError(
                f"Snapshot command failed (exit {proc.returncode}): "
                f"{err_text or f'exit {proc.returncode}'}",
                cmd=cmd,
                returncode=proc.returncode,
                stderr=err_text,
            )

        if not out_path.is_file() or out_path.stat().st_size == 0:
            err_text = _decode_err(proc.stderr)
            out_path.unlink(missing_ok=True)
            raise DockerError(
                f"Snapshot command produced an empty archive for {out_path.name!r}.",
                cmd=cmd,
                returncode=proc.returncode,
                stderr=err_text,
            )
        return out_path

    def _stream_file_to_stdin(
        self,
        cmd: list[str],
        in_path: Path,
        *,
        timeout_s: float | None = None,
    ) -> None:
        """Pipe binary contents of `in_path` to `cmd` stdin with `shell=False`."""
        effective_timeout = timeout_s if timeout_s is not None else self.default_timeout_s
        if not in_path.is_file():
            raise FileNotFoundError(f"Snapshot file not found: {in_path}")

        if self._binary_runner is not None:
            raw_bytes = in_path.read_bytes()
            try:
                completed = self._binary_runner(cmd, raw_bytes, effective_timeout)
            except FileNotFoundError as exc:
                raise DockerError(
                    f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
                    cmd=cmd,
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise DockerError(
                    f"Restore command timed out after {effective_timeout:g}s: {' '.join(cmd[:4])}",
                    cmd=cmd,
                ) from exc
            except OSError as exc:
                raise DockerError(
                    f"OS error while invoking Docker CLI ({cmd[0]!r}): {exc}",
                    cmd=cmd,
                ) from exc

            if completed.returncode != 0:
                detail = (
                    _decode_err(completed.stderr)
                    or _decode_err(completed.stdout)
                    or f"exit {completed.returncode}"
                )
                raise DockerError(
                    f"Restore command failed (exit {completed.returncode}): {detail}",
                    cmd=cmd,
                    returncode=completed.returncode,
                    stdout=_decode_err(completed.stdout),
                    stderr=_decode_err(completed.stderr),
                )
            return

        try:
            with in_path.open("rb") as handle:
                proc = subprocess.run(
                    cmd,
                    stdin=handle,
                    capture_output=True,
                    shell=False,
                    timeout=effective_timeout,
                    check=False,
                )
        except FileNotFoundError as exc:
            raise DockerError(
                f"Docker CLI executable not found while running {cmd[0]!r}: {exc}",
                cmd=cmd,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise DockerError(
                f"Restore command timed out after {effective_timeout:g}s: {' '.join(cmd[:4])}",
                cmd=cmd,
            ) from exc
        except OSError as exc:
            raise DockerError(
                f"OS error while restoring from {in_path.name!r}: {exc}",
                cmd=cmd,
            ) from exc

        if proc.returncode != 0:
            err_text = _decode_err(proc.stderr)
            out_text = _decode_err(proc.stdout)
            detail = err_text or out_text or f"exit {proc.returncode}"
            raise DockerError(
                f"Restore command failed (exit {proc.returncode}): {detail}",
                cmd=cmd,
                returncode=proc.returncode,
                stdout=out_text,
                stderr=err_text,
            )

    def _find_running_container(self, compose_project: str, compose_service: str) -> str:
        """Locate the running container ID for `(compose_project, compose_service)`."""
        valid_cp = validate_compose_project_name(compose_project)
        cmd = [
            "docker",
            "ps",
            "--filter",
            f"label=com.docker.compose.project={valid_cp}",
            "--filter",
            f"label=com.docker.compose.service={compose_service}",
            "--format",
            "{{.ID}}",
        ]
        completed = self._run_text(cmd, timeout_s=15.0)
        lines = [line.strip() for line in (completed.stdout or "").splitlines() if line.strip()]
        if not lines:
            raise DockerError(
                f"No running container found for service {compose_service!r} "
                f"in Compose project {valid_cp!r}.",
                cmd=cmd,
            )
        return lines[0]

    def _terminate_postgres_connections(
        self,
        container_id: str,
        *,
        db_name: str,
        db_user: str,
    ) -> None:
        """Terminate all other active Postgres sessions connected to `db_name` safely."""
        valid_db = validate_pg_ident(db_name, label="db_name")
        valid_user = validate_pg_ident(db_user, label="db_user")
        sql = (
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            f"WHERE datname = '{valid_db}' AND pid <> pg_backend_pid();"
        )
        cmd = [
            "docker",
            "exec",
            container_id,
            "psql",
            "-U",
            valid_user,
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ]
        self._run_text(cmd, timeout_s=30.0)

    def snapshot_postgres(
        self,
        compose_project: str,
        name: str,
        *,
        db_name: str = "localprod",
        db_user: str = "postgres",
        slug: str | None = None,
        snapshot_dir: Path | None = None,
    ) -> Path:
        """Dump a running Postgres DB via `pg_dump -Fc` to `<snapshot_dir>/<name>.dump`."""
        valid_cp = validate_compose_project_name(compose_project)
        valid_name = validate_snapshot_name(name)
        valid_db = validate_pg_ident(db_name, label="db_name")
        valid_user = validate_pg_ident(db_user, label="db_user")

        target_dir = self._resolve_snapshot_dir(
            slug=slug,
            compose_project=valid_cp,
            snapshot_dir=snapshot_dir,
        )
        out_path = safe_join(target_dir, f"{valid_name}{POSTGRES_DUMP_SUFFIX}")
        cid = self._find_running_container(valid_cp, "postgres")
        cmd = [
            "docker",
            "exec",
            cid,
            "pg_dump",
            "-U",
            valid_user,
            "-Fc",
            "-d",
            valid_db,
        ]
        return self._stream_stdout_to_file(cmd, out_path)

    def restore_postgres(
        self,
        compose_project: str,
        name: str,
        *,
        db_name: str = "localprod",
        db_user: str = "postgres",
        slug: str | None = None,
        snapshot_dir: Path | None = None,
    ) -> None:
        """Terminate active Postgres connections then restore `<name>.dump` via `pg_restore`."""
        valid_cp = validate_compose_project_name(compose_project)
        valid_name = validate_snapshot_name(name)
        valid_db = validate_pg_ident(db_name, label="db_name")
        valid_user = validate_pg_ident(db_user, label="db_user")

        target_dir = self._resolve_snapshot_dir(
            slug=slug,
            compose_project=valid_cp,
            snapshot_dir=snapshot_dir,
        )
        dump_path = safe_join(target_dir, f"{valid_name}{POSTGRES_DUMP_SUFFIX}")
        if not dump_path.is_file():
            raise FileNotFoundError(
                f"Postgres snapshot {valid_name!r} not found at {dump_path}"
            )

        cid = self._find_running_container(valid_cp, "postgres")
        self._terminate_postgres_connections(cid, db_name=valid_db, db_user=valid_user)

        cmd = [
            "docker",
            "exec",
            "-i",
            cid,
            "pg_restore",
            "-U",
            valid_user,
            "--clean",
            "--if-exists",
            "--no-owner",
            "-d",
            valid_db,
        ]
        self._stream_file_to_stdin(cmd, dump_path)

    def reset_postgres(
        self,
        compose_project: str,
        *,
        db_name: str = "localprod",
        db_user: str = "postgres",
        confirmed: bool = False,
    ) -> None:
        """Terminate sessions and drop/recreate the `public` schema (requires `confirmed=True`)."""
        if not confirmed:
            raise ValueError("DB reset requires explicit confirmation")

        valid_cp = validate_compose_project_name(compose_project)
        valid_db = validate_pg_ident(db_name, label="db_name")
        valid_user = validate_pg_ident(db_user, label="db_user")

        cid = self._find_running_container(valid_cp, "postgres")
        self._terminate_postgres_connections(cid, db_name=valid_db, db_user=valid_user)

        reset_cmd = [
            "docker",
            "exec",
            cid,
            "psql",
            "-U",
            valid_user,
            "-d",
            valid_db,
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;",
        ]
        self._run_text(reset_cmd, timeout_s=30.0)

    def snapshot_media(
        self,
        compose_project: str,
        name: str,
        *,
        media_path: str = "/app/media",
        slug: str | None = None,
        snapshot_dir: Path | None = None,
    ) -> Path:
        """Archive the app container's media directory via `tar` to `<name>.media.tar`."""
        valid_cp = validate_compose_project_name(compose_project)
        valid_name = validate_snapshot_name(name)
        valid_path = validate_container_media_path(media_path)

        target_dir = self._resolve_snapshot_dir(
            slug=slug,
            compose_project=valid_cp,
            snapshot_dir=snapshot_dir,
        )
        out_path = safe_join(target_dir, f"{valid_name}{MEDIA_TAR_SUFFIX}")
        cid = self._find_running_container(valid_cp, "app")
        cmd = [
            "docker",
            "exec",
            cid,
            "tar",
            "-C",
            valid_path,
            "-cf",
            "-",
            ".",
        ]
        return self._stream_stdout_to_file(cmd, out_path)

    def _clear_media_directory(self, container_id: str, valid_media_path: str) -> None:
        """Remove all children inside `valid_media_path` without removing the mount point."""
        cmd = [
            "docker",
            "exec",
            container_id,
            "sh",
            "-c",
            'mkdir -p "$1" && find "$1" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +',
            "--",
            valid_media_path,
        ]
        self._run_text(cmd, timeout_s=30.0)

    def restore_media(
        self,
        compose_project: str,
        name: str,
        *,
        media_path: str = "/app/media",
        slug: str | None = None,
        snapshot_dir: Path | None = None,
    ) -> None:
        """Clear `media_path` inside the app container and safely extract `<name>.media.tar`."""
        valid_cp = validate_compose_project_name(compose_project)
        valid_name = validate_snapshot_name(name)
        valid_path = validate_container_media_path(media_path)

        target_dir = self._resolve_snapshot_dir(
            slug=slug,
            compose_project=valid_cp,
            snapshot_dir=snapshot_dir,
        )
        tar_path = safe_join(target_dir, f"{valid_name}{MEDIA_TAR_SUFFIX}")
        if not tar_path.is_file():
            raise FileNotFoundError(f"Media snapshot {valid_name!r} not found at {tar_path}")

        cid = self._find_running_container(valid_cp, "app")
        self._clear_media_directory(cid, valid_path)

        extract_cmd = [
            "docker",
            "exec",
            "-i",
            cid,
            "tar",
            "-C",
            valid_path,
            "-xf",
            "-",
        ]
        self._stream_file_to_stdin(extract_cmd, tar_path)

    def reset_media(
        self,
        compose_project: str,
        *,
        media_path: str = "/app/media",
        confirmed: bool = False,
    ) -> None:
        """Wipe all files inside `media_path` on the app container (requires `confirmed=True`)."""
        if not confirmed:
            raise ValueError("Media reset requires explicit confirmation")

        valid_cp = validate_compose_project_name(compose_project)
        valid_path = validate_container_media_path(media_path)
        cid = self._find_running_container(valid_cp, "app")
        self._clear_media_directory(cid, valid_path)

    def list_snapshots(
        self,
        slug: str,
        *,
        snapshot_dir: Path | None = None,
    ) -> list[dict[str, Any]]:
        """List saved Postgres (`.dump`) and media (`.media.tar`) snapshots with metadata."""
        valid_slug = validate_slug(slug)
        target_dir = self._resolve_snapshot_dir(slug=valid_slug, snapshot_dir=snapshot_dir)
        if not target_dir.is_dir():
            return []

        entries: list[dict[str, Any]] = []
        for item in target_dir.iterdir():
            if not item.is_file():
                continue
            filename = item.name
            if filename.endswith(MEDIA_TAR_SUFFIX):
                snap_name = filename[: -len(MEDIA_TAR_SUFFIX)]
                kind = "media"
            elif filename.endswith(POSTGRES_DUMP_SUFFIX):
                snap_name = filename[: -len(POSTGRES_DUMP_SUFFIX)]
                kind = "postgres"
            else:
                continue

            try:
                validate_snapshot_name(snap_name)
                stat_res = item.stat()
            except (ValueError, OSError):
                continue

            created_iso = (
                datetime.fromtimestamp(stat_res.st_mtime, tz=UTC)
                .isoformat()
                .replace("+00:00", "Z")
            )
            entries.append(
                {
                    "name": snap_name,
                    "kind": kind,
                    "filename": filename,
                    "size_bytes": int(stat_res.st_size),
                    "created_at": created_iso,
                }
            )

        entries.sort(key=lambda row: (row["created_at"], row["name"]), reverse=True)
        return entries


__all__ = [
    "BinaryCommandRunner",
    "MEDIA_TAR_SUFFIX",
    "POSTGRES_DUMP_SUFFIX",
    "DbAndMediaOps",
    "validate_container_media_path",
    "validate_pg_ident",
    "validate_snapshot_name",
]
