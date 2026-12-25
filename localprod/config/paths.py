"""Canonical path validation, slug validation, and `.localprod/.gitignore` helpers."""

from __future__ import annotations

import ntpath
import os
import posixpath
import re
from pathlib import Path
from typing import Final

LOCALPROD_HOME_ENV: Final[str] = "LOCALPROD_HOME"
SLUG_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
WINDOWS_DRIVE_PREFIX_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:([\\/]|$)")
WINDOWS_DRIVE_ROOT_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-z]:\\?$")

REQUIRED_GITIGNORE_ENTRIES: Final[tuple[str, ...]] = (
    ".env.secrets",
    "runtime/docker-compose.yml",
    "runtime/Caddyfile",
    "recordings/files/",
    "history/",
)

POSIX_SYSTEM_DIRS: Final[tuple[str, ...]] = (
    "/etc",
    "/usr",
    "/var",
    "/system",
    "/bin",
    "/sbin",
    "/lib",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
)

WINDOWS_SYSTEM_DIRS: Final[tuple[str, ...]] = (
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
)

WINDOWS_SYSTEM_RELATIVE_ROOTS: Final[tuple[str, ...]] = (
    "\\windows",
    "\\program files",
    "\\program files (x86)",
    "\\programdata",
)


def get_localprod_home(override: Path | None = None) -> Path:
    """Resolve the LocalProd home directory (`override` > `LOCALPROD_HOME` > `~/.localprod`)."""
    if override is not None:
        return Path(override).expanduser().resolve(strict=False)
    env_home = os.environ.get(LOCALPROD_HOME_ENV, "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve(strict=False)
    return (Path.home() / ".localprod").resolve(strict=False)


def _is_windows_drive_path(path_str: str) -> bool:
    """Return True if `path_str` starts with a Windows drive prefix (e.g. `C:\\` or `D:/`)."""
    return bool(WINDOWS_DRIVE_PREFIX_PATTERN.match(path_str))


def _check_windows_system_or_root(path_str: str) -> None:
    """Reject Windows filesystem roots and Windows OS system directories."""
    slash_norm = path_str.replace("/", "\\")
    normalized = ntpath.normpath(slash_norm)
    norm_lower = normalized.lower()

    if WINDOWS_DRIVE_ROOT_PATTERN.fullmatch(norm_lower):
        raise ValueError(f"Project path cannot be a filesystem root: {path_str!r}")

    forbidden_roots = set(WINDOWS_SYSTEM_DIRS)
    system_root = os.environ.get("SystemRoot", "").strip()
    if system_root and _is_windows_drive_path(system_root):
        forbidden_roots.add(ntpath.normpath(system_root.replace("/", "\\")).lower())

    for forbidden in forbidden_roots:
        if norm_lower == forbidden or norm_lower.startswith(f"{forbidden}\\"):
            raise ValueError(
                f"Project path cannot point to or reside inside OS system directory {forbidden!r}: "
                f"{path_str!r}"
            )

    # Also guard Windows system directory names regardless of drive letter (e.g. D:\Windows).
    drive_rest = norm_lower[2:] if len(norm_lower) >= 2 and norm_lower[1] == ":" else ""
    for rel_root in WINDOWS_SYSTEM_RELATIVE_ROOTS:
        if drive_rest == rel_root or drive_rest.startswith(f"{rel_root}\\"):
            raise ValueError(
                f"Project path cannot point to or reside inside OS system directory: {path_str!r}"
            )


def _check_posix_system_or_root(path_str: str) -> None:
    """Reject POSIX filesystem root `/` and standard POSIX/macOS OS system directories."""
    slash_norm = path_str.replace("\\", "/")
    normalized = posixpath.normpath(slash_norm)
    if normalized in {"/", "//"}:
        raise ValueError(f"Project path cannot be a filesystem root: {path_str!r}")

    norm_lower = normalized.lower()
    for forbidden in POSIX_SYSTEM_DIRS:
        if norm_lower == forbidden or norm_lower.startswith(f"{forbidden}/"):
            raise ValueError(
                f"Project path cannot point to or reside inside OS system directory {forbidden!r}: "
                f"{path_str!r}"
            )


def validate_project_path(
    raw_path: str | Path,
    *,
    home_dir: Path | None = None,
) -> Path:
    """Canonicalize and validate a target repo path, rejecting roots, home, and system dirs."""
    raw_str = str(raw_path)
    if not raw_str or not raw_str.strip():
        raise ValueError("Project path must not be empty.")
    if "\x00" in raw_str:
        raise ValueError("Project path must not contain null bytes.")

    cleaned = raw_str.strip()

    # Validate explicit Windows or POSIX absolute paths before platform-specific resolution
    # so both Windows and POSIX forbidden prefixes are caught deterministically on any OS.
    if _is_windows_drive_path(cleaned):
        _check_windows_system_or_root(cleaned)
    elif cleaned.startswith(("/", "\\")) and not cleaned.startswith(("//", "\\\\")):
        _check_posix_system_or_root(cleaned)

    resolved = Path(cleaned).expanduser().resolve(strict=False)

    if resolved.parent == resolved:
        raise ValueError(f"Project path cannot be a filesystem root: {resolved}")

    resolved_home = (home_dir if home_dir is not None else Path.home()).expanduser().resolve(
        strict=False
    )
    if os.path.normcase(str(resolved)) == os.path.normcase(str(resolved_home)):
        raise ValueError(f"Project path cannot be the user home root directory: {resolved}")

    resolved_str = str(resolved)
    if _is_windows_drive_path(resolved_str):
        _check_windows_system_or_root(resolved_str)
    elif resolved_str.startswith("/"):
        _check_posix_system_or_root(resolved_str)

    return resolved


def safe_join(parent: Path, *parts: str) -> Path:
    """Join `parts` beneath `parent` and reject any traversal or absolute path override."""
    resolved_parent = Path(parent).expanduser().resolve(strict=False)
    for part in parts:
        if not isinstance(part, str) or not part:
            raise ValueError(f"Invalid path segment: {part!r}")
        if "\x00" in part:
            raise ValueError("Path segment must not contain null bytes.")
        if part.startswith(("/", "\\")) or _is_windows_drive_path(part):
            raise ValueError(f"Absolute path segment is forbidden in safe_join: {part!r}")

    candidate = resolved_parent.joinpath(*parts).resolve(strict=False)
    if not candidate.is_relative_to(resolved_parent):
        raise ValueError(
            f"Path traversal detected: {candidate} escapes parent directory {resolved_parent}"
        )
    return candidate


def validate_slug(slug: str) -> str:
    """Validate that `slug` is a safe lowercase alphanumeric-hyphen project identifier."""
    if not isinstance(slug, str) or not SLUG_PATTERN.fullmatch(slug):
        raise ValueError(
            f"Invalid project slug {slug!r}: must match ^[a-z0-9][a-z0-9-]{{0,62}}$"
        )
    return slug


def ensure_localprod_gitignore(localprod_dir: Path) -> Path:
    """Create or merge `.localprod/.gitignore` with all required secret/runtime ignore entries."""
    resolved_dir = Path(localprod_dir).expanduser().resolve(strict=False)
    resolved_dir.mkdir(parents=True, exist_ok=True)
    gitignore_path = safe_join(resolved_dir, ".gitignore")

    existing_lines: list[str] = []
    if gitignore_path.is_file():
        existing_lines = gitignore_path.read_text(encoding="utf-8").splitlines()

    present = {line.strip() for line in existing_lines if line.strip()}
    merged_lines = list(existing_lines)
    for entry in REQUIRED_GITIGNORE_ENTRIES:
        if entry not in present:
            merged_lines.append(entry)
            present.add(entry)

    content = "\n".join(merged_lines) + "\n"
    with gitignore_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return gitignore_path
