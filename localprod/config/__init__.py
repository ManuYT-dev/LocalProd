"""Canonical `.localprod/` configuration storage, path guards, and secret-split primitives."""

from __future__ import annotations

from localprod.config.detect import (
    REQUIRED_DOCKERIGNORE_ENTRIES,
    DetectionResult,
    detect_project,
    render_dockerfile_prod,
    render_dockerignore,
    validate_apt_packages,
    write_build_files,
)
from localprod.config.paths import (
    LOCALPROD_HOME_ENV,
    REQUIRED_GITIGNORE_ENTRIES,
    SLUG_PATTERN,
    ensure_localprod_gitignore,
    get_localprod_home,
    safe_join,
    validate_project_path,
    validate_slug,
)
from localprod.config.store import (
    BIND_MOUNT_ERROR_MSG,
    ENV_KEY_PATTERN,
    MASKED_SECRET_PLACEHOLDER,
    ProjectStore,
    assert_no_forbidden_bind_mounts,
    format_env_secrets,
    parse_env_secrets,
    validate_env_key,
    validate_env_value,
)

__all__ = [
    "BIND_MOUNT_ERROR_MSG",
    "ENV_KEY_PATTERN",
    "LOCALPROD_HOME_ENV",
    "MASKED_SECRET_PLACEHOLDER",
    "DetectionResult",
    "ProjectStore",
    "REQUIRED_DOCKERIGNORE_ENTRIES",
    "REQUIRED_GITIGNORE_ENTRIES",
    "SLUG_PATTERN",
    "assert_no_forbidden_bind_mounts",
    "detect_project",
    "ensure_localprod_gitignore",
    "format_env_secrets",
    "get_localprod_home",
    "parse_env_secrets",
    "render_dockerfile_prod",
    "render_dockerignore",
    "safe_join",
    "validate_apt_packages",
    "validate_env_key",
    "validate_env_value",
    "validate_project_path",
    "validate_slug",
    "write_build_files",
]
