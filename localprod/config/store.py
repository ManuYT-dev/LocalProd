"""Canonical `.localprod/` project store, registry index, workspace trust, and secret-split."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Final

import yaml

from localprod.api.security import write_owner_only_file
from localprod.config.paths import (
    ensure_localprod_gitignore,
    get_localprod_home,
    safe_join,
    validate_project_path,
    validate_slug,
)
from localprod.models import EnvVarItem, ProjectConfig

MASKED_SECRET_PLACEHOLDER: Final[str] = "••••••••••••"
ENV_KEY_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
FORBIDDEN_BIND_MOUNT_KEYS: Final[frozenset[str]] = frozenset(
    {"volumes", "bind_mounts", "mounts", "host_mounts"}
)
BIND_MOUNT_ERROR_MSG: Final[str] = (
    "Arbitrary host bind mounts are forbidden in portable .localprod/project.yaml"
)
REGISTRY_FILENAME: Final[str] = "registry.json"
TRUSTED_WORKSPACES_FILENAME: Final[str] = "trusted_workspaces.json"
PROJECT_YAML_FILENAME: Final[str] = "project.yaml"
ENV_SECRETS_FILENAME: Final[str] = ".env.secrets"
_NEEDS_ENV_QUOTING_CHARS: Final[frozenset[str]] = frozenset(
    {" ", "\t", "#", '"', "'", "\\", "$", "="}
)


def assert_no_forbidden_bind_mounts(data: Any) -> None:
    """Recursively reject arbitrary host volume bind mount declarations in portable config."""
    if isinstance(data, dict):
        mount_type = str(data.get("type", "")).strip().lower()
        if mount_type == "bind" and ("source" in data or "target" in data):
            raise ValueError(BIND_MOUNT_ERROR_MSG)

        for raw_key, value in data.items():
            key_lower = str(raw_key).strip().lower()
            if key_lower in FORBIDDEN_BIND_MOUNT_KEYS:
                if isinstance(value, (list, dict, str)):
                    if len(value) > 0:
                        raise ValueError(BIND_MOUNT_ERROR_MSG)
                elif value is not None:
                    raise ValueError(BIND_MOUNT_ERROR_MSG)
            assert_no_forbidden_bind_mounts(value)
    elif isinstance(data, list):
        for item in data:
            assert_no_forbidden_bind_mounts(item)


def validate_env_key(key: str) -> str:
    """Validate that an environment variable key matches POSIX identifier syntax."""
    if not isinstance(key, str) or not ENV_KEY_PATTERN.fullmatch(key):
        raise ValueError(
            f"Invalid environment variable key {key!r}: must match ^[A-Za-z_][A-Za-z0-9_]*$"
        )
    return key


def validate_env_value(value: str) -> str:
    """Validate that an environment variable value contains no raw newlines or null bytes."""
    if "\x00" in value or "\r" in value or "\n" in value:
        raise ValueError(
            "Environment variable values must not contain null bytes or raw newline characters."
        )
    return value


def format_env_secrets(secrets_map: dict[str, str]) -> str:
    """Serialize secret key/value pairs into deterministic UTF-8 LF `.env.secrets` text."""
    lines: list[str] = []
    for key in sorted(secrets_map):
        valid_key = validate_env_key(key)
        valid_value = validate_env_value(secrets_map[key])
        needs_quote = (
            valid_value == ""
            or valid_value != valid_value.strip()
            or any(ch in _NEEDS_ENV_QUOTING_CHARS for ch in valid_value)
        )
        if needs_quote:
            escaped = valid_value.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'{valid_key}="{escaped}"')
        else:
            lines.append(f"{valid_key}={valid_value}")
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def parse_env_secrets(raw_text: str) -> dict[str, str]:
    """Parse `.env.secrets` content back into a key/value dictionary."""
    parsed: dict[str, str] = {}
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        raw_key, raw_val = line.split("=", 1)
        key = raw_key.strip()
        if not ENV_KEY_PATTERN.fullmatch(key):
            continue
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            inner = val[1:-1]
            # Unescape \" and \\ in a single pass so \\" decodes cleanly.
            chars: list[str] = []
            idx = 0
            while idx < len(inner):
                if inner[idx] == "\\" and idx + 1 < len(inner):
                    nxt = inner[idx + 1]
                    if nxt in {'"', "\\"}:
                        chars.append(nxt)
                        idx += 2
                        continue
                chars.append(inner[idx])
                idx += 1
            parsed[key] = "".join(chars)
        elif len(val) >= 2 and val[0] == "'" and val[-1] == "'":
            parsed[key] = val[1:-1]
        else:
            parsed[key] = val
    return parsed


class ProjectStore:
    """Manages canonical `.localprod/` configs, `registry.json`, workspace trust, and secrets."""

    def __init__(self, localprod_home: Path | None = None) -> None:
        """Initialize the project store rooted at `localprod_home` (does not mutate disk)."""
        self.localprod_home: Path = get_localprod_home(localprod_home)
        self.registry_path: Path = self.localprod_home / REGISTRY_FILENAME
        self.trusted_workspaces_path: Path = self.localprod_home / TRUSTED_WORKSPACES_FILENAME
        self.attach_projects_dir: Path = self.localprod_home / "projects"

    def _norm_path_key(self, path: Path) -> str:
        """Return a platform-normalized canonical string key for path equality checks."""
        return os.path.normcase(str(path.resolve(strict=False)))

    def _read_registry(self) -> dict[str, Any]:
        """Read `<localprod_home>/registry.json`, returning an empty index when absent."""
        if not self.registry_path.is_file():
            return {"active_project_slug": None, "projects": []}
        raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return {"active_project_slug": None, "projects": []}
        projects = raw.get("projects")
        if not isinstance(projects, list):
            projects = []
        active_slug = raw.get("active_project_slug")
        if active_slug is not None and not isinstance(active_slug, str):
            active_slug = None
        return {
            "active_project_slug": active_slug,
            "projects": projects,
        }

    def _write_registry(self, registry: dict[str, Any]) -> None:
        """Write `<localprod_home>/registry.json` (strictly metadata only; never secrets)."""
        self.localprod_home.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(registry, indent=2) + "\n"
        with self.registry_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)

    def _read_trusted_paths(self) -> list[str]:
        """Read canonical approved workspace paths from `trusted_workspaces.json`."""
        if not self.trusted_workspaces_path.is_file():
            return []
        raw = json.loads(self.trusted_workspaces_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return []
        paths = raw.get("trusted_paths")
        if not isinstance(paths, list):
            return []
        return [str(item) for item in paths if isinstance(item, str) and item.strip()]

    def _write_trusted_paths(self, paths: list[str]) -> None:
        """Persist approved canonical workspace paths to `trusted_workspaces.json`."""
        self.localprod_home.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"trusted_paths": sorted(paths)}, indent=2) + "\n"
        with self.trusted_workspaces_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)

    def is_workspace_trusted(self, path: str | Path) -> bool:
        """Return True only when `path` is explicitly approved in `trusted_workspaces.json`."""
        canonical = validate_project_path(path)
        target_key = self._norm_path_key(canonical)
        trusted_keys = {self._norm_path_key(Path(item)) for item in self._read_trusted_paths()}
        return target_key in trusted_keys

    def trust_workspace(self, path: str | Path) -> Path:
        """Explicitly approve a canonical workspace path for `PRE_START_CMD`/`START_CMD`."""
        canonical = validate_project_path(path)
        target_key = self._norm_path_key(canonical)
        existing = self._read_trusted_paths()
        existing_keys = {self._norm_path_key(Path(item)) for item in existing}
        if target_key not in existing_keys:
            existing.append(str(canonical))
            self._write_trusted_paths(existing)
        return canonical

    def _resolve_config_dir(
        self,
        mode: str,
        slug: str,
        path: str | None,
    ) -> tuple[Path, str | None]:
        """Resolve the canonical config directory for Managed Mode vs. Attach Mode."""
        valid_slug = validate_slug(slug)
        if mode == "managed":
            if path is None or not str(path).strip():
                raise ValueError("Managed Mode requires a valid project repository path.")
            canonical_repo = validate_project_path(path)
            config_dir = safe_join(canonical_repo, ".localprod")
            return config_dir, str(canonical_repo)

        canonical_path_str: str | None = None
        if path is not None and str(path).strip():
            canonical_path_str = str(validate_project_path(path))
        config_dir = safe_join(self.attach_projects_dir, valid_slug)
        return config_dir, canonical_path_str

    def _get_registry_entry(self, slug: str) -> dict[str, Any]:
        """Look up a registered project metadata entry by validated slug."""
        valid_slug = validate_slug(slug)
        registry = self._read_registry()
        for entry in registry["projects"]:
            if isinstance(entry, dict) and entry.get("slug") == valid_slug:
                return entry
        raise KeyError(f"Unknown project slug: {valid_slug}")

    def _read_secrets_file(self, config_dir: Path) -> dict[str, str]:
        """Read `.env.secrets` inside `config_dir` (empty dict if file does not exist)."""
        secrets_path = safe_join(config_dir, ENV_SECRETS_FILENAME)
        if not secrets_path.is_file():
            return {}
        return parse_env_secrets(secrets_path.read_text(encoding="utf-8"))

    def _write_secrets_file(self, config_dir: Path, secrets_map: dict[str, str]) -> Path:
        """Write `.env.secrets` with owner-only permissions and UTF-8 LF line endings."""
        secrets_path = safe_join(config_dir, ENV_SECRETS_FILENAME)
        write_owner_only_file(secrets_path, format_env_secrets(secrets_map))
        return secrets_path

    def load_project_yaml(self, project_yaml_path: Path) -> dict[str, Any]:
        """Load and security-check a portable `project.yaml` strictly via `yaml.safe_load`."""
        raw_text = project_yaml_path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(raw_text)
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected YAML mapping in {project_yaml_path}")
        assert_no_forbidden_bind_mounts(parsed)
        return parsed

    def get_active_project_slug(self) -> str | None:
        """Return the currently active project slug from `registry.json`, or `None`."""
        return self._read_registry().get("active_project_slug")

    def list_projects(self) -> list[ProjectConfig]:
        """Return all registered projects with ALL secret env var values strictly masked."""
        registry = self._read_registry()
        projects: list[ProjectConfig] = []
        for entry in registry["projects"]:
            if not isinstance(entry, dict) or "slug" not in entry:
                continue
            slug = str(entry["slug"])
            projects.append(self.get_project(slug, mask_secrets=True))
        return projects

    def get_project(self, slug: str, mask_secrets: bool = True) -> ProjectConfig:
        """Load a single project configuration, enforcing workspace trust and secret masking."""
        entry = self._get_registry_entry(slug)
        config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
        project_yaml_path = safe_join(config_dir, PROJECT_YAML_FILENAME)
        if not project_yaml_path.is_file():
            raise FileNotFoundError(
                f"Project configuration file missing for {slug!r}: {project_yaml_path}"
            )

        raw_data = self.load_project_yaml(project_yaml_path)
        project = ProjectConfig.model_validate(raw_data)

        entry_path = entry.get("path")
        effective_path = (
            project.path
            if project.path
            else (
                str(entry_path)
                if isinstance(entry_path, str) and entry_path.strip()
                else None
            )
        )
        if project.mode == "managed" and effective_path:
            trusted = self.is_workspace_trusted(effective_path)
        else:
            trusted = True

        secrets_map = {} if mask_secrets else self._read_secrets_file(config_dir)
        normalized_env: list[EnvVarItem] = []
        for item in project.env_vars:
            if item.is_secret:
                normalized_env.append(
                    EnvVarItem(
                        key=item.key,
                        value=None if mask_secrets else secrets_map.get(item.key, ""),
                        is_secret=True,
                        masked_value=MASKED_SECRET_PLACEHOLDER,
                        storage_target=".env.secrets",
                    )
                )
            else:
                normalized_env.append(
                    EnvVarItem(
                        key=item.key,
                        value=item.value if item.value is not None else "",
                        is_secret=False,
                        masked_value="",
                        storage_target="project.yaml",
                    )
                )

        return project.model_copy(
            update={
                "path": effective_path,
                "workspace_trusted": trusted,
                "env_vars": normalized_env,
            }
        )

    def register_existing_project(
        self,
        project_dir: str | Path,
        *,
        trust: bool = False,
        activate: bool = False,
    ) -> ProjectConfig:
        """Register an existing `.localprod/project.yaml` without rewriting the YAML file."""
        canonical_repo = validate_project_path(project_dir)
        config_dir = safe_join(canonical_repo, ".localprod")
        project_yaml_path = safe_join(config_dir, PROJECT_YAML_FILENAME)
        if not project_yaml_path.is_file():
            raise FileNotFoundError(
                f"Project configuration file missing: {project_yaml_path}"
            )

        raw_data = self.load_project_yaml(project_yaml_path)
        project = ProjectConfig.model_validate(raw_data)
        valid_slug = validate_slug(project.slug)

        registry = self._read_registry()
        entry_meta: dict[str, Any] = {
            "slug": valid_slug,
            "name": project.name,
            "domain": project.domain,
            "mode": project.mode,
            "config_dir": str(config_dir),
            "path": str(canonical_repo),
            "framework": project.framework,
        }
        updated_entries = [
            item
            for item in registry["projects"]
            if not (isinstance(item, dict) and item.get("slug") == valid_slug)
        ]
        updated_entries.append(entry_meta)
        registry["projects"] = updated_entries
        if activate or not registry.get("active_project_slug"):
            registry["active_project_slug"] = valid_slug
        self._write_registry(registry)

        if trust:
            self.trust_workspace(canonical_repo)

        return self.get_project(valid_slug, mask_secrets=True)

    def save_project(
        self,
        config: ProjectConfig,
        secret_updates: dict[str, str] | None = None,
    ) -> ProjectConfig:
        """Persist a project's portable `project.yaml`, `.gitignore`, `.env.secrets`, and index."""
        valid_slug = validate_slug(config.slug)
        config_dir, canonical_path_str = self._resolve_config_dir(
            config.mode,
            valid_slug,
            config.path,
        )

        # Guard against registering an existing untrusted `.localprod/project.yaml` with mounts.
        project_yaml_path = safe_join(config_dir, PROJECT_YAML_FILENAME)
        if project_yaml_path.is_file():
            self.load_project_yaml(project_yaml_path)

        config_dir.mkdir(parents=True, exist_ok=True)
        ensure_localprod_gitignore(config_dir)

        existing_secrets = self._read_secrets_file(config_dir)
        new_secrets: dict[str, str] = {}
        sanitized_env: list[EnvVarItem] = []
        seen_keys: set[str] = set()

        for item in config.env_vars:
            key = validate_env_key(item.key)
            if key in seen_keys:
                raise ValueError(f"Duplicate environment variable key: {key!r}")
            seen_keys.add(key)

            if item.is_secret:
                if item.value is not None:
                    new_secrets[key] = validate_env_value(item.value)
                elif key in existing_secrets:
                    new_secrets[key] = existing_secrets[key]
                else:
                    new_secrets[key] = ""
                sanitized_env.append(
                    EnvVarItem(
                        key=key,
                        value=None,
                        is_secret=True,
                        masked_value=MASKED_SECRET_PLACEHOLDER,
                        storage_target=".env.secrets",
                    )
                )
            else:
                plain_val = validate_env_value(item.value if item.value is not None else "")
                sanitized_env.append(
                    EnvVarItem(
                        key=key,
                        value=plain_val,
                        is_secret=False,
                        masked_value="",
                        storage_target="project.yaml",
                    )
                )

        if secret_updates:
            for raw_key, raw_val in secret_updates.items():
                key = validate_env_key(raw_key)
                valid_val = validate_env_value(raw_val)
                new_secrets[key] = valid_val
                if key not in seen_keys:
                    seen_keys.add(key)
                    sanitized_env.append(
                        EnvVarItem(
                            key=key,
                            value=None,
                            is_secret=True,
                            masked_value=MASKED_SECRET_PLACEHOLDER,
                            storage_target=".env.secrets",
                        )
                    )
                else:
                    sanitized_env = [
                        (
                            EnvVarItem(
                                key=key,
                                value=None,
                                is_secret=True,
                                masked_value=MASKED_SECRET_PLACEHOLDER,
                                storage_target=".env.secrets",
                            )
                            if env.key == key
                            else env
                        )
                        for env in sanitized_env
                    ]

        secrets_path = safe_join(config_dir, ENV_SECRETS_FILENAME)
        if new_secrets or secrets_path.is_file():
            self._write_secrets_file(config_dir, new_secrets)

        # Never persist workspace_trusted=True in portable Git-committed project.yaml for Managed.
        portable_config = config.model_copy(
            update={
                "slug": valid_slug,
                "path": canonical_path_str,
                "workspace_trusted": False if config.mode == "managed" else True,
                "env_vars": sanitized_env,
            }
        )
        yaml_payload = portable_config.model_dump(mode="json")
        yaml_text = yaml.safe_dump(yaml_payload, sort_keys=False, allow_unicode=True)
        with project_yaml_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(yaml_text)

        registry = self._read_registry()
        entry_meta: dict[str, Any] = {
            "slug": valid_slug,
            "name": portable_config.name,
            "domain": portable_config.domain,
            "mode": portable_config.mode,
            "config_dir": str(config_dir),
            "path": canonical_path_str,
            "framework": portable_config.framework,
        }
        updated_entries = [
            item
            for item in registry["projects"]
            if not (isinstance(item, dict) and item.get("slug") == valid_slug)
        ]
        updated_entries.append(entry_meta)
        registry["projects"] = updated_entries
        if not registry.get("active_project_slug"):
            registry["active_project_slug"] = valid_slug
        self._write_registry(registry)

        return self.get_project(valid_slug, mask_secrets=True)

    def delete_project(self, slug: str) -> str | None:
        """Unregister a project from `registry.json` without deleting user repo files."""
        valid_slug = validate_slug(slug)
        registry = self._read_registry()
        remaining = [
            item
            for item in registry["projects"]
            if not (isinstance(item, dict) and item.get("slug") == valid_slug)
        ]
        if len(remaining) == len(registry["projects"]):
            raise KeyError(f"Unknown project slug: {valid_slug}")

        registry["projects"] = remaining
        if registry.get("active_project_slug") == valid_slug:
            registry["active_project_slug"] = (
                str(remaining[0]["slug"]) if remaining and isinstance(remaining[0], dict) else None
            )
        self._write_registry(registry)
        return registry["active_project_slug"]

    def set_active_project(self, slug: str) -> str:
        """Switch `active_project_slug` in `registry.json` to an existing registered project."""
        valid_slug = validate_slug(slug)
        registry = self._read_registry()
        if not any(
            isinstance(item, dict) and item.get("slug") == valid_slug
            for item in registry["projects"]
        ):
            raise KeyError(f"Unknown project slug: {valid_slug}")
        registry["active_project_slug"] = valid_slug
        self._write_registry(registry)
        return valid_slug

    def trust_project_workspace(self, slug: str) -> ProjectConfig:
        """Approve workspace trust for `slug` and return its refreshed masked config."""
        project = self.get_project(slug, mask_secrets=True)
        if project.mode == "managed" and project.path:
            self.trust_workspace(project.path)
        return self.get_project(slug, mask_secrets=True)

    def read_secret_keys(self, slug: str) -> list[str]:
        """Return sorted secret variable key names from `.env.secrets` (never values)."""
        entry = self._get_registry_entry(slug)
        config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
        return sorted(self._read_secrets_file(config_dir).keys())

    def reveal_secret(self, slug: str, key: str) -> str:
        """Return the cleartext value for a single secret key from `.env.secrets`."""
        entry = self._get_registry_entry(slug)
        valid_key = validate_env_key(key)
        config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
        secrets_map = self._read_secrets_file(config_dir)
        if valid_key not in secrets_map:
            raise KeyError(f"Secret key {valid_key!r} not found for project {slug!r}")
        return secrets_map[valid_key]

    def upsert_env_var(
        self,
        slug: str,
        key: str,
        value: str | None,
        is_secret: bool,
    ) -> ProjectConfig:
        """Create, update, or migrate an env var between `project.yaml` and `.env.secrets`."""
        valid_key = validate_env_key(key)
        entry = self._get_registry_entry(slug)
        config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
        existing_secrets = self._read_secrets_file(config_dir)
        project = self.get_project(slug, mask_secrets=True)

        existing_item = next((item for item in project.env_vars if item.key == valid_key), None)
        other_items = [item for item in project.env_vars if item.key != valid_key]

        secret_updates: dict[str, str] | None = None
        if is_secret:
            if value is not None:
                resolved_secret = validate_env_value(value)
            elif existing_item is not None and not existing_item.is_secret:
                resolved_secret = validate_env_value(existing_item.value or "")
            else:
                resolved_secret = existing_secrets.get(valid_key, "")
            new_item = EnvVarItem(
                key=valid_key,
                value=None,
                is_secret=True,
                masked_value=MASKED_SECRET_PLACEHOLDER,
                storage_target=".env.secrets",
            )
            secret_updates = {valid_key: resolved_secret}
        else:
            if value is not None:
                resolved_plain = validate_env_value(value)
            elif existing_item is not None and existing_item.is_secret:
                resolved_plain = validate_env_value(existing_secrets.get(valid_key, ""))
            elif existing_item is not None:
                resolved_plain = validate_env_value(existing_item.value or "")
            else:
                resolved_plain = ""
            new_item = EnvVarItem(
                key=valid_key,
                value=resolved_plain,
                is_secret=False,
                masked_value="",
                storage_target="project.yaml",
            )

        updated_env = list(other_items)
        if existing_item is not None:
            # Preserve original row ordering when updating an existing variable.
            updated_env = [
                new_item if item.key == valid_key else item for item in project.env_vars
            ]
        else:
            updated_env.append(new_item)

        updated_project = project.model_copy(update={"env_vars": updated_env})
        return self.save_project(updated_project, secret_updates=secret_updates)

    def remove_env_var(self, slug: str, key: str) -> ProjectConfig:
        """Delete an environment variable from both `project.yaml` and `.env.secrets`."""
        valid_key = validate_env_key(key)
        entry = self._get_registry_entry(slug)
        config_dir = Path(str(entry["config_dir"])).expanduser().resolve(strict=False)
        existing_secrets = self._read_secrets_file(config_dir)
        project = self.get_project(slug, mask_secrets=True)

        remaining_env = [item for item in project.env_vars if item.key != valid_key]
        if len(remaining_env) == len(project.env_vars) and valid_key not in existing_secrets:
            raise KeyError(f"Environment variable {valid_key!r} not found for project {slug!r}")

        updated_project = project.model_copy(update={"env_vars": remaining_env})
        return self.save_project(updated_project)
