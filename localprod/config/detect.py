"""Framework, packaging, and custom Dockerfile detector plus Dockerfile.prod generator."""

from __future__ import annotations

import json
import re
import shlex
import tomllib
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import Field

from localprod.config.paths import safe_join
from localprod.models import APT_PACKAGE_PATTERN, LocalProdModel

FrameworkName = Literal["wagtail", "django", "flask", "fastapi", "node", "go", "unknown"]
PackagerName = Literal["uv", "poetry", "pyproject", "requirements", "npm", "go_mod", "unknown"]

_MAX_READ_BYTES: Final[int] = 256 * 1024
_MAX_REQUIREMENTS_FILES: Final[int] = 10
_SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)
_DJANGO_SETTINGS_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"""DJANGO_SETTINGS_MODULE["']?\s*,\s*["']([A-Za-z_][A-Za-z0-9_.]*)["']"""
)
_REQ_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_FASTAPI_IMPORT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:from\s+fastapi\s+import|import\s+fastapi|\bFastAPI\s*\()"
)
_FLASK_IMPORT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:from\s+flask\s+import|import\s+flask|\bFlask\s*\()"
)
_SHELL_META_CHARS: Final[tuple[str, ...]] = ("&&", "||", ";", "|", "$", ">", "<", "`")

REQUIRED_DOCKERIGNORE_ENTRIES: Final[tuple[str, ...]] = (
    ".venv",
    ".git",
    ".localprod/.env.secrets",
    "history",
    "recordings/files",
    "__pycache__",
    "*.pyc",
    "node_modules",
)

UV_IMAGE: Final[str] = "ghcr.io/astral-sh/uv:0.6"
PYTHON_BASE_IMAGE: Final[str] = "python:3.12-slim"
NODE_BASE_IMAGE: Final[str] = "node:22-slim"
GO_BUILDER_IMAGE: Final[str] = "golang:1.23-alpine"
ALPINE_RUNTIME_IMAGE: Final[str] = "alpine:3.21"
DEBIAN_RUNTIME_IMAGE: Final[str] = "debian:bookworm-slim"
_DEBIAN_APPUSER_RUN: Final[str] = (
    "RUN groupadd --system appuser && useradd --system --gid appuser --create-home appuser"
)
_DJANGO_PRE_START_CMD: Final[str] = (
    "python manage.py migrate --noinput && python manage.py collectstatic --noinput"
)


class DetectionResult(LocalProdModel):
    """Result of inspecting a local repository for framework, packager, and build settings."""

    framework: FrameworkName = Field(default="unknown", description="Detected web framework.")
    packager: PackagerName = Field(default="unknown", description="Detected dependency manager.")
    custom_dockerfile: bool = Field(
        default=False,
        description="True if a user-authored Dockerfile was found in the repository root.",
    )
    suggested_port: int = Field(
        default=8000,
        ge=1,
        le=65535,
        description="Recommended internal application listening port.",
    )
    pre_start_cmd: str = Field(
        default="",
        description="Suggested pre-start command (e.g. migrations and collectstatic).",
    )
    start_cmd: str = Field(
        default="",
        description="Suggested production server startup command.",
    )
    health_path: str = Field(
        default="/health",
        description="Suggested lightweight healthcheck HTTP path.",
    )
    wsgi_or_asgi_module: str = Field(
        default="",
        description="Discovered WSGI or ASGI entrypoint string (e.g. config.wsgi:application).",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Non-fatal detection caveats or missing entrypoint hints.",
    )


def validate_apt_packages(packages: list[str]) -> list[str]:
    """Validate and deduplicate Debian apt package names against the strict allowlist regex.

    Raises:
        ValueError: If any entry is not a string or fails `^[a-z0-9][a-z0-9+.-]*$`.
    """
    validated: list[str] = []
    seen: set[str] = set()
    for pkg in packages:
        if not isinstance(pkg, str) or not pkg or not APT_PACKAGE_PATTERN.fullmatch(pkg):
            raise ValueError(
                f"Invalid apt package name {pkg!r}: must match {APT_PACKAGE_PATTERN.pattern}"
            )
        if pkg not in seen:
            seen.add(pkg)
            validated.append(pkg)
    return validated


def _read_text_bounded(path: Path, max_bytes: int = _MAX_READ_BYTES) -> str:
    """Read up to `max_bytes` of UTF-8 text from `path` without executing or loading huge files."""
    with path.open("rb") as handle:
        raw = handle.read(max_bytes)
    return raw.decode("utf-8", errors="ignore")


def _normalize_dep_name(raw: str) -> str:
    """Extract and normalize a Python distribution name from a requirement spec line."""
    match = _REQ_NAME_PATTERN.match(raw)
    if not match:
        return ""
    return match.group(1).lower().replace("_", "-")


def _collect_requirements_deps(project_dir: Path, warnings: list[str]) -> tuple[set[str], bool]:
    """Collect normalized package names from `requirements*.txt` files (bounded)."""
    candidates: list[Path] = []
    root_req = project_dir / "requirements.txt"
    if root_req.is_file():
        candidates.append(root_req)

    for pattern in ("requirements-*.txt", "requirements_*.txt"):
        for match in sorted(project_dir.glob(pattern)):
            if match.is_file() and match not in candidates:
                candidates.append(match)

    req_dir = project_dir / "requirements"
    if req_dir.is_dir():
        for match in sorted(req_dir.glob("*.txt")):
            if match.is_file() and match not in candidates:
                candidates.append(match)

    deps: set[str] = set()
    for req_file in candidates[:_MAX_REQUIREMENTS_FILES]:
        try:
            text = _read_text_bounded(req_file)
        except OSError as exc:
            warnings.append(f"Could not read {req_file.name}: {exc}")
            continue
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            name = _normalize_dep_name(line)
            if name:
                deps.add(name)

    return deps, len(candidates) > 0


def _extract_pyproject_strings(items: Any, deps: set[str]) -> None:
    """Extract normalized dependency names from a list of PEP 508 requirement strings."""
    if not isinstance(items, list):
        return
    for item in items:
        if isinstance(item, str):
            name = _normalize_dep_name(item)
            if name:
                deps.add(name)


def _collect_pyproject_deps(project_dir: Path, warnings: list[str]) -> tuple[set[str], bool]:
    """Parse `pyproject.toml` safely via `tomllib` and extract declared Python dependencies."""
    pyproject_path = project_dir / "pyproject.toml"
    if not pyproject_path.is_file():
        return set(), False

    try:
        raw_text = _read_text_bounded(pyproject_path)
    except OSError as exc:
        warnings.append(f"Could not read pyproject.toml: {exc}")
        return set(), True

    deps: set[str] = set()
    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(f"Failed to parse pyproject.toml as valid TOML: {exc}")
        return deps, True

    project_table = data.get("project")
    if isinstance(project_table, dict):
        _extract_pyproject_strings(project_table.get("dependencies"), deps)
        optional_deps = project_table.get("optional-dependencies")
        if isinstance(optional_deps, dict):
            for group_items in optional_deps.values():
                _extract_pyproject_strings(group_items, deps)

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_items in dep_groups.values():
            _extract_pyproject_strings(group_items, deps)

    tool_table = data.get("tool")
    poetry_table = tool_table.get("poetry") if isinstance(tool_table, dict) else None
    if isinstance(poetry_table, dict):
        poetry_deps = poetry_table.get("dependencies")
        if isinstance(poetry_deps, dict):
            for key in poetry_deps:
                norm = _normalize_dep_name(str(key))
                if norm and norm != "python":
                    deps.add(norm)
        poetry_groups = poetry_table.get("group")
        if isinstance(poetry_groups, dict):
            for group_cfg in poetry_groups.values():
                if isinstance(group_cfg, dict) and isinstance(group_cfg.get("dependencies"), dict):
                    for key in group_cfg["dependencies"]:
                        norm = _normalize_dep_name(str(key))
                        if norm:
                            deps.add(norm)

    return deps, True


def _detect_custom_dockerfile(project_dir: Path) -> bool:
    """Return True if a user-authored root `Dockerfile` exists (ignoring `Dockerfile.prod`)."""
    try:
        for entry in project_dir.iterdir():
            if entry.is_file() and entry.name == "Dockerfile":
                return True
    except OSError:
        return False
    return False


def _discover_django_wsgi(project_dir: Path) -> str:
    """Discover a Django/Wagtail WSGI module string from `*/wsgi.py` or `manage.py`."""
    try:
        for child in sorted(project_dir.iterdir()):
            if not child.is_dir() or child.name in _SKIP_DIRS or child.name.startswith("."):
                continue
            is_pkg = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", child.name) is not None
            if (child / "wsgi.py").is_file() and is_pkg:
                return f"{child.name}.wsgi:application"
    except OSError:
        pass

    manage_py = project_dir / "manage.py"
    if manage_py.is_file():
        try:
            text = _read_text_bounded(manage_py)
        except OSError:
            return "config.wsgi:application"
        match = _DJANGO_SETTINGS_PATTERN.search(text)
        if match:
            settings_mod = match.group(1)
            if ".settings" in settings_mod:
                root_pkg = settings_mod.split(".settings", 1)[0]
                return f"{root_pkg}.wsgi:application"
            if "." in settings_mod:
                root_pkg = settings_mod.rsplit(".", 1)[0]
                return f"{root_pkg}.wsgi:application"

    return "config.wsgi:application"


def _file_matches_pattern(path: Path, pattern: re.Pattern[str]) -> bool:
    """Return True when `path` exists as a file and its bounded contents match `pattern`."""
    if not path.is_file():
        return False
    try:
        return bool(pattern.search(_read_text_bounded(path)))
    except OSError:
        return False


def _detect_python_packager(
    project_dir: Path,
    *,
    has_pyproject: bool,
    has_requirements: bool,
) -> PackagerName:
    """Detect Python packager in strict priority: uv.lock > poetry.lock > pyproject > reqs."""
    if (project_dir / "uv.lock").is_file():
        return "uv"
    if (project_dir / "poetry.lock").is_file():
        return "poetry"
    if has_pyproject:
        return "pyproject"
    if has_requirements:
        return "requirements"
    return "unknown"


def _read_package_json(project_dir: Path, warnings: list[str]) -> dict[str, Any] | None:
    """Safely read and parse `package.json` if present."""
    pkg_json = project_dir / "package.json"
    if not pkg_json.is_file():
        return None
    try:
        data = json.loads(_read_text_bounded(pkg_json))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"Could not parse package.json: {exc}")
        return {}
    return data if isinstance(data, dict) else {}


def detect_project(project_dir: Path) -> DetectionResult:
    """Safely inspect `project_dir` without executing repository code.

    Raises:
        FileNotFoundError: If `project_dir` does not exist.
        ValueError: If `project_dir` is not a directory.
    """
    resolved_dir = Path(project_dir).expanduser().resolve(strict=False)
    if not resolved_dir.exists():
        raise FileNotFoundError(f"Project directory does not exist: {resolved_dir}")
    if not resolved_dir.is_dir():
        raise ValueError(f"Project path is not a directory: {resolved_dir}")

    warnings: list[str] = []
    custom_dockerfile = _detect_custom_dockerfile(resolved_dir)
    if custom_dockerfile:
        warnings.append(
            "Custom root Dockerfile detected; LocalProd can build it or generate Dockerfile.prod."
        )

    req_deps, has_requirements = _collect_requirements_deps(resolved_dir, warnings)
    pyproject_deps, has_pyproject = _collect_pyproject_deps(resolved_dir, warnings)
    python_deps = req_deps | pyproject_deps
    has_manage_py = (resolved_dir / "manage.py").is_file()
    py_packager = _detect_python_packager(
        resolved_dir,
        has_pyproject=has_pyproject,
        has_requirements=has_requirements,
    )

    main_py = resolved_dir / "main.py"
    app_main_py = resolved_dir / "app" / "main.py"
    app_py = resolved_dir / "app.py"
    wsgi_py = resolved_dir / "wsgi.py"

    # 1. Wagtail
    if "wagtail" in python_deps:
        wsgi_mod = _discover_django_wsgi(resolved_dir)
        if not has_manage_py:
            warnings.append("Wagtail dependency detected, but manage.py was not found at root.")
        return DetectionResult(
            framework="wagtail",
            packager=py_packager,
            custom_dockerfile=custom_dockerfile,
            suggested_port=8000,
            pre_start_cmd=_DJANGO_PRE_START_CMD,
            start_cmd=f"gunicorn {wsgi_mod} --bind 0.0.0.0:8000 --workers 2 --timeout 60",
            health_path="/health/",
            wsgi_or_asgi_module=wsgi_mod,
            warnings=warnings,
        )

    # 2. Django
    if "django" in python_deps:
        wsgi_mod = _discover_django_wsgi(resolved_dir)
        if not has_manage_py:
            warnings.append("Django dependency detected, but manage.py was not found at root.")
        return DetectionResult(
            framework="django",
            packager=py_packager,
            custom_dockerfile=custom_dockerfile,
            suggested_port=8000,
            pre_start_cmd=_DJANGO_PRE_START_CMD,
            start_cmd=f"gunicorn {wsgi_mod} --bind 0.0.0.0:8000 --workers 2 --timeout 60",
            health_path="/health/",
            wsgi_or_asgi_module=wsgi_mod,
            warnings=warnings,
        )

    # 3. FastAPI
    if (
        "fastapi" in python_deps
        or _file_matches_pattern(main_py, _FASTAPI_IMPORT_PATTERN)
        or _file_matches_pattern(app_main_py, _FASTAPI_IMPORT_PATTERN)
    ):
        asgi_mod = "app.main:app" if app_main_py.is_file() else "main:app"
        return DetectionResult(
            framework="fastapi",
            packager=py_packager,
            custom_dockerfile=custom_dockerfile,
            suggested_port=8000,
            pre_start_cmd="",
            start_cmd=f"uvicorn {asgi_mod} --host 0.0.0.0 --port 8000 --workers 2",
            health_path="/health",
            wsgi_or_asgi_module=asgi_mod,
            warnings=warnings,
        )

    # 4. Flask
    if (
        "flask" in python_deps
        or _file_matches_pattern(app_py, _FLASK_IMPORT_PATTERN)
        or _file_matches_pattern(wsgi_py, _FLASK_IMPORT_PATTERN)
    ):
        wsgi_mod = "wsgi:app" if wsgi_py.is_file() else "app:app"
        return DetectionResult(
            framework="flask",
            packager=py_packager,
            custom_dockerfile=custom_dockerfile,
            suggested_port=8000,
            pre_start_cmd="",
            start_cmd=f"gunicorn {wsgi_mod} --bind 0.0.0.0:8000 --workers 2 --timeout 60",
            health_path="/health",
            wsgi_or_asgi_module=wsgi_mod,
            warnings=warnings,
        )

    # 5. Node.js
    pkg_json_data = _read_package_json(resolved_dir, warnings)
    if pkg_json_data is not None:
        scripts = pkg_json_data.get("scripts")
        if not isinstance(scripts, dict) or not scripts.get("start"):
            warnings.append("package.json has no 'start' script; verify start_cmd before launch.")
        return DetectionResult(
            framework="node",
            packager="npm",
            custom_dockerfile=custom_dockerfile,
            suggested_port=3000,
            pre_start_cmd="",
            start_cmd="npm start",
            health_path="/health",
            wsgi_or_asgi_module="",
            warnings=warnings,
        )

    # 6. Go
    if (resolved_dir / "go.mod").is_file():
        return DetectionResult(
            framework="go",
            packager="go_mod",
            custom_dockerfile=custom_dockerfile,
            suggested_port=8080,
            pre_start_cmd="",
            start_cmd="./server",
            health_path="/health",
            wsgi_or_asgi_module="",
            warnings=warnings,
        )

    # 7. Unknown fallback
    warnings.append(
        "No supported framework manifest detected; configure start_cmd and port manually."
    )
    return DetectionResult(
        framework="unknown",
        packager=py_packager,
        custom_dockerfile=custom_dockerfile,
        suggested_port=8000,
        pre_start_cmd="",
        start_cmd="",
        health_path="/health",
        wsgi_or_asgi_module="",
        warnings=warnings,
    )


def _render_apt_block(validated_apt: list[str]) -> list[str]:
    """Render Debian `apt-get install` instructions only when packages are non-empty."""
    if not validated_apt:
        return []
    lines = [
        "RUN apt-get update \\",
        "    && apt-get install -y --no-install-recommends \\",
    ]
    for pkg in validated_apt:
        lines.append(f"        {pkg} \\")
    lines.append("    && rm -rf /var/lib/apt/lists/*")
    lines.append("")
    return lines


def _format_cmd_instruction(start_cmd: str) -> list[str]:
    """Format `CMD` in exec-form for clean SIGTERM handling, falling back to `sh -c`."""
    cleaned = start_cmd.strip()
    if not cleaned:
        return [
            "# Configure start_cmd in .localprod/project.yaml before building.",
            'CMD ["sh", "-c", "echo \'Missing start_cmd\' && exit 1"]',
        ]
    if any(token in cleaned for token in _SHELL_META_CHARS):
        return [
            "# Uses sh -c because start_cmd contains shell operators or env expansion.",
            f"CMD {json.dumps(['sh', '-c', cleaned])}",
        ]
    try:
        argv = shlex.split(cleaned)
    except ValueError:
        return [
            "# Uses sh -c because start_cmd could not be split into exec-form argv.",
            f"CMD {json.dumps(['sh', '-c', cleaned])}",
        ]
    return [f"CMD {json.dumps(argv)}"]


def _default_start_cmd(detection: DetectionResult, port: int) -> str:
    """Resolve a sensible fallback start command for the detected framework and port."""
    if detection.start_cmd.strip():
        return detection.start_cmd.strip()
    if detection.framework == "node":
        return "npm start"
    if detection.framework == "go":
        return "./server"
    if detection.framework == "fastapi":
        module = detection.wsgi_or_asgi_module or "main:app"
        return f"uvicorn {module} --host 0.0.0.0 --port {port} --workers 2"
    if detection.framework in {"wagtail", "django", "flask"}:
        module = detection.wsgi_or_asgi_module or "config.wsgi:application"
        return f"gunicorn {module} --bind 0.0.0.0:{port} --workers 2 --timeout 60"
    return ""


def render_dockerfile_prod(
    detection: DetectionResult,
    apt_packages: list[str] | None = None,
    app_port: int | None = None,
    start_cmd: str | None = None,
) -> str:
    """Render a non-root production `Dockerfile.prod` with UTF-8 LF line endings."""
    validated_apt = validate_apt_packages(apt_packages or [])
    port = app_port if app_port is not None else detection.suggested_port
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"Invalid app_port {port!r}: must be between 1 and 65535.")

    resolved_cmd = (
        start_cmd.strip()
        if start_cmd is not None and start_cmd.strip()
        else _default_start_cmd(detection, port)
    )
    apt_lines = _render_apt_block(validated_apt)
    cmd_lines = _format_cmd_instruction(resolved_cmd)

    lines: list[str] = [
        "# Generated by LocalProd — non-root production container build.",
        f"# Framework: {detection.framework} | Packager: {detection.packager}",
        "",
    ]

    if detection.framework == "node" or detection.packager == "npm":
        lines.extend(
            [
                f"FROM {NODE_BASE_IMAGE}",
                "",
                "ENV NODE_ENV=production",
                "",
                *apt_lines,
                _DEBIAN_APPUSER_RUN,
                "WORKDIR /app",
                "",
                "COPY package*.json ./",
                (
                    "RUN if [ -f package-lock.json ]; then npm ci --omit=dev; "
                    "else npm install --omit=dev; fi"
                ),
                "COPY --chown=appuser:appuser . .",
                "",
                "USER appuser",
                f"EXPOSE {port}",
                *cmd_lines,
            ]
        )
    elif detection.framework == "go" or detection.packager == "go_mod":
        lines.extend(
            [
                f"FROM {GO_BUILDER_IMAGE} AS builder",
                "WORKDIR /src",
                "COPY go.mod go.sum* ./",
                "RUN go mod download",
                "COPY . .",
                "RUN CGO_ENABLED=0 GOOS=linux go build -o /out/server .",
                "",
            ]
        )
        if validated_apt:
            lines.extend(
                [
                    f"FROM {DEBIAN_RUNTIME_IMAGE}",
                    "",
                    *apt_lines,
                    _DEBIAN_APPUSER_RUN,
                ]
            )
        else:
            lines.extend(
                [
                    f"FROM {ALPINE_RUNTIME_IMAGE}",
                    "",
                    "RUN addgroup -S appuser && adduser -S appuser -G appuser",
                ]
            )
        lines.extend(
            [
                "WORKDIR /app",
                "COPY --from=builder --chown=appuser:appuser /out/server /app/server",
                "",
                "USER appuser",
                f"EXPOSE {port}",
                *cmd_lines,
            ]
        )
    elif detection.packager == "uv":
        lines.extend(
            [
                f"FROM {PYTHON_BASE_IMAGE}",
                f"COPY --from={UV_IMAGE} /uv /uvx /bin/",
                "",
                "ENV UV_NO_DEV=1 \\",
                "    UV_COMPILE_BYTECODE=1 \\",
                "    UV_LINK_MODE=copy \\",
                '    PATH="/app/.venv/bin:$PATH" \\',
                "    PYTHONDONTWRITEBYTECODE=1 \\",
                "    PYTHONUNBUFFERED=1",
                "",
                *apt_lines,
                _DEBIAN_APPUSER_RUN,
                "WORKDIR /app",
                "",
                "COPY pyproject.toml uv.lock ./",
                "RUN uv sync --locked --no-install-project",
                "COPY --chown=appuser:appuser . .",
                "RUN uv sync --locked",
                "",
                "USER appuser",
                f"EXPOSE {port}",
                *cmd_lines,
            ]
        )
    elif detection.packager == "poetry":
        lines.extend(
            [
                f"FROM {PYTHON_BASE_IMAGE}",
                "",
                "ENV POETRY_VIRTUALENVS_CREATE=false \\",
                "    POETRY_NO_INTERACTION=1 \\",
                "    PYTHONDONTWRITEBYTECODE=1 \\",
                "    PYTHONUNBUFFERED=1",
                "",
                *apt_lines,
                "RUN pip install --no-cache-dir poetry",
                _DEBIAN_APPUSER_RUN,
                "WORKDIR /app",
                "",
                "COPY pyproject.toml poetry.lock ./",
                "RUN poetry install --only main --no-root --no-interaction --no-ansi",
                "COPY --chown=appuser:appuser . .",
                "",
                "USER appuser",
                f"EXPOSE {port}",
                *cmd_lines,
            ]
        )
    elif detection.packager == "pyproject":
        lines.extend(
            [
                f"FROM {PYTHON_BASE_IMAGE}",
                "",
                "ENV PYTHONDONTWRITEBYTECODE=1 \\",
                "    PYTHONUNBUFFERED=1",
                "",
                *apt_lines,
                _DEBIAN_APPUSER_RUN,
                "WORKDIR /app",
                "",
                "COPY pyproject.toml ./",
                "COPY --chown=appuser:appuser . .",
                "RUN pip install --no-cache-dir .",
                "",
                "USER appuser",
                f"EXPOSE {port}",
                *cmd_lines,
            ]
        )
    else:
        lines.extend(
            [
                f"FROM {PYTHON_BASE_IMAGE}",
                "",
                "ENV PYTHONDONTWRITEBYTECODE=1 \\",
                "    PYTHONUNBUFFERED=1",
                "",
                *apt_lines,
                _DEBIAN_APPUSER_RUN,
                "WORKDIR /app",
                "",
                "COPY requirements.txt ./",
                "RUN pip install --no-cache-dir -r requirements.txt",
                "COPY --chown=appuser:appuser . .",
                "",
                "USER appuser",
                f"EXPOSE {port}",
                *cmd_lines,
            ]
        )

    return "\n".join(lines) + "\n"


def render_dockerignore(existing_content: str = "") -> str:
    """Merge LocalProd's required secret/cache exclusions into `.dockerignore` text (LF)."""
    existing_lines = existing_content.splitlines() if existing_content else []
    present = {line.strip().rstrip("/") for line in existing_lines if line.strip()}
    merged = list(existing_lines)
    for entry in REQUIRED_DOCKERIGNORE_ENTRIES:
        if entry.rstrip("/") not in present:
            merged.append(entry)
            present.add(entry.rstrip("/"))
    return "\n".join(merged) + "\n"


def write_build_files(
    project_dir: Path,
    detection: DetectionResult,
    *,
    apt_packages: list[str] | None = None,
    app_port: int | None = None,
    start_cmd: str | None = None,
) -> dict[str, Path]:
    """Write `Dockerfile.prod` and `.dockerignore` safely inside `project_dir` (UTF-8 LF)."""
    resolved_dir = Path(project_dir).expanduser().resolve(strict=False)
    if not resolved_dir.is_dir():
        raise ValueError(f"Project directory does not exist: {resolved_dir}")

    dockerfile_content = render_dockerfile_prod(
        detection,
        apt_packages=apt_packages,
        app_port=app_port,
        start_cmd=start_cmd,
    )
    dockerfile_path = safe_join(resolved_dir, "Dockerfile.prod")
    dockerignore_path = safe_join(resolved_dir, ".dockerignore")

    existing_ignore = ""
    if dockerignore_path.is_file():
        existing_ignore = _read_text_bounded(dockerignore_path)
    dockerignore_content = render_dockerignore(existing_ignore)

    with dockerfile_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(dockerfile_content)
    with dockerignore_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(dockerignore_content)

    return {
        "dockerfile_prod": dockerfile_path,
        "dockerignore": dockerignore_path,
    }
