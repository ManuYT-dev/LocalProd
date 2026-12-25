"""FastAPI routes for framework/packaging detection, presets, and Dockerfile.prod previews."""

from __future__ import annotations

from pathlib import Path
from typing import Final

import yaml
from fastapi import APIRouter, Body, Depends, HTTPException, status
from pydantic import Field

from localprod.api.security import require_auth
from localprod.config.detect import (
    DetectionResult,
    FrameworkName,
    PackagerName,
    detect_project,
    render_dockerfile_prod,
    render_dockerignore,
    validate_apt_packages,
)
from localprod.config.paths import validate_project_path
from localprod.models import LocalProdModel

PRESETS_DIR: Final[Path] = Path(__file__).resolve().parent.parent.parent.parent / "presets"
BUILTIN_PRESET_NAMES: Final[tuple[str, ...]] = ("wagtail", "django", "flask", "fastapi")

router = APIRouter(prefix="/api", tags=["detect"])


class DetectRequest(LocalProdModel):
    """Request body for repository framework/packager detection."""

    path: str = Field(min_length=1, description="Target repository path to inspect.")


class FrameworkPreset(LocalProdModel):
    """Built-in framework preset loaded safely from `presets/*.yaml`."""

    framework: FrameworkName
    app_port: int = Field(ge=1, le=65535)
    workers: int = Field(ge=1, le=128)
    health_path: str = Field(min_length=1)
    pre_start_cmd: str = ""
    start_cmd: str = ""
    max_upload_mb: int = Field(ge=1, le=4096)
    apt_packages: list[str] = Field(default_factory=list)
    profiles: list[str] = Field(default_factory=list)


class PresetsListResponse(LocalProdModel):
    """Response listing LocalProd's built-in framework presets."""

    presets: list[FrameworkPreset]


class DockerfilePreviewRequest(LocalProdModel):
    """Request body for rendering a non-root `Dockerfile.prod` preview."""

    path: str | None = Field(
        default=None,
        description="Optional repository path to auto-detect before rendering.",
    )
    framework: FrameworkName | None = Field(
        default=None,
        description="Optional framework override when path is omitted.",
    )
    packager: PackagerName | None = Field(
        default=None,
        description="Optional packager override when path is omitted.",
    )
    apt_packages: list[str] = Field(
        default_factory=list,
        description="Validated Debian apt package names to install.",
    )
    app_port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="Optional application port override.",
    )
    start_cmd: str | None = Field(
        default=None,
        description="Optional startup command override.",
    )


class DockerfilePreviewResponse(LocalProdModel):
    """Rendered `Dockerfile.prod` and `.dockerignore` preview payload."""

    framework: FrameworkName
    packager: PackagerName
    custom_dockerfile: bool
    apt_packages: list[str]
    dockerfile: str
    dockerignore: str


def load_builtin_presets(presets_dir: Path = PRESETS_DIR) -> list[FrameworkPreset]:
    """Load the 4 built-in framework presets strictly via `yaml.safe_load`."""
    presets: list[FrameworkPreset] = []
    for name in BUILTIN_PRESET_NAMES:
        preset_path = presets_dir / f"{name}.yaml"
        if not preset_path.is_file():
            continue
        raw = yaml.safe_load(preset_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Expected YAML mapping in preset {preset_path}")
        preset = FrameworkPreset.model_validate(raw)
        validate_apt_packages(preset.apt_packages)
        presets.append(preset)
    return presets


@router.post(
    "/detect",
    response_model=DetectionResult,
    dependencies=[Depends(require_auth)],
)
async def detect_repository(
    payload: DetectRequest = Body(...),  # noqa: B008
) -> DetectionResult:
    """Detect framework, packager, and custom Dockerfile inside a validated repo path."""
    try:
        canonical = validate_project_path(payload.path)
        return detect_project(canonical)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/presets", response_model=PresetsListResponse)
async def list_presets() -> PresetsListResponse:
    """Return built-in framework presets loaded via `yaml.safe_load`."""
    return PresetsListResponse(presets=load_builtin_presets())


@router.post(
    "/detect/dockerfile-preview",
    response_model=DockerfilePreviewResponse,
    dependencies=[Depends(require_auth)],
)
async def preview_dockerfile_prod(
    payload: DockerfilePreviewRequest = Body(...),  # noqa: B008
) -> DockerfilePreviewResponse:
    """Render a `Dockerfile.prod` and `.dockerignore` preview with strict apt validation."""
    try:
        validated_apt = validate_apt_packages(payload.apt_packages)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    try:
        if payload.path is not None and payload.path.strip():
            canonical = validate_project_path(payload.path)
            detection = detect_project(canonical)
            if payload.framework is not None or payload.packager is not None:
                detection = detection.model_copy(
                    update={
                        "framework": payload.framework or detection.framework,
                        "packager": payload.packager or detection.packager,
                    }
                )
        else:
            framework = payload.framework or "unknown"
            default_port = 3000 if framework == "node" else 8080 if framework == "go" else 8000
            default_packager: PackagerName = (
                "npm" if framework == "node" else "go_mod" if framework == "go" else "requirements"
            )
            detection = DetectionResult(
                framework=framework,
                packager=payload.packager or default_packager,
                suggested_port=default_port,
            )

        dockerfile = render_dockerfile_prod(
            detection,
            apt_packages=validated_apt,
            app_port=payload.app_port,
            start_cmd=payload.start_cmd,
        )
        dockerignore = render_dockerignore()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return DockerfilePreviewResponse(
        framework=detection.framework,
        packager=detection.packager,
        custom_dockerfile=detection.custom_dockerfile,
        apt_packages=validated_apt,
        dockerfile=dockerfile,
        dockerignore=dockerignore,
    )
