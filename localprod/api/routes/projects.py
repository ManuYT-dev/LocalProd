"""FastAPI routes for managing LocalProd projects, workspace trust, and secret-split env vars."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from localprod.api.security import require_auth
from localprod.config.paths import safe_join, validate_project_path, validate_slug
from localprod.config.store import (
    MASKED_SECRET_PLACEHOLDER,
    PROJECT_YAML_FILENAME,
    ProjectStore,
    assert_no_forbidden_bind_mounts,
    validate_env_key,
    validate_env_value,
)
from localprod.models import EnvVarItem, LocalProdModel, ProjectConfig

router = APIRouter(prefix="/api/projects", tags=["projects"])


class ProjectsListResponse(LocalProdModel):
    """Bulk masked project list response (never contains cleartext secrets)."""

    active_project_slug: str | None = None
    projects: list[ProjectConfig]


class ProjectActivateRequest(LocalProdModel):
    """Optional request body when switching the active project in `registry.json`."""

    stop_current: bool = False


class ProjectActivateResponse(LocalProdModel):
    """Response returned after switching the active project in `registry.json`."""

    active_project_slug: str
    project: ProjectConfig


class ProjectDeleteResponse(LocalProdModel):
    """Response returned after unregistering a project from `registry.json`."""

    deleted: str
    active_project_slug: str | None = None


class EnvVarUpsertPayload(LocalProdModel):
    """Request payload for creating or updating a single environment variable."""

    key: str | None = None
    value: str | None = None
    is_secret: bool = False


class EnvVarMutationResponse(LocalProdModel):
    """Masked env-var mutation response keeping secrets out of cleartext payloads."""

    slug: str
    env_var: EnvVarItem | None = None
    removed: str | None = None
    env_vars: list[EnvVarItem]


def _get_store(request: Request) -> ProjectStore:
    """Resolve the active `ProjectStore` attached to FastAPI application state."""
    store: ProjectStore | None = getattr(request.app.state, "project_store", None)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ProjectStore is not initialized",
        )
    return store


def _extract_env_secrets_from_payload(
    payload: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    """Separate cleartext secret values from a raw project payload before Pydantic validation."""
    cleaned = dict(payload)
    secret_updates: dict[str, str] = {}

    raw_secret_values = cleaned.pop("secret_values", None)
    if raw_secret_values is not None:
        if not isinstance(raw_secret_values, dict):
            raise ValueError("secret_values must be a mapping of KEY -> string value.")
        for raw_key, raw_val in raw_secret_values.items():
            key = validate_env_key(str(raw_key))
            secret_updates[key] = validate_env_value(str(raw_val))

    raw_env_vars = cleaned.get("env_vars")
    if isinstance(raw_env_vars, list):
        sanitized_list: list[dict[str, Any]] = []
        for entry in raw_env_vars:
            if not isinstance(entry, dict):
                sanitized_list.append(entry)
                continue
            item = dict(entry)
            if item.get("is_secret"):
                raw_key = str(item.get("key", ""))
                key = validate_env_key(raw_key)
                if item.get("value") is not None:
                    secret_updates[key] = validate_env_value(str(item["value"]))
                item["key"] = key
                item["value"] = None
                item["masked_value"] = MASKED_SECRET_PLACEHOLDER
                item["storage_target"] = ".env.secrets"
            else:
                item.setdefault("storage_target", "project.yaml")
                item.setdefault("masked_value", "")
            sanitized_list.append(item)
        cleaned["env_vars"] = sanitized_list

    return cleaned, secret_updates


@router.get("", response_model=ProjectsListResponse)
async def list_projects(request: Request) -> ProjectsListResponse:
    """Return all registered projects with every secret value strictly masked."""
    store = _get_store(request)
    return ProjectsListResponse(
        active_project_slug=store.get_active_project_slug(),
        projects=store.list_projects(),
    )


@router.get("/{slug}", response_model=ProjectConfig)
async def get_project(slug: str, request: Request) -> ProjectConfig:
    """Return a single project's masked configuration."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        return store.get_project(valid_slug, mask_secrets=True)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "",
    response_model=ProjectConfig,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_auth)],
)
async def create_project(
    request: Request,
    payload: dict[str, Any] = Body(...),  # noqa: B008
) -> ProjectConfig:
    """Create or register a Managed or Attach Mode project with strict path and secret guards."""
    store = _get_store(request)
    try:
        assert_no_forbidden_bind_mounts(payload)
        cleaned, secret_updates = _extract_env_secrets_from_payload(payload)

        mode = str(cleaned.get("mode", "managed"))
        raw_path = cleaned.get("path")
        if mode == "managed" and raw_path is not None and str(raw_path).strip():
            canonical_repo = validate_project_path(str(raw_path))
            existing_yaml = safe_join(canonical_repo, ".localprod", PROJECT_YAML_FILENAME)
            if existing_yaml.is_file():
                existing_data = store.load_project_yaml(existing_yaml)
                # Merge existing portable project.yaml defaults beneath caller overrides.
                merged = dict(existing_data)
                merged.update(cleaned)
                merged["path"] = str(canonical_repo)
                cleaned = merged

        config = ProjectConfig.model_validate(cleaned)
        return store.save_project(config, secret_updates=secret_updates or None)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=exc.errors(),
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.put(
    "/{slug}",
    response_model=ProjectConfig,
    dependencies=[Depends(require_auth)],
)
async def update_project(
    slug: str,
    request: Request,
    payload: dict[str, Any] = Body(...),  # noqa: B008
) -> ProjectConfig:
    """Update a project's non-secret settings and/or secret-split environment variables."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        assert_no_forbidden_bind_mounts(payload)
        existing = store.get_project(valid_slug, mask_secrets=True)
        cleaned, secret_updates = _extract_env_secrets_from_payload(payload)

        if "slug" in cleaned and cleaned["slug"] != valid_slug:
            raise ValueError("Project slug cannot be renamed via PUT.")

        merged = existing.model_dump(mode="python")
        for key, value in cleaned.items():
            if key == "resources" and isinstance(value, dict) and isinstance(
                merged.get("resources"), dict
            ):
                merged["resources"] = {**merged["resources"], **value}
            else:
                merged[key] = value
        merged["slug"] = valid_slug

        updated = ProjectConfig.model_validate(merged)
        return store.save_project(updated, secret_updates=secret_updates or None)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=exc.errors(),
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.delete(
    "/{slug}",
    response_model=ProjectDeleteResponse,
    dependencies=[Depends(require_auth)],
)
async def delete_project(slug: str, request: Request) -> ProjectDeleteResponse:
    """Unregister a project from `registry.json` without modifying user repo files."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        next_active = store.delete_project(valid_slug)
        return ProjectDeleteResponse(deleted=valid_slug, active_project_slug=next_active)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/{slug}/activate",
    response_model=ProjectActivateResponse,
    dependencies=[Depends(require_auth)],
)
async def activate_project(
    slug: str,
    request: Request,
    payload: ProjectActivateRequest | None = Body(default=None),  # noqa: B008
) -> ProjectActivateResponse:
    """Switch the active project in `registry.json` (optionally stopping any running stack)."""
    store = _get_store(request)
    def _activate() -> ProjectActivateResponse:
        valid_slug = store.set_active_project(slug)
        if payload is not None and payload.stop_current:
            manager = getattr(request.app.state, "docker_manager", None)
            if manager is not None:
                manager.switch_active_stack(valid_slug, stop_current=True)
        project = store.get_project(valid_slug, mask_secrets=True)
        return ProjectActivateResponse(active_project_slug=valid_slug, project=project)

    try:
        return await run_in_threadpool(_activate)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/{slug}/trust",
    response_model=ProjectConfig,
    dependencies=[Depends(require_auth)],
)
async def trust_project_workspace(slug: str, request: Request) -> ProjectConfig:
    """Explicitly approve workspace trust so `PRE_START_CMD`/`START_CMD` may execute."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        return store.trust_project_workspace(valid_slug)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/{slug}/env",
    response_model=EnvVarMutationResponse,
    dependencies=[Depends(require_auth)],
)
async def add_env_var(
    slug: str,
    request: Request,
    payload: EnvVarUpsertPayload = Body(...),  # noqa: B008
) -> EnvVarMutationResponse:
    """Add or update an environment variable honoring `.env.secrets` isolation."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        if not payload.key:
            raise ValueError("Environment variable key is required.")
        updated = store.upsert_env_var(
            valid_slug,
            payload.key,
            payload.value,
            payload.is_secret,
        )
        matched = next((item for item in updated.env_vars if item.key == payload.key), None)
        return EnvVarMutationResponse(
            slug=valid_slug,
            env_var=matched,
            env_vars=updated.env_vars,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.put(
    "/{slug}/env/{key}",
    response_model=EnvVarMutationResponse,
    dependencies=[Depends(require_auth)],
)
async def update_env_var(
    slug: str,
    key: str,
    request: Request,
    payload: EnvVarUpsertPayload = Body(...),  # noqa: B008
) -> EnvVarMutationResponse:
    """Toggle secret classification or update an existing environment variable."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        updated = store.upsert_env_var(
            valid_slug,
            key,
            payload.value,
            payload.is_secret,
        )
        matched = next((item for item in updated.env_vars if item.key == key), None)
        return EnvVarMutationResponse(
            slug=valid_slug,
            env_var=matched,
            env_vars=updated.env_vars,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.delete(
    "/{slug}/env/{key}",
    response_model=EnvVarMutationResponse,
    dependencies=[Depends(require_auth)],
)
async def remove_env_var(
    slug: str,
    key: str,
    request: Request,
) -> EnvVarMutationResponse:
    """Remove an environment variable from both `project.yaml` and `.env.secrets`."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        updated = store.remove_env_var(valid_slug, key)
        return EnvVarMutationResponse(
            slug=valid_slug,
            removed=key,
            env_vars=updated.env_vars,
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/{slug}/env/{key}/reveal",
    dependencies=[Depends(require_auth)],
)
async def reveal_env_secret(slug: str, key: str, request: Request) -> JSONResponse:
    """Explicitly reveal one secret value from `.env.secrets` with `Cache-Control: no-store`."""
    store = _get_store(request)
    try:
        valid_slug = validate_slug(slug)
        secret_value = store.reveal_secret(valid_slug, key)
        return JSONResponse(
            content={"slug": valid_slug, "key": key, "value": secret_value},
            headers={"Cache-Control": "no-store"},
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
