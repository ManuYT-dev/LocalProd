"""FastAPI routes for scrubbed flows, HAR imports, step edits, and upload size probes."""

from __future__ import annotations

import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field, ValidationError

from localprod.api.routes.recorder import (
    _get_docker_manager,
    _get_store,
    _load_project_or_http_error,
    _resolve_config_dir,
    collect_project_secrets_for_scrubber,
    list_saved_flows,
)
from localprod.api.security import require_auth
from localprod.config.compose import DEFAULT_PKI_VOLUME
from localprod.config.paths import safe_join
from localprod.docker.client import DockerError, DockerManager
from localprod.docker.ssl_ca import extract_root_ca
from localprod.models import FlowDefinition, FlowStep, LocalProdModel
from localprod.recorder.generators import (
    SYNTHETIC_UPLOAD_SPECS,
    get_upload_spec,
    iter_synthetic_upload,
    stream_upload_probe_https,
)
from localprod.recorder.har import parse_and_scrub_har
from localprod.recorder.scrubber import (
    FlowScrubber,
    sanitize_upload_filename,
    validate_flow_id,
    write_scrubbed_flow,
)

router = APIRouter(prefix="/api/projects", tags=["flows"])


class UploadProbeRequest(LocalProdModel):
    """Request body for streaming a synthetic upload fixture against Caddy."""

    fixture: str = Field(min_length=1)
    upload_path: str = "/upload"
    http_port: int = Field(default=80, ge=1, le=65535)
    https_port: int = Field(default=443, ge=1, le=65535)
    pki_volume: str = DEFAULT_PKI_VOLUME


class UploadProbeResponse(LocalProdModel):
    """Result payload returned by `POST /api/projects/{slug}/flows/probe-upload`."""

    slug: str
    fixture: str
    size_bytes: int = Field(ge=0)
    status_code: int = Field(ge=100, le=599)
    rejected_413: bool


def _normalize_upload_path(raw_path: str) -> str:
    """Validate and normalize an upload probe path while preserving query strings."""
    clean = (raw_path or "/upload").strip() or "/upload"
    if not clean.startswith("/"):
        clean = f"/{clean}"
    if any(ch in clean for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid upload path: {raw_path!r}")
    if ".." in urlsplit(clean).path.split("/"):
        raise ValueError(f"Path traversal rejected in upload path: {raw_path!r}")
    return clean


@contextmanager
def _extract_temp_root_ca(
    manager: DockerManager,
    compose_project: str,
    *,
    pki_volume: str = DEFAULT_PKI_VOLUME,
) -> Iterator[Path | None]:
    """Extract Caddy `root.crt` into a closed temp file and delete it cleanly on exit."""
    temp_path: Path | None = None
    try:
        try:
            pem_bytes = extract_root_ca(
                compose_project,
                pki_volume=pki_volume,
                runner=manager._runner,
            )
        except DockerError:
            yield None
            return

        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=".crt",
            prefix="localprod-flow-ca-",
            delete=False,
        ) as handle:
            handle.write(pem_bytes)
            temp_path = Path(handle.name)
        yield temp_path
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _scrub_flow_payload(
    raw_payload: dict[str, Any],
    scrubber: FlowScrubber,
    *,
    forced_flow_id: str | None = None,
    default_source: str = "har",
) -> tuple[FlowDefinition, dict[str, Any]]:
    """Validate and re-scrub every string field in a flow payload before disk write."""
    if not isinstance(raw_payload, dict):
        raise ValueError("Flow payload must be a JSON object.")

    raw_id = raw_payload.get("id")
    if forced_flow_id is not None:
        if raw_id is not None and str(raw_id) != forced_flow_id:
            raise ValueError(f"Flow id mismatch: URL has {forced_flow_id!r}, body has {raw_id!r}.")
        effective_id = validate_flow_id(forced_flow_id)
    elif raw_id is not None and str(raw_id).strip():
        effective_id = validate_flow_id(str(raw_id).strip())
    else:
        effective_id = f"flow-{default_source}-{int(time.time() * 1000)}"

    candidate = dict(raw_payload)
    candidate["id"] = effective_id
    candidate.setdefault("name", "Imported Flow")
    candidate.setdefault("source", default_source)
    candidate.setdefault("steps", [])
    candidate.setdefault("redaction_summary", {})

    validated = FlowDefinition.model_validate(candidate)
    clean_name, _ = scrubber.scrub_text(validated.name, field_label="Flow name")

    clean_steps: list[FlowStep] = []
    for step in validated.steps:
        clean_path, path_csrf = scrubber.scrub_query_and_path(step.path)
        clean_body_contains: str | None = None
        body_csrf = False
        if step.body_contains is not None:
            scrubbed_body, body_csrf = scrubber.scrub_text(
                step.body_contains,
                field_label="Step assertion",
            )
            clean_body_contains = scrubbed_body

        clean_upload: str | None = None
        if step.upload_fixture:
            scrubbed_fixture, _ = scrubber.scrub_text(
                step.upload_fixture,
                field_label="Upload fixture",
            )
            clean_upload = sanitize_upload_filename(scrubbed_fixture)

        clean_steps.append(
            step.model_copy(
                update={
                    "path": clean_path,
                    "body_contains": clean_body_contains,
                    "upload_fixture": clean_upload,
                    "csrf_templated": bool(step.csrf_templated or path_csrf or body_csrf),
                }
            )
        )

    merged_summary = dict(validated.redaction_summary)
    for key, count in scrubber.counts.items():
        merged_summary[key] = max(int(merged_summary.get(key, 0)), int(count))

    clean_flow = validated.model_copy(
        update={
            "id": effective_id,
            "name": clean_name.strip() or "Imported Flow",
            "steps": clean_steps,
            "redaction_summary": merged_summary,
        }
    )
    return clean_flow, scrubber.build_review_payload(clean_flow.name, clean_flow.source)


@router.get("/{slug}/flows")
async def get_project_flows(slug: str, request: Request) -> dict[str, Any]:
    """List all saved scrubbed `FlowDefinition` JSON files for a project."""
    store = _get_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    return {"slug": valid_slug, "flows": list_saved_flows(store, valid_slug)}


@router.get("/{slug}/flows/fixtures")
async def get_upload_fixtures(slug: str, request: Request) -> dict[str, Any]:
    """List available synthetic upload fixtures for upload-cap and replay probes."""
    store = _get_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    return {
        "slug": valid_slug,
        "fixtures": [dict(spec) for spec in SYNTHETIC_UPLOAD_SPECS.values()],
    }


@router.post(
    "/{slug}/flows/import-har",
    dependencies=[Depends(require_auth)],
)
async def import_har_flow(
    slug: str,
    request: Request,
    payload: Annotated[dict[str, Any], Body(...)],
) -> dict[str, Any]:
    """Import a raw HAR object or pre-built flow, scrubbing secrets strictly in memory."""
    store = _get_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    secret_keys, secret_values = collect_project_secrets_for_scrubber(store, valid_slug)
    scrubber = FlowScrubber(secret_values=secret_values, secret_keys=secret_keys)

    try:
        if "har" in payload:
            har_data = payload["har"]
            if not isinstance(har_data, dict):
                raise ValueError("Field 'har' must be a JSON object.")
            raw_flow_id = payload.get("flow_id")
            flow_id = str(raw_flow_id).strip() if raw_flow_id else None
            flow_name = str(payload.get("name") or "Imported HAR Flow")
            flow, review = parse_and_scrub_har(
                har_data,
                scrubber=scrubber,
                name=flow_name,
                flow_id=flow_id,
            )
        else:
            flow, review = _scrub_flow_payload(
                payload,
                scrubber,
                default_source="har",
            )
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    config_dir = _resolve_config_dir(store, valid_slug)
    flows_dir = safe_join(config_dir, "flows")
    write_scrubbed_flow(flows_dir, flow)
    return {
        "slug": valid_slug,
        "flow": flow,
        "review": review,
        "flows": list_saved_flows(store, valid_slug),
    }


@router.post(
    "/{slug}/flows/probe-upload",
    response_model=UploadProbeResponse,
    dependencies=[Depends(require_auth)],
)
async def probe_synthetic_upload(
    slug: str,
    request: Request,
    payload: Annotated[UploadProbeRequest, Body(...)],
) -> UploadProbeResponse:
    """Stream a synthetic upload fixture through Caddy to verify `request_body.max_size`."""
    store = _get_store(request)
    manager = _get_docker_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)

    try:
        spec = get_upload_spec(payload.fixture)
        safe_path = _normalize_upload_path(payload.upload_path)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    compose_project = manager.resolve_compose_project(valid_slug)
    client_factory = getattr(request.app.state, "flow_upload_client_factory", None)
    target_url = f"https://{project.domain}:{payload.https_port}{safe_path}"
    headers = {
        "Content-Type": str(spec["content_type"]),
        "Content-Length": str(spec["size_bytes"]),
    }

    async def _run_probe() -> int:
        if client_factory is not None:
            def _run_mocked() -> int:
                with client_factory() as client:
                    response = client.post(
                        target_url,
                        content=iter_synthetic_upload(str(spec["id"])),
                        headers=headers,
                    )
                    return int(response.status_code)

            return await run_in_threadpool(_run_mocked)

        with _extract_temp_root_ca(
            manager,
            compose_project,
            pki_volume=payload.pki_volume,
        ) as ca_cert_path:
            return await stream_upload_probe_https(
                project.domain,
                https_port=payload.https_port,
                upload_path=safe_path,
                fixture_label=str(spec["id"]),
                ca_cert_path=ca_cert_path,
                timeout_s=30.0,
            )

    try:
        status_code = await _run_probe()
    except (httpx.HTTPError, OSError, TimeoutError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return UploadProbeResponse(
        slug=valid_slug,
        fixture=str(spec["id"]),
        size_bytes=int(spec["size_bytes"]),
        status_code=status_code,
        rejected_413=(status_code == 413),
    )


@router.put(
    "/{slug}/flows/{flow_id}",
    dependencies=[Depends(require_auth)],
)
async def update_project_flow(
    slug: str,
    flow_id: str,
    request: Request,
    payload: Annotated[dict[str, Any], Body(...)],
) -> dict[str, Any]:
    """Validate, re-scrub secrets, and save an edited `FlowDefinition` JSON file."""
    store = _get_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    secret_keys, secret_values = collect_project_secrets_for_scrubber(store, valid_slug)
    scrubber = FlowScrubber(secret_values=secret_values, secret_keys=secret_keys)

    try:
        flow, _ = _scrub_flow_payload(
            payload,
            scrubber,
            forced_flow_id=flow_id,
            default_source="recorded",
        )
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    config_dir = _resolve_config_dir(store, valid_slug)
    flows_dir = safe_join(config_dir, "flows")
    write_scrubbed_flow(flows_dir, flow)
    return {
        "slug": valid_slug,
        "flow": flow,
        "flows": list_saved_flows(store, valid_slug),
    }


@router.delete(
    "/{slug}/flows/{flow_id}",
    dependencies=[Depends(require_auth)],
)
async def delete_project_flow(
    slug: str,
    flow_id: str,
    request: Request,
) -> dict[str, Any]:
    """Delete a saved scrubbed flow JSON safely within the project's `flows/` directory."""
    store = _get_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    try:
        valid_flow_id = validate_flow_id(flow_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    config_dir = _resolve_config_dir(store, valid_slug)
    flows_dir = safe_join(config_dir, "flows")
    target_path = safe_join(flows_dir, f"{valid_flow_id}.json")
    if not target_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Flow {valid_flow_id!r} not found.",
        )

    target_path.unlink()
    return {
        "slug": valid_slug,
        "deleted": valid_flow_id,
        "flows": list_saved_flows(store, valid_slug),
    }


__all__ = ["router"]
