"""FastAPI routes for persisted run history, Run A vs B diffing, and report exports."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from pydantic import Field

from localprod.api.routes.recorder import (
    _get_store,
    _load_project_or_http_error,
    _resolve_config_dir,
    collect_project_secrets_for_scrubber,
)
from localprod.api.security import require_auth
from localprod.history.exporter import export_report
from localprod.history.store import HistoryStore, compare_runs
from localprod.models import LocalProdModel, RunHistoryEntry
from localprod.support.bundle import build_support_bundle

router = APIRouter(prefix="/api/projects", tags=["history"])


class HistoryCreateRequest(LocalProdModel):
    """Request payload for saving a manual or external `RunHistoryEntry` snapshot."""

    kind: Literal["smoke", "load", "profile"]
    label: str = Field(min_length=1, max_length=160)
    summary: str = Field(default="", max_length=500)
    metrics: dict[str, float | int | str] = Field(default_factory=dict)
    run_id: str | None = None


class HistoryCompareRequest(LocalProdModel):
    """Request payload comparing two saved run snapshots side-by-side."""

    run_a_id: str = Field(min_length=1)
    run_b_id: str = Field(min_length=1)


class HistoryExportRequest(LocalProdModel):
    """Request payload exporting a saved run or comparison as HTML, Markdown, or JSON."""

    run_id: str = Field(min_length=1)
    run_b_id: str | None = None
    format: Literal["html", "markdown", "json"] = "json"


def _get_history_store(request: Request) -> HistoryStore:
    """Resolve the active `HistoryStore` attached to FastAPI application state."""
    hstore: HistoryStore | None = getattr(request.app.state, "history_store", None)
    if hstore is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="HistoryStore is not initialized",
        )
    return hstore


@router.get("/{slug}/history")
async def list_project_history(slug: str, request: Request) -> dict[str, Any]:
    """List saved scrubbed run history snapshots for `slug`."""
    store = _get_store(request)
    hstore = _get_history_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    return {"slug": valid_slug, "history": hstore.list_entries(valid_slug)}


@router.post(
    "/{slug}/history",
    response_model=RunHistoryEntry,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_auth)],
)
async def create_history_snapshot(
    slug: str,
    request: Request,
    payload: Annotated[HistoryCreateRequest, Body(...)],
) -> RunHistoryEntry:
    """Persist a pre-disk-scrubbed `RunHistoryEntry` snapshot under git-ignored `history/`."""
    store = _get_store(request)
    hstore = _get_history_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    try:
        return hstore.save_entry(
            valid_slug,
            kind=payload.kind,
            label=payload.label,
            summary=payload.summary,
            metrics=payload.metrics,
            run_id=payload.run_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/{slug}/history/compare",
    dependencies=[Depends(require_auth)],
)
async def compare_history_runs(
    slug: str,
    request: Request,
    payload: Annotated[HistoryCompareRequest, Body(...)],
) -> dict[str, Any]:
    """Compute side-by-side metric deltas between Run A and Run B."""
    store = _get_store(request)
    hstore = _get_history_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    try:
        run_a = hstore.get_entry(valid_slug, payload.run_a_id)
        run_b = hstore.get_entry(valid_slug, payload.run_b_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {
        "slug": valid_slug,
        "run_a": run_a,
        "run_b": run_b,
        "rows": compare_runs(run_a, run_b),
    }


@router.post(
    "/{slug}/history/export",
    dependencies=[Depends(require_auth)],
)
async def export_history_report(
    slug: str,
    request: Request,
    payload: Annotated[HistoryExportRequest, Body(...)],
) -> dict[str, str]:
    """Export a run snapshot or Run A vs B comparison as offline HTML, Markdown, or JSON."""
    store = _get_store(request)
    hstore = _get_history_store(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    try:
        run_a = hstore.get_entry(valid_slug, payload.run_id)
        run_b = (
            hstore.get_entry(valid_slug, payload.run_b_id)
            if payload.run_b_id
            else None
        )
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return export_report(valid_slug, run_a, run_b, payload.format)


@router.post(
    "/{slug}/support-bundle",
    dependencies=[Depends(require_auth)],
)
async def export_support_bundle(slug: str, request: Request) -> Response:
    """Export an allowlisted, pre-scrubbed debug `.zip` support bundle in memory."""
    store = _get_store(request)
    hstore = _get_history_store(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    config_dir = _resolve_config_dir(store, valid_slug)

    session_auth = getattr(request.app.state, "session_auth", None)
    docker_manager = getattr(request.app.state, "docker_manager", None)
    load_manager = getattr(request.app.state, "load_manager", None)
    profiler_manager = getattr(request.app.state, "profiler_manager", None)

    def _build() -> Response:
        secret_keys, secret_values = collect_project_secrets_for_scrubber(store, valid_slug)
        extra_secrets: list[str] = []
        if session_auth is not None:
            for attr in ("token", "csrf_token"):
                val = getattr(session_auth, attr, "")
                if isinstance(val, str) and val:
                    extra_secrets.append(val)

        entries = hstore.list_entries(valid_slug)
        stage1_audit: Any | None = next(
            (e.model_dump(mode="json") for e in entries if e.kind == "smoke"),
            None,
        )
        stage2_load_summary: Any | None = None
        if load_manager is not None:
            try:
                stage2_load_summary = load_manager.get_last_result(valid_slug)
            except Exception:
                stage2_load_summary = None
        if stage2_load_summary is None:
            stage2_load_summary = next(
                (e.model_dump(mode="json") for e in entries if e.kind == "load"),
                None,
            )

        flamegraph_svg: str | None = None
        if profiler_manager is not None:
            try:
                latest_profile = profiler_manager.get_latest(valid_slug)
                if latest_profile is not None and latest_profile.flamegraph_svg:
                    flamegraph_svg = latest_profile.flamegraph_svg
            except Exception:
                flamegraph_svg = None

        bundle = build_support_bundle(
            project,
            secret_values=secret_values,
            secret_keys=secret_keys,
            extra_secret_values=extra_secrets,
            config_dir=config_dir,
            docker_manager=docker_manager,
            log_tail=200,
            stage1_audit=stage1_audit,
            stage2_load_summary=stage2_load_summary,
            flamegraph_svg=flamegraph_svg,
        )
        total_redactions = sum(bundle.redaction_counts.values())
        return Response(
            content=bundle.zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{bundle.filename}"',
                "X-LocalProd-Redactions": str(total_redactions),
            },
        )

    return await run_in_threadpool(_build)


__all__ = ["router"]
