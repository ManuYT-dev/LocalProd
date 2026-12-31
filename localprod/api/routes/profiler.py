"""FastAPI routes for Python, Go (`pprof`), and Node.js V8 profiling."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from pydantic import Field

from localprod.api.routes.recorder import (
    _get_docker_manager,
    _get_store,
    _load_project_or_http_error,
)
from localprod.api.security import require_auth
from localprod.models import LocalProdModel, ProfileResult
from localprod.profiler.manager import (
    ProfilerError,
    ProfilerManager,
    ProfilerUnsupportedRuntimeError,
)

router = APIRouter(prefix="/api/projects", tags=["profiler"])


class ProfileRequest(LocalProdModel):
    """Request body for `POST /api/projects/{slug}/profile`."""

    tool: Literal[
        "py-spy",
        "memray",
        "pprof-cpu",
        "pprof-heap",
        "node-cpu",
        "node-heap",
    ] = "py-spy"
    duration_s: int = Field(default=15, ge=1, le=120)
    include_idle: bool = False


class ProfileResponse(LocalProdModel):
    """Response payload returned by profiler GET and POST endpoints."""

    slug: str
    profile: ProfileResult | None = None


def _get_profiler_manager(request: Request) -> ProfilerManager:
    """Resolve the active `ProfilerManager` attached to FastAPI application state."""
    manager: ProfilerManager | None = getattr(request.app.state, "profiler_manager", None)
    if manager is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ProfilerManager is not initialized",
        )
    return manager


@router.get("/{slug}/profile", response_model=ProfileResponse)
async def get_project_profile(slug: str, request: Request) -> ProfileResponse:
    """Return the latest captured CPU or memory profile result for `slug`."""
    store = _get_store(request)
    profiler = _get_profiler_manager(request)
    valid_slug, _ = _load_project_or_http_error(store, slug)
    return ProfileResponse(slug=valid_slug, profile=profiler.get_latest(valid_slug))


@router.post(
    "/{slug}/profile",
    response_model=ProfileResponse,
    dependencies=[Depends(require_auth)],
)
async def start_project_profile(
    slug: str,
    request: Request,
    payload: Annotated[ProfileRequest | None, Body()] = None,
) -> ProfileResponse:
    """Run an opt-in `py-spy` CPU or `memray` allocation profile capture for `slug`."""
    store = _get_store(request)
    docker_manager = _get_docker_manager(request)
    profiler = _get_profiler_manager(request)
    valid_slug, project = _load_project_or_http_error(store, slug)
    opts = payload if payload is not None else ProfileRequest()

    try:
        profile = await run_in_threadpool(
            profiler.capture,
            docker_manager,
            project,
            tool=opts.tool,
            duration_s=opts.duration_s,
            include_idle=opts.include_idle,
        )
    except ProfilerUnsupportedRuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except (ProfilerError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    history_store = getattr(request.app.state, "history_store", None)
    if history_store is not None:
        top_fn = profile.hotspots[0].function if profile.hotspots else "none"
        top_pct = profile.hotspots[0].self_pct if profile.hotspots else 0.0
        history_store.save_entry(
            valid_slug,
            kind="profile",
            label=f"Profile ({profile.tool}, {profile.duration_s}s)",
            summary=f"{profile.total_samples} samples; top hotspot {top_fn} ({top_pct:.1f}%).",
            metrics={
                "total_samples": profile.total_samples,
                "duration_s": profile.duration_s,
                "top_hotspot": top_fn,
            },
            run_id=profile.id,
        )
        if profile.flamegraph_svg:
            history_store.save_artifact(valid_slug, profile.id, "svg", profile.flamegraph_svg)
        arts = profiler.get_latest_artifacts(valid_slug)
        if arts and arts.get("speedscope_json"):
            history_store.save_artifact(
                valid_slug,
                profile.id,
                "speedscope.json",
                str(arts["speedscope_json"]),
            )
        if arts and arts.get("node_profile_json"):
            node_ext = "cpuprofile" if profile.tool == "node-cpu" else "heapprofile"
            history_store.save_artifact(
                valid_slug,
                profile.id,
                node_ext,
                str(arts["node_profile_json"]),
            )

    return ProfileResponse(slug=valid_slug, profile=profile)


__all__ = ["ProfileRequest", "ProfileResponse", "router"]
