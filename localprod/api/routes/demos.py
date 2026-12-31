"""FastAPI routes listing and launching built-in multi-framework demo applications."""

from __future__ import annotations

from pathlib import Path
from typing import Final, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool

from localprod.api.security import require_auth
from localprod.config.paths import safe_join
from localprod.config.store import PROJECT_YAML_FILENAME, ProjectStore
from localprod.models import DemoAppInfo, LocalProdModel, ProjectConfig

router = APIRouter(prefix="/api/demos", tags=["demos"])

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent.parent.parent

DEMO_CATALOG: Final[tuple[tuple[DemoAppInfo, str], ...]] = (
    (
        DemoAppInfo(
            id="demo-wagtail",
            name="Wagtail / Django Editorial",
            framework="Wagtail",
            language="Python",
            description=(
                "Gunicorn + WhiteNoise static files, /media/ uploads, "
                "Postgres, Redis, and Celery worker."
            ),
            port=8000,
            domain="wagtail-demo.internal",
            features=[
                "HTTPS + Secure Cookies",
                "Media Uploads",
                "Celery + Mailpit",
                "py-spy Ready",
            ],
        ),
        "wagtail_django",
    ),
    (
        DemoAppInfo(
            id="demo-flask",
            name="Flask Storefront",
            framework="Flask",
            language="Python",
            description=(
                "Gunicorn + ProxyFix middleware, CSRF forms, Postgres, "
                "and Mailpit order receipts."
            ),
            port=5000,
            domain="flask-demo.internal",
            features=[
                "ProxyFix Headers",
                "CSRF Flow Replay",
                "Swap-Lock OOM Test",
            ],
        ),
        "flask",
    ),
    (
        DemoAppInfo(
            id="demo-fastapi",
            name="FastAPI Async Service",
            framework="FastAPI",
            language="Python",
            description=(
                "Uvicorn workers, /healthz probe, streaming upload endpoint, "
                "and intentional slow route."
            ),
            port=8001,
            domain="fastapi-demo.internal",
            features=[
                "Async HTTP/2",
                "Breakpoint Stress",
                "memray Override",
            ],
        ),
        "fastapi",
    ),
    (
        DemoAppInfo(
            id="demo-node",
            name="Node.js Express Parity",
            framework="Express",
            language="Node.js",
            description=(
                "Trust-proxy headers, graceful SIGTERM HTTP drain, "
                "and file upload ceiling checks."
            ),
            port=3000,
            domain="node-demo.internal",
            features=[
                "Graceful SIGTERM",
                "Upload 413 Cap",
                "Toxiproxy 3G Test",
                "V8 CPU/Heap Ready",
            ],
        ),
        "node",
    ),
    (
        DemoAppInfo(
            id="demo-go",
            name="Go net/http Microservice",
            framework="net/http",
            language="Go",
            description=(
                "Multi-stage scratch/distroless binary demonstrating "
                "low-memory VPS cgroup limits."
            ),
            port=8080,
            domain="go-demo.internal",
            features=[
                "Tiny VPS 512MB",
                "Zero-Downtime Reload",
                "High RPS Baseline",
                "pprof Ready",
            ],
        ),
        "go",
    ),
    (
        DemoAppInfo(
            id="demo-buggy",
            name="Buggy Demo (Fault Lab)",
            framework="FastAPI",
            language="Python",
            description=(
                "Safe-boot FastAPI fault lab with on-demand CPU loop (burn_cpu_forever), "
                "event-loop blocking, OOM 137 spike, and DEBUG=True audit toggle."
            ),
            port=8002,
            domain="buggy-demo.internal",
            features=[
                "CPU Loop + py-spy",
                "Worker Starvation",
                "OOM 137 Spike",
                "DEBUG Audit Toggle",
            ],
        ),
        "buggy-demo",
    ),
)

_CATALOG_BY_ID: Final[dict[str, tuple[DemoAppInfo, str]]] = {
    info.id: (info, folder) for info, folder in DEMO_CATALOG
}


class DemosListResponse(LocalProdModel):
    """Response payload enumerating all built-in multi-framework demo applications."""

    demos: list[DemoAppInfo]


class DemoLaunchResponse(LocalProdModel):
    """Response payload returned after registering and activating a built-in demo."""

    demo: DemoAppInfo
    project: ProjectConfig
    switched_slug: str
    status: Literal["launched"] = "launched"


def _get_store(request: Request) -> ProjectStore:
    """Resolve the active `ProjectStore` from FastAPI application state."""
    store: ProjectStore | None = getattr(request.app.state, "project_store", None)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ProjectStore is not initialized",
        )
    return store


@router.get("", response_model=DemosListResponse)
async def list_demos() -> DemosListResponse:
    """Return metadata for the 6 built-in multi-framework demo applications."""
    return DemosListResponse(demos=[info for info, _ in DEMO_CATALOG])


@router.post(
    "/{demo_id}/launch",
    response_model=DemoLaunchResponse,
    dependencies=[Depends(require_auth)],
)
async def launch_demo(demo_id: str, request: Request) -> DemoLaunchResponse:
    """Register, trust, and activate a built-in demo without rewriting its tracked YAML."""
    entry = _CATALOG_BY_ID.get(demo_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown demo app id: {demo_id}",
        )

    demo_info, folder_name = entry
    examples_root: Path = getattr(request.app.state, "examples_root", REPO_ROOT / "examples")
    try:
        demo_dir = safe_join(examples_root, folder_name)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    def _register_and_activate() -> ProjectConfig:
        yaml_path = demo_dir / ".localprod" / PROJECT_YAML_FILENAME
        if not demo_dir.is_dir() or not yaml_path.is_file():
            raise FileNotFoundError(
                f"Demo app assets missing for {demo_id!r} at {demo_dir}"
            )
        return store.register_existing_project(demo_dir, trust=True, activate=True)

    store = _get_store(request)
    try:
        project = await run_in_threadpool(_register_and_activate)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return DemoLaunchResponse(
        demo=demo_info,
        project=project,
        switched_slug=project.slug,
        status="launched",
    )


__all__ = [
    "DEMO_CATALOG",
    "DemoLaunchResponse",
    "DemosListResponse",
    "router",
]
