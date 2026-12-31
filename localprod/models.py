"""Canonical Pydantic v2 schemas shared between LocalProd UI mock fixtures and backend APIs."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DOMAIN_PATTERN = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)*\.(internal|test)$")
APT_PACKAGE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")


class LocalProdModel(BaseModel):
    """Base schema enforcing strict unknown-field rejection across API and UI fixtures."""

    model_config = ConfigDict(extra="forbid")


class EnvVarItem(LocalProdModel):
    """Single environment variable row supporting non-secret vs. secret-split storage."""

    key: str = Field(min_length=1, description="Environment variable name.")
    value: str | None = Field(
        default=None,
        description="Plaintext value for non-secrets; omitted/None for masked secret responses.",
    )
    is_secret: bool = Field(
        default=False,
        description="Whether the variable is stored exclusively in git-ignored .env.secrets.",
    )
    masked_value: str = Field(
        default="",
        description="Display-safe masked placeholder shown in UI when secret values are hidden.",
    )
    storage_target: Literal["project.yaml", ".env.secrets"] = Field(
        default="project.yaml",
        description="Persistence destination enforcing secret isolation.",
    )

    @model_validator(mode="after")
    def validate_secret_storage(self) -> EnvVarItem:
        """Ensure secrets are always routed to `.env.secrets`."""
        if self.is_secret and self.storage_target != ".env.secrets":
            raise ValueError("Secret environment variables must use storage_target='.env.secrets'")
        return self


class ResourceLimits(LocalProdModel):
    """Container resource limit preset and cgroup configuration."""

    preset: Literal["tiny", "small", "medium", "unlimited", "custom"] = Field(
        default="small",
        description="VPS sizing preset name.",
    )
    cpus: float | None = Field(
        default=1.0,
        gt=0.0,
        description="CPU core cap (None when unlimited or in Attach Mode).",
    )
    memory_mb: int | None = Field(
        default=2048,
        gt=0,
        description="Memory cap in MiB (None when unlimited or in Attach Mode).",
    )
    swap_lock: bool = Field(
        default=True,
        description="When true, memswap_limit equals mem_limit to surface OOM 137 reliably.",
    )
    pids_limit: int | None = Field(
        default=256,
        gt=0,
        description="Process/thread count ceiling (None when unlimited).",
    )


class ServiceState(LocalProdModel):
    """Runtime status and cgroup telemetry for a single managed or attached service row."""

    id: str = Field(
        min_length=1,
        description="Stable service identifier (proxy, app, worker, ...).",
    )
    name: str = Field(min_length=1, description="Human-readable service label.")
    role: str = Field(min_length=1, description="Functional role in the local production stack.")
    status: Literal["running", "stopped", "starting", "error", "disabled"] = Field(
        description="Current container lifecycle state.",
    )
    port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="Primary exposed or target port.",
    )
    cpu_pct: float = Field(default=0.0, ge=0.0, description="Observed CPU usage percent.")
    cpu_cap_pct: float | None = Field(
        default=None,
        gt=0.0,
        description="Configured CPU ceiling in percent (e.g. 100.0 for 1 vCPU).",
    )
    ram_mb: float = Field(default=0.0, ge=0.0, description="Observed memory footprint in MiB.")
    ram_cap_mb: float | None = Field(
        default=None,
        gt=0.0,
        description="Configured memory cap in MiB.",
    )
    oom_killed: bool = Field(default=False, description="True if last termination was OOM (137).")
    exit_code: int | None = Field(default=None, description="Most recent container exit code.")
    throttled: bool = Field(default=False, description="True if CPU cgroup throttling occurred.")
    throttling_mode: Literal["off", "4g", "3g"] = Field(
        default="off",
        description="Toxiproxy network throttling profile applied on proxy traffic.",
    )
    lan_access: bool = Field(
        default=False,
        description="Whether opt-in 0.0.0.0 LAN binding is enabled on the proxy service.",
    )
    optional: bool = Field(
        default=False,
        description="Whether this service belongs to an optional Compose profile.",
    )


class PrecheckResult(LocalProdModel):
    """Host Docker engine, Compose v2, port conflict, and RAM headroom pre-flight checks."""

    docker_available: bool = Field(description="Whether Docker daemon is reachable.")
    docker_version: str = Field(default="", description="Detected Docker Engine version.")
    compose_available: bool = Field(description="Whether Docker Compose v2 is installed.")
    compose_version: str = Field(default="", description="Detected Compose v2 version.")
    rootless_port_blocked: bool = Field(
        default=False,
        description="True on rootless Linux if privileged ports <1024 are blocked.",
    )
    port_conflicts: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Detected local port conflict records (port, process, pid).",
    )
    host_ram_mb: int = Field(ge=0, description="Total physical host RAM in MiB.")
    docker_vm_ram_mb: int = Field(
        ge=0,
        description="RAM allocated to Docker Engine / Docker Desktop VM in MiB.",
    )
    warnings: list[str] = Field(default_factory=list, description="Human-readable warning notes.")


class SmokeCheckItem(LocalProdModel):
    """Single Stage 1 smoke test or security audit checklist result."""

    id: str = Field(min_length=1, description="Unique check identifier.")
    category: str = Field(min_length=1, description="Check category (TLS, Security, Health, ...).")
    title: str = Field(min_length=1, description="Short display title for the check.")
    status: Literal["pass", "fail", "warn", "pending"] = Field(description="Check verdict.")
    detail: str = Field(default="", description="Actionable diagnostic detail or remediation.")
    duration_ms: float = Field(default=0.0, ge=0.0, description="Execution duration in ms.")


class FlowStep(LocalProdModel):
    """Single HTTP step inside a recorded, imported, or manually authored user flow."""

    id: str = Field(min_length=1, description="Unique step identifier.")
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = Field(
        description="HTTP verb.",
    )
    path: str = Field(min_length=1, description="Request path (relative to project domain).")
    status_expected: int = Field(default=200, ge=100, le=599, description="Expected HTTP status.")
    body_contains: str | None = Field(
        default=None,
        description="Optional substring assertion on response body.",
    )
    wait_after_ms: int = Field(default=0, ge=0, description="Captured think-time delay in ms.")
    upload_fixture: str | None = Field(
        default=None,
        description="Optional synthetic or extracted upload fixture label.",
    )
    csrf_templated: bool = Field(
        default=False,
        description="True when CSRF token was replaced with {{csrf_token}}.",
    )


class FlowDefinition(LocalProdModel):
    """Scrubbed reusable user workflow ready for replay or load testing."""

    id: str = Field(min_length=1, description="Unique flow identifier.")
    name: str = Field(min_length=1, description="Display name for the workflow.")
    source: Literal["recorded", "har", "manual"] = Field(
        default="recorded",
        description="Origin of the flow.",
    )
    steps: list[FlowStep] = Field(default_factory=list, description="Ordered HTTP steps.")
    redaction_summary: dict[str, int] = Field(
        default_factory=dict,
        description="Counts of secrets/headers redacted in memory before saving.",
    )


class PersonaConfig(LocalProdModel):
    """Virtual-user traffic persona referencing a recorded flow."""

    id: str = Field(min_length=1, description="Unique persona identifier.")
    name: str = Field(min_length=1, description="Human-readable persona label.")
    flow_id: str = Field(min_length=1, description="Target FlowDefinition.id.")
    virtual_users: int = Field(ge=1, description="Concurrent virtual users for this persona.")
    think_time_s: float = Field(default=1.0, ge=0.0, description="Pause between iterations in s.")


class LoadTestConfig(LocalProdModel):
    """Stage 2 Traffic Mix and Auto-Breakpoint ('Find My Limit') configuration."""

    mode: Literal["mix", "breakpoint"] = Field(default="mix", description="Load execution mode.")
    ramp_up_s: int = Field(default=15, ge=0, description="Ramp-up window in seconds.")
    duration_s: int = Field(default=60, ge=1, description="Total run duration in seconds.")
    step_users: int = Field(default=10, ge=1, description="Breakpoint step increment in VUs.")
    step_interval_s: int = Field(default=15, ge=1, description="Seconds per breakpoint step.")
    p95_threshold_ms: float = Field(
        default=500.0,
        gt=0.0,
        description="Breakpoint p95 latency ceiling in ms.",
    )
    error_rate_threshold_pct: float = Field(
        default=2.0,
        ge=0.0,
        le=100.0,
        description="Breakpoint error rate threshold percentage.",
    )
    soak_warmup_s: float = Field(
        default=5.0,
        ge=0.0,
        description="Seconds excluded from RSS leak regression warmup.",
    )
    personas: list[PersonaConfig] = Field(default_factory=list, description="Active traffic mix.")


class LoadFailureSample(LocalProdModel):
    """Redacted failure sample captured during a Stage 2 load or breakpoint test."""

    id: str = Field(min_length=1, description="Unique failure sample identifier.")
    timestamp: str = Field(min_length=1, description="ISO-8601 UTC timestamp.")
    method: str = Field(min_length=1, description="HTTP verb.")
    path: str = Field(min_length=1, description="Request path.")
    status_code: int = Field(ge=100, le=599, description="Observed HTTP status code.")
    latency_ms: float = Field(ge=0.0, description="Observed request latency in ms.")
    error: str = Field(default="", description="Short error classification.")
    redacted_snippet: str = Field(
        default="",
        description="Pre-scrubbed response excerpt with zero raw credentials.",
    )


class LoadTestSnapshot(LocalProdModel):
    """Live or completed Stage 2 load test telemetry snapshot."""

    state: Literal["idle", "running", "aborted", "completed"] = Field(
        default="idle",
        description="Current execution state of the load worker.",
    )
    rps: float = Field(default=0.0, ge=0.0, description="Requests per second.")
    p50_ms: float = Field(default=0.0, ge=0.0, description="Median latency in ms.")
    p95_ms: float = Field(default=0.0, ge=0.0, description="95th percentile latency in ms.")
    p99_ms: float = Field(default=0.0, ge=0.0, description="99th percentile latency in ms.")
    error_rate_pct: float = Field(
        default=0.0,
        ge=0.0,
        le=100.0,
        description="Error percentage across sampled requests.",
    )
    active_vus: int = Field(default=0, ge=0, description="Currently active virtual users.")
    cpu_pct: float = Field(default=0.0, ge=0.0, description="Observed app CPU percent.")
    ram_mb: float = Field(default=0.0, ge=0.0, description="Observed app memory usage in MiB.")
    worker_starvation: bool = Field(
        default=False,
        description="True when deterministic worker starvation heuristic trips.",
    )
    rss_slope_mb_per_min: float = Field(
        default=0.0,
        description="Post-warmup RSS linear slope in MB/min.",
    )
    rss_r_squared: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Goodness of fit R^2 for RSS slope.",
    )
    rss_eta_oom_s: float | None = Field(
        default=None,
        ge=0.0,
        description="Projected seconds until container hits ram_cap_mb (OOM 137).",
    )
    memory_leak_suspected: bool = Field(
        default=False,
        description="True when sustained post-warmup RSS leak exceeds thresholds.",
    )
    series: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Time-series chart points for latency, RPS, and container metrics.",
    )
    failures: list[LoadFailureSample] = Field(
        default_factory=list,
        description="Sampled redacted request failures.",
    )


class ProfileHotspot(LocalProdModel):
    """Single top-function hotspot row from a Python, Go pprof, or Node.js V8 profile."""

    function: str = Field(min_length=1, description="Function or symbol name.")
    module: str = Field(min_length=1, description="Source file or module path.")
    self_pct: float = Field(ge=0.0, le=100.0, description="Exclusive CPU/allocation percentage.")
    total_pct: float = Field(ge=0.0, le=100.0, description="Inclusive CPU/allocation percentage.")
    samples: int = Field(ge=0, description="Sample count attributed to this frame.")


class ProfileResult(LocalProdModel):
    """Spark-style CPU or memory profiling capture metadata and hotspots."""

    id: str = Field(min_length=1, description="Unique profile run identifier.")
    tool: Literal["py-spy", "memray", "pprof-cpu", "pprof-heap", "node-cpu", "node-heap"] = Field(
        default="py-spy",
        description="Profiler backend.",
    )
    duration_s: int = Field(ge=1, description="Capture duration in seconds.")
    total_samples: int = Field(ge=0, description="Total captured stack samples.")
    status: Literal["idle", "running", "completed", "error"] = Field(
        default="completed",
        description="Profile run status.",
    )
    hotspots: list[ProfileHotspot] = Field(default_factory=list, description="Ranked hotspots.")
    flamegraph_svg: str = Field(default="", description="Self-contained offline flamegraph SVG.")


class RunHistoryEntry(LocalProdModel):
    """Saved smoke, load, or profiler run snapshot for Run A vs. Run B comparison."""

    id: str = Field(min_length=1, description="Unique history entry identifier.")
    label: str = Field(min_length=1, description="Human-readable run title.")
    kind: Literal["smoke", "load", "profile"] = Field(description="Snapshot type.")
    created_at: str = Field(min_length=1, description="ISO-8601 UTC timestamp.")
    project_slug: str = Field(min_length=1, description="Associated project slug.")
    summary: str = Field(default="", description="One-line outcome summary.")
    metrics: dict[str, float | int | str] = Field(
        default_factory=dict,
        description="Key tabular comparison metrics.",
    )


class DemoAppInfo(LocalProdModel):
    """Metadata for a built-in one-click multi-framework example application."""

    id: str = Field(min_length=1, description="Demo identifier.")
    name: str = Field(min_length=1, description="Display title.")
    framework: str = Field(min_length=1, description="Web framework name.")
    language: str = Field(min_length=1, description="Primary runtime language.")
    description: str = Field(default="", description="Short overview of demo parity features.")
    port: int = Field(ge=1, le=65535, description="Default internal application port.")
    domain: str = Field(min_length=1, description="Default private fake domain.")
    features: list[str] = Field(default_factory=list, description="Highlighted parity behaviors.")

    @field_validator("domain")
    @classmethod
    def validate_demo_domain(cls, value: str) -> str:
        """Restrict demo domains to private `.internal` or `.test` TLDs."""
        if not DOMAIN_PATTERN.match(value):
            raise ValueError(f"Invalid private domain: {value!r}")
        return value


class ProjectConfig(LocalProdModel):
    """Canonical project configuration stored in `.localprod/project.yaml`."""

    slug: str = Field(min_length=1, description="URL-safe unique project slug.")
    name: str = Field(min_length=1, description="Display name of the project.")
    domain: str = Field(min_length=1, description="Private .internal or .test fake domain.")
    mode: Literal["managed", "attach"] = Field(
        default="managed",
        description="Managed container stack or folder-less local port Attach Mode.",
    )
    path: str | None = Field(
        default=None,
        description="Canonical host repository path (None in folder-less Attach Mode).",
    )
    framework: str = Field(default="generic", description="Detected or selected web framework.")
    packager: str = Field(default="requirements.txt", description="Detected dependency manager.")
    app_port: int = Field(default=8000, ge=1, le=65535, description="Application listening port.")
    workers: int = Field(default=2, ge=1, le=128, description="Configured web worker count.")
    max_upload_mb: int = Field(
        default=10,
        ge=1,
        le=4096,
        description="Caddy request_body max_size ceiling in MiB.",
    )
    custom_dockerfile: bool = Field(
        default=False,
        description="Whether a user Dockerfile was detected in the repository.",
    )
    use_custom_dockerfile: bool = Field(
        default=False,
        description="Whether to build using the repository's custom Dockerfile.",
    )
    apt_packages: list[str] = Field(
        default_factory=list,
        description="Validated extra apt package names for Dockerfile.prod.",
    )
    pre_start_cmd: str = Field(default="", description="Optional pre-start command (migrations).")
    start_cmd: str = Field(default="", description="Production process startup command.")
    health_path: str = Field(default="/health", description="Fast 200 OK healthcheck route.")
    lan_access: bool = Field(
        default=False,
        description="Opt-in 0.0.0.0 proxy binding for mobile/LAN testing.",
    )
    throttling_mode: Literal["off", "4g", "3g"] = Field(
        default="off",
        description="Selected Toxiproxy slow-network profile.",
    )
    workspace_trusted: bool = Field(
        default=True,
        description="Whether explicit workspace trust was granted for project commands.",
    )
    resources: ResourceLimits = Field(
        default_factory=ResourceLimits,
        description="VPS resource preset and cgroup limits.",
    )
    profiles: list[str] = Field(
        default_factory=list,
        description="Enabled optional Docker Compose service profiles.",
    )
    env_vars: list[EnvVarItem] = Field(
        default_factory=list,
        description="Non-secret and masked secret environment variable descriptors.",
    )

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        """Enforce private `.internal` / `.test` domain allowlist."""
        if not DOMAIN_PATTERN.match(value):
            raise ValueError(f"Invalid private domain: {value!r}")
        return value

    @field_validator("apt_packages")
    @classmethod
    def validate_apt_packages(cls, values: list[str]) -> list[str]:
        """Enforce strict Debian apt package allowlist regex."""
        for pkg in values:
            if not APT_PACKAGE_PATTERN.match(pkg):
                raise ValueError(f"Invalid apt package name: {pkg!r}")
        return values


class PgQueryStatItem(LocalProdModel):
    """Aggregated, redacted Postgres `pg_stat_statements` query fingerprint summary."""

    query_fingerprint: str = Field(
        min_length=1,
        description="Normalized and secret-redacted SQL query fingerprint.",
    )
    calls: int = Field(ge=0, description="Total execution count across grouped statements.")
    total_ms: float = Field(ge=0.0, description="Cumulative execution time in milliseconds.")
    mean_ms: float = Field(ge=0.0, description="Weighted mean execution time in milliseconds.")
    max_ms: float = Field(ge=0.0, description="Peak single-execution time in milliseconds.")
    rows: int = Field(ge=0, description="Total rows returned or affected.")
    is_slow: bool = Field(
        default=False,
        description="True when mean_ms or max_ms exceeds configured slow-query thresholds.",
    )
    probable_n_plus_one: bool = Field(
        default=False,
        description="True when repeated narrow SELECT lookups indicate an N+1 query burst.",
    )


class PgStatSummary(LocalProdModel):
    """DB-side Postgres `pg_stat_statements` slow-query and probable N+1 summary."""

    extension_enabled: bool = Field(
        default=True,
        description="Whether `pg_stat_statements` extension is active in the target database.",
    )
    slow_query_count: int = Field(
        default=0,
        ge=0,
        description="Count of summarized fingerprints flagged as slow queries.",
    )
    n_plus_one_count: int = Field(
        default=0,
        ge=0,
        description="Count of summarized fingerprints flagged as probable N+1 bursts.",
    )
    queries: list[PgQueryStatItem] = Field(
        default_factory=list,
        description="Ranked, redacted SQL query stat rows.",
    )
    collected_at: str = Field(
        default="",
        description="ISO-8601 UTC timestamp when stats were collected.",
    )


class MockWorkspaceFixture(LocalProdModel):
    """Top-level offline workspace snapshot shared between `?mock=1` UI and backend contracts."""

    active_project_slug: str = Field(min_length=1, description="Initially selected project slug.")
    projects: list[ProjectConfig] = Field(min_length=1, description="Registered local projects.")
    prechecks: PrecheckResult = Field(description="Host Docker and port conflict pre-checks.")
    services: dict[str, list[ServiceState]] = Field(
        description="Service row states keyed by project slug.",
    )
    smoke_checks: list[SmokeCheckItem] = Field(description="Stage 1 smoke and security checks.")
    flows: list[FlowDefinition] = Field(description="Recorded and imported user workflows.")
    load_config: LoadTestConfig = Field(description="Stage 2 load test configuration.")
    load_snapshot: LoadTestSnapshot = Field(description="Stage 2 live/completed load metrics.")
    profile: ProfileResult = Field(description="Latest py-spy or memray profile snapshot.")
    history: list[RunHistoryEntry] = Field(description="Saved run snapshots for diffing.")
    demo_apps: list[DemoAppInfo] = Field(description="Built-in multi-framework demo catalog.")
    caddyfile_preview: dict[str, str] = Field(
        description="Read-only generated Caddyfile preview keyed by project slug.",
    )
    logs: dict[str, dict[str, list[str]]] = Field(
        description="Per-project, per-service recent log lines.",
    )
    pg_stats: PgStatSummary | None = Field(
        default=None,
        description="Optional DB-side Postgres pg_stat_statements slow-query and N+1 summary.",
    )
