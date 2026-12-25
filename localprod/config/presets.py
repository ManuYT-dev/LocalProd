"""Canonical VPS resource presets, CPU unit converters, and VM-aware RAM headroom math."""

from __future__ import annotations

import math
from typing import Final, Literal

from pydantic import Field

from localprod.models import LocalProdModel, ResourceLimits

PresetName = Literal["tiny", "small", "medium", "unlimited", "custom"]
HeadroomLevel = Literal["ok", "warning", "critical", "unlimited"]
BindingConstraint = Literal["docker_vm", "host"]

HEADROOM_WARNING_PCT: Final[float] = 70.0
HEADROOM_CRITICAL_PCT: Final[float] = 80.0
DEFAULT_PIDS_LIMIT: Final[int] = 256


class ResourcePresetSpec(LocalProdModel):
    """Canonical definition of a VPS resource preset."""

    preset: PresetName = Field(description="Preset identifier.")
    label: str = Field(min_length=1, description="Human-readable preset name.")
    cpus: float | None = Field(
        default=None,
        gt=0.0,
        description="CPU core cap (None=unlimited).",
    )
    memory_mb: int | None = Field(
        default=None,
        gt=0,
        description="RAM cap in MiB (None=unlimited).",
    )
    swap_lock: bool = Field(
        default=True,
        description="Whether memswap_limit matches mem_limit to surface OOM 137.",
    )
    pids_limit: int | None = Field(
        default=DEFAULT_PIDS_LIMIT,
        gt=0,
        description="Process/thread count ceiling (None=unlimited).",
    )
    description: str = Field(default="", description="Short summary of the preset profile.")


RESOURCE_PRESETS: Final[dict[PresetName, ResourcePresetSpec]] = {
    "tiny": ResourcePresetSpec(
        preset="tiny",
        label="Tiny VPS",
        cpus=0.5,
        memory_mb=512,
        swap_lock=True,
        pids_limit=DEFAULT_PIDS_LIMIT,
        description="Entry-level VPS profile (0.5 vCPU / 512 MB RAM, Swap-Lock enabled).",
    ),
    "small": ResourcePresetSpec(
        preset="small",
        label="Small",
        cpus=1.0,
        memory_mb=2048,
        swap_lock=True,
        pids_limit=DEFAULT_PIDS_LIMIT,
        description="Standard production starter profile (1.0 vCPU / 2048 MB RAM).",
    ),
    "medium": ResourcePresetSpec(
        preset="medium",
        label="Medium",
        cpus=2.0,
        memory_mb=4096,
        swap_lock=True,
        pids_limit=DEFAULT_PIDS_LIMIT,
        description="Mid-size application profile (2.0 vCPU / 4096 MB RAM).",
    ),
    "unlimited": ResourcePresetSpec(
        preset="unlimited",
        label="Unlimited",
        cpus=None,
        memory_mb=None,
        swap_lock=False,
        pids_limit=None,
        description="No container cgroup CPU, memory, swap, or pids limits.",
    ),
    "custom": ResourcePresetSpec(
        preset="custom",
        label="Custom",
        cpus=1.0,
        memory_mb=2048,
        swap_lock=True,
        pids_limit=DEFAULT_PIDS_LIMIT,
        description="User-tuned custom CPU, RAM, and Swap-Lock limits.",
    ),
}


class HeadroomAssessment(LocalProdModel):
    """VM-aware RAM headroom evaluation comparing configured RAM against min(host, Docker VM)."""

    memory_mb: int | None = Field(
        default=None,
        gt=0,
        description="Configured container memory cap in MiB (None when unlimited).",
    )
    host_ram_mb: int = Field(ge=0, description="Total physical host RAM in MiB.")
    docker_vm_ram_mb: int | None = Field(
        default=None,
        ge=0,
        description="Docker Engine / Docker Desktop VM RAM in MiB when available.",
    )
    effective_ram_mb: int = Field(
        ge=0,
        description="Effective RAM ceiling min(host_ram_mb, docker_vm_ram_mb).",
    )
    binding_constraint: BindingConstraint = Field(
        description="Whether Docker VM RAM or physical host RAM is the binding ceiling.",
    )
    usage_pct: float | None = Field(
        default=None,
        ge=0.0,
        description="Percentage of effective_ram_mb consumed by memory_mb.",
    )
    level: HeadroomLevel = Field(
        description="ok (<=70%), warning (>70%..80%), critical (>80%), or unlimited.",
    )
    message: str = Field(description="Actionable human-readable headroom assessment.")


def get_resource_preset(preset: str) -> ResourcePresetSpec:
    """Return the canonical `ResourcePresetSpec` for `preset`."""
    normalized = preset.strip().lower()
    if normalized not in RESOURCE_PRESETS:
        raise ValueError(f"Unknown resource preset: {preset!r}")
    return RESOURCE_PRESETS[normalized]  # type: ignore[index]


def preset_to_resource_limits(preset: str) -> ResourceLimits:
    """Build a canonical `ResourceLimits` instance for a named preset."""
    spec = get_resource_preset(preset)
    return ResourceLimits(
        preset=spec.preset,
        cpus=spec.cpus,
        memory_mb=spec.memory_mb,
        swap_lock=spec.swap_lock,
        pids_limit=spec.pids_limit,
    )


def cpu_vcpu_to_pct(cpus: float) -> int:
    """Convert vCPU count (e.g. `0.5`, `1.0`, `2.0`) to integer CPU percentage (`50`, `100`)."""
    if isinstance(cpus, bool) or not math.isfinite(cpus) or cpus <= 0.0:
        raise ValueError(f"cpus must be a positive finite number, got {cpus!r}")
    return max(1, int(round(cpus * 100.0)))


def cpu_pct_to_vcpu(pct: float) -> float:
    """Convert CPU percentage (e.g. `50`, `150`) to vCPU count (`0.5`, `1.5`)."""
    if isinstance(pct, bool) or not math.isfinite(pct) or pct <= 0.0:
        raise ValueError(f"pct must be a positive finite number, got {pct!r}")
    return round(pct / 100.0, 2)


def compute_headroom(
    memory_mb: int | None,
    host_ram_mb: int,
    docker_vm_ram_mb: int | None = None,
) -> HeadroomAssessment:
    """Evaluate configured RAM against `min(host_ram_mb, docker_vm_ram_mb)`."""
    if host_ram_mb < 0:
        raise ValueError(f"host_ram_mb must be non-negative, got {host_ram_mb!r}")
    if docker_vm_ram_mb is not None and docker_vm_ram_mb < 0:
        raise ValueError(f"docker_vm_ram_mb must be non-negative, got {docker_vm_ram_mb!r}")
    if memory_mb is not None and memory_mb <= 0:
        raise ValueError(f"memory_mb must be positive when set, got {memory_mb!r}")

    has_vm_cap = docker_vm_ram_mb is not None and docker_vm_ram_mb > 0
    if has_vm_cap and (host_ram_mb == 0 or docker_vm_ram_mb < host_ram_mb):
        assert docker_vm_ram_mb is not None
        effective_ram_mb = docker_vm_ram_mb
        binding_constraint: BindingConstraint = "docker_vm"
        constraint_label = f"Docker VM ({docker_vm_ram_mb} MB)"
    else:
        effective_ram_mb = host_ram_mb
        binding_constraint = "host"
        constraint_label = f"host ({host_ram_mb} MB)"

    if memory_mb is None:
        return HeadroomAssessment(
            memory_mb=None,
            host_ram_mb=host_ram_mb,
            docker_vm_ram_mb=docker_vm_ram_mb,
            effective_ram_mb=effective_ram_mb,
            binding_constraint=binding_constraint,
            usage_pct=None,
            level="unlimited",
            message=(
                f"Unlimited memory configured (no cgroup cap; effective {constraint_label})."
            ),
        )

    if effective_ram_mb <= 0:
        return HeadroomAssessment(
            memory_mb=memory_mb,
            host_ram_mb=host_ram_mb,
            docker_vm_ram_mb=docker_vm_ram_mb,
            effective_ram_mb=0,
            binding_constraint=binding_constraint,
            usage_pct=None,
            level="warning",
            message="Unable to verify RAM headroom because effective host/VM RAM is 0 MB.",
        )

    ratio_pct = (memory_mb / effective_ram_mb) * 100.0
    usage_pct = round(ratio_pct, 1)

    if ratio_pct > HEADROOM_CRITICAL_PCT:
        level: HeadroomLevel = "critical"
        message = (
            f"Critical RAM headroom: {memory_mb} MB uses {usage_pct:.1f}% of effective "
            f"{constraint_label} (>80%). Lower the cap or increase Docker VM memory."
        )
    elif ratio_pct > HEADROOM_WARNING_PCT:
        level = "warning"
        message = (
            f"Tight RAM headroom: {memory_mb} MB uses {usage_pct:.1f}% of effective "
            f"{constraint_label} (>70%)."
        )
    else:
        level = "ok"
        message = (
            f"Healthy RAM headroom: {memory_mb} MB uses {usage_pct:.1f}% of effective "
            f"{constraint_label}."
        )

    return HeadroomAssessment(
        memory_mb=memory_mb,
        host_ram_mb=host_ram_mb,
        docker_vm_ram_mb=docker_vm_ram_mb,
        effective_ram_mb=effective_ram_mb,
        binding_constraint=binding_constraint,
        usage_pct=usage_pct,
        level=level,
        message=message,
    )
