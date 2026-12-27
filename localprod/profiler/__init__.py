"""Python spark-style CPU (py-spy) and memory (memray) profiling integration."""

from __future__ import annotations

from localprod.profiler.manager import (
    ProfilerError,
    ProfilerManager,
    ProfilerUnsupportedRuntimeError,
)
from localprod.profiler.memray_runner import (
    MEMRAY_CACHE_VOLUME,
    build_memray_override_dict,
    parse_memray_stats_json,
    write_memray_override,
)
from localprod.profiler.pyspy import (
    PYSPY_DOCKERFILE_NAME,
    PYSPY_IMAGE_VERSION,
    PYSPY_OVERRIDE_FILENAME,
    build_pyspy_override_dict,
    parse_speedscope_json,
    render_flamegraph_svg,
    render_pyspy_dockerfile,
    write_pyspy_override,
)

__all__ = [
    "MEMRAY_CACHE_VOLUME",
    "PYSPY_DOCKERFILE_NAME",
    "PYSPY_IMAGE_VERSION",
    "PYSPY_OVERRIDE_FILENAME",
    "ProfilerError",
    "ProfilerManager",
    "ProfilerUnsupportedRuntimeError",
    "build_memray_override_dict",
    "build_pyspy_override_dict",
    "parse_memray_stats_json",
    "parse_speedscope_json",
    "render_flamegraph_svg",
    "render_pyspy_dockerfile",
    "write_memray_override",
    "write_pyspy_override",
]
