"""Python (`py-spy`/`memray`), Go (`net/http/pprof`), and Node.js V8 profiling integration."""

from __future__ import annotations

from localprod.profiler.manager import (
    SUPPORTED_GO_FRAMEWORKS,
    SUPPORTED_NODE_FRAMEWORKS,
    SUPPORTED_PYTHON_FRAMEWORKS,
    ProfilerError,
    ProfilerManager,
    ProfilerTool,
    ProfilerUnsupportedRuntimeError,
)
from localprod.profiler.memray_runner import (
    MEMRAY_CACHE_VOLUME,
    build_memray_override_dict,
    parse_memray_stats_json,
    write_memray_override,
)
from localprod.profiler.node_profiler import (
    NODE_OVERRIDE_FILENAME,
    NODE_PROFILES_DIR,
    build_node_prof_override_dict,
    node_profile_filename,
    parse_v8_cpuprofile_json,
    parse_v8_heapprofile_json,
    render_node_prof_override_yaml,
    write_node_prof_override,
)
from localprod.profiler.pprof_parser import (
    PPROF_INTERNAL_ADDR,
    PPROF_INTERNAL_PORT,
    PPROF_OVERRIDE_FILENAME,
    build_pprof_override_dict,
    parse_pprof_protobuf,
    render_pprof_override_yaml,
    write_pprof_override,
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
    "NODE_OVERRIDE_FILENAME",
    "NODE_PROFILES_DIR",
    "PPROF_INTERNAL_ADDR",
    "PPROF_INTERNAL_PORT",
    "PPROF_OVERRIDE_FILENAME",
    "PYSPY_DOCKERFILE_NAME",
    "PYSPY_IMAGE_VERSION",
    "PYSPY_OVERRIDE_FILENAME",
    "ProfilerError",
    "ProfilerManager",
    "ProfilerTool",
    "ProfilerUnsupportedRuntimeError",
    "SUPPORTED_GO_FRAMEWORKS",
    "SUPPORTED_NODE_FRAMEWORKS",
    "SUPPORTED_PYTHON_FRAMEWORKS",
    "build_memray_override_dict",
    "build_node_prof_override_dict",
    "build_pprof_override_dict",
    "build_pyspy_override_dict",
    "node_profile_filename",
    "parse_memray_stats_json",
    "parse_pprof_protobuf",
    "parse_speedscope_json",
    "parse_v8_cpuprofile_json",
    "parse_v8_heapprofile_json",
    "render_flamegraph_svg",
    "render_node_prof_override_yaml",
    "render_pprof_override_yaml",
    "render_pyspy_dockerfile",
    "write_memray_override",
    "write_node_prof_override",
    "write_pprof_override",
    "write_pyspy_override",
]
