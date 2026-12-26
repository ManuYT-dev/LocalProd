"""Transparent ASGI proxy recorder, streaming uploads, and mandatory pre-disk scrubber."""

from localprod.recorder.proxy import (
    DEFAULT_RECORDER_PORT,
    DEFAULT_RECORDER_UPSTREAM,
    RecorderProxyApp,
    create_recorder_app,
)
from localprod.recorder.scrubber import (
    STATIC_NOISE_EXTENSIONS,
    FlowScrubber,
    is_static_noise_path,
    sanitize_upload_filename,
    write_scrubbed_flow,
)
from localprod.recorder.sidecar_script import (
    RECORDER_SIDECAR_FILENAME,
    RECORDER_SIDECAR_SCRIPT,
    write_recorder_sidecar_script,
)

__all__ = [
    "DEFAULT_RECORDER_PORT",
    "DEFAULT_RECORDER_UPSTREAM",
    "FlowScrubber",
    "RECORDER_SIDECAR_FILENAME",
    "RECORDER_SIDECAR_SCRIPT",
    "RecorderProxyApp",
    "STATIC_NOISE_EXTENSIONS",
    "create_recorder_app",
    "is_static_noise_path",
    "sanitize_upload_filename",
    "write_recorder_sidecar_script",
    "write_scrubbed_flow",
]
