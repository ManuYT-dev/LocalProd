"""Transparent ASGI proxy recorder, streaming uploads, and mandatory pre-disk scrubber."""

from localprod.recorder.assertions import (
    AssertionResult,
    evaluate_step_assertion,
    expand_placeholders,
    parse_csv_accounts,
)
from localprod.recorder.generators import (
    SYNTHETIC_UPLOAD_SPECS,
    build_synthetic_upload_bytes,
    get_upload_spec,
    iter_synthetic_upload,
    stream_upload_probe_https,
)
from localprod.recorder.har import parse_and_scrub_har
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
    "AssertionResult",
    "DEFAULT_RECORDER_PORT",
    "DEFAULT_RECORDER_UPSTREAM",
    "FlowScrubber",
    "RECORDER_SIDECAR_FILENAME",
    "RECORDER_SIDECAR_SCRIPT",
    "RecorderProxyApp",
    "STATIC_NOISE_EXTENSIONS",
    "SYNTHETIC_UPLOAD_SPECS",
    "build_synthetic_upload_bytes",
    "create_recorder_app",
    "evaluate_step_assertion",
    "expand_placeholders",
    "get_upload_spec",
    "is_static_noise_path",
    "iter_synthetic_upload",
    "parse_and_scrub_har",
    "parse_csv_accounts",
    "sanitize_upload_filename",
    "stream_upload_probe_https",
    "write_recorder_sidecar_script",
    "write_scrubbed_flow",
]
