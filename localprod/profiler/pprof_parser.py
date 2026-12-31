"""Zero-dependency pure-Python `pprof` (`perftools.profiles.Profile`) parser & Compose override."""

from __future__ import annotations

import gzip
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

import yaml

from localprod.config.paths import safe_join
from localprod.models import ProfileHotspot

PPROF_OVERRIDE_FILENAME: Final[str] = "docker-compose.pprof.yml"
PPROF_INTERNAL_PORT: Final[int] = 6060
PPROF_INTERNAL_ADDR: Final[str] = f"0.0.0.0:{PPROF_INTERNAL_PORT}"

_GZIP_MAGIC: Final[bytes] = b"\x1f\x8b"
_MAX_VARINT_SHIFT: Final[int] = 63


@dataclass(slots=True)
class _PprofValueType:
    type_idx: int = 0
    unit_idx: int = 0


@dataclass(slots=True)
class _PprofSample:
    location_ids: list[int] = field(default_factory=list)
    values: list[int] = field(default_factory=list)


@dataclass(slots=True)
class _PprofLine:
    function_id: int = 0
    line: int = 0


@dataclass(slots=True)
class _PprofLocation:
    location_id: int = 0
    lines: list[_PprofLine] = field(default_factory=list)


@dataclass(slots=True)
class _PprofFunction:
    function_id: int = 0
    name_idx: int = 0
    system_name_idx: int = 0
    filename_idx: int = 0
    start_line: int = 0


@dataclass(slots=True)
class _PprofProfile:
    sample_types: list[_PprofValueType] = field(default_factory=list)
    samples: list[_PprofSample] = field(default_factory=list)
    locations: dict[int, _PprofLocation] = field(default_factory=dict)
    functions: dict[int, _PprofFunction] = field(default_factory=dict)
    string_table: list[str] = field(default_factory=list)


def _to_signed_int64(value: int) -> int:
    """Interpret an unsigned 64-bit protobuf varint as signed two's complement int64."""
    masked = value & 0xFFFFFFFFFFFFFFFF
    return masked - (1 << 64) if (masked & (1 << 63)) else masked


def _read_varint(buf: memoryview, pos: int, end: int) -> tuple[int, int]:
    """Decode one protobuf base-128 varint starting at `pos` within `buf[:end]`."""
    result = 0
    shift = 0
    while pos < end:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > _MAX_VARINT_SHIFT:
            raise ValueError("Malformed protobuf varint: exceeds 10 bytes")
    raise ValueError("Truncated protobuf varint")


def _iter_fields(buf: memoryview, start: int = 0, end: int | None = None):
    """Yield `(field_number, wire_type, value)` tuples from a protobuf message slice."""
    limit = len(buf) if end is None else end
    pos = start
    while pos < limit:
        tag, pos = _read_varint(buf, pos, limit)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0:
            raise ValueError(f"Invalid protobuf field number: {field_num}")

        if wire_type == 0:
            val, pos = _read_varint(buf, pos, limit)
            yield field_num, wire_type, val
        elif wire_type == 1:
            if pos + 8 > limit:
                raise ValueError("Truncated protobuf 64-bit fixed field")
            yield field_num, wire_type, buf[pos : pos + 8]
            pos += 8
        elif wire_type == 2:
            length, pos = _read_varint(buf, pos, limit)
            if length < 0 or pos + length > limit:
                raise ValueError("Truncated protobuf length-delimited field")
            yield field_num, wire_type, buf[pos : pos + length]
            pos += length
        elif wire_type == 5:
            if pos + 4 > limit:
                raise ValueError("Truncated protobuf 32-bit fixed field")
            yield field_num, wire_type, buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def _decode_packed_varints(chunk: memoryview, *, signed: bool = False) -> list[int]:
    """Decode a packed repeated varint buffer into unsigned or signed int64 values."""
    out: list[int] = []
    pos = 0
    end = len(chunk)
    while pos < end:
        val, pos = _read_varint(chunk, pos, end)
        out.append(_to_signed_int64(val) if signed else val)
    return out


def _parse_value_type(chunk: memoryview) -> _PprofValueType:
    vt = _PprofValueType()
    for field_num, wire_type, val in _iter_fields(chunk):
        if field_num == 1 and wire_type == 0:
            vt.type_idx = _to_signed_int64(val)
        elif field_num == 2 and wire_type == 0:
            vt.unit_idx = _to_signed_int64(val)
    return vt


def _parse_sample(chunk: memoryview) -> _PprofSample:
    sample = _PprofSample()
    for field_num, wire_type, val in _iter_fields(chunk):
        if field_num == 1:
            if wire_type == 0:
                sample.location_ids.append(val)
            elif wire_type == 2:
                sample.location_ids.extend(_decode_packed_varints(val, signed=False))
            else:
                raise ValueError(f"Unexpected wire type {wire_type} for Sample.location_id")
        elif field_num == 2:
            if wire_type == 0:
                sample.values.append(_to_signed_int64(val))
            elif wire_type == 2:
                sample.values.extend(_decode_packed_varints(val, signed=True))
            else:
                raise ValueError(f"Unexpected wire type {wire_type} for Sample.value")
    return sample


def _parse_line(chunk: memoryview) -> _PprofLine:
    line = _PprofLine()
    for field_num, wire_type, val in _iter_fields(chunk):
        if field_num == 1 and wire_type == 0:
            line.function_id = val
        elif field_num == 2 and wire_type == 0:
            line.line = _to_signed_int64(val)
    return line


def _parse_location(chunk: memoryview) -> _PprofLocation:
    loc = _PprofLocation()
    for field_num, wire_type, val in _iter_fields(chunk):
        if field_num == 1 and wire_type == 0:
            loc.location_id = val
        elif field_num == 4 and wire_type == 2:
            loc.lines.append(_parse_line(val))
    return loc


def _parse_function(chunk: memoryview) -> _PprofFunction:
    fn = _PprofFunction()
    for field_num, wire_type, val in _iter_fields(chunk):
        if field_num == 1 and wire_type == 0:
            fn.function_id = val
        elif field_num == 2 and wire_type == 0:
            fn.name_idx = _to_signed_int64(val)
        elif field_num == 3 and wire_type == 0:
            fn.system_name_idx = _to_signed_int64(val)
        elif field_num == 4 and wire_type == 0:
            fn.filename_idx = _to_signed_int64(val)
        elif field_num == 5 and wire_type == 0:
            fn.start_line = _to_signed_int64(val)
    return fn


def _decode_profile(raw_bytes: bytes | bytearray | memoryview) -> _PprofProfile:
    """Decompress optional gzip wrapper and decode `perftools.profiles.Profile`."""
    payload = bytes(raw_bytes)
    if not payload:
        raise ValueError("Empty pprof payload")

    if payload[:2] == _GZIP_MAGIC:
        try:
            payload = gzip.decompress(payload)
        except (EOFError, OSError, zlib.error) as exc:
            raise ValueError(f"Invalid gzip-compressed pprof payload: {exc}") from exc
        if not payload:
            raise ValueError("Empty pprof payload after gzip decompression")

    view = memoryview(payload)
    profile = _PprofProfile()
    for field_num, wire_type, val in _iter_fields(view):
        if field_num == 1 and wire_type == 2:
            profile.sample_types.append(_parse_value_type(val))
        elif field_num == 2 and wire_type == 2:
            profile.samples.append(_parse_sample(val))
        elif field_num == 4 and wire_type == 2:
            loc = _parse_location(val)
            if loc.location_id:
                profile.locations[loc.location_id] = loc
        elif field_num == 5 and wire_type == 2:
            fn = _parse_function(val)
            if fn.function_id:
                profile.functions[fn.function_id] = fn
        elif field_num == 6 and wire_type == 2:
            profile.string_table.append(bytes(val).decode("utf-8", errors="replace"))
    return profile


def _lookup_string(string_table: list[str], index: int) -> str:
    """Safely look up a `string_table` entry by index."""
    if 0 <= index < len(string_table):
        return string_table[index].strip()
    return ""


def _positive_total_for_index(samples: list[_PprofSample], idx: int) -> int:
    """Sum strictly positive sample values at `idx`."""
    total = 0
    for sample in samples:
        if idx < len(sample.values) and sample.values[idx] > 0:
            total += sample.values[idx]
    return total


def _select_value_index(profile: _PprofProfile, normalized_mode: Literal["cpu", "heap"]) -> int:
    """Choose the best sample value column index for CPU or heap profiling."""
    type_names = [
        _lookup_string(profile.string_table, vt.type_idx).lower()
        for vt in profile.sample_types
    ]
    preferred = (
        ("cpu", "samples")
        if normalized_mode == "cpu"
        else ("inuse_space", "alloc_space", "inuse_objects", "alloc_objects")
    )

    first_match: int | None = None
    for wanted in preferred:
        for idx, name in enumerate(type_names):
            if name == wanted:
                if first_match is None:
                    first_match = idx
                if _positive_total_for_index(profile.samples, idx) > 0:
                    return idx
    if first_match is not None:
        return first_match

    # Fallback: prefer last index with positive weight, else last index or 0.
    num_types = len(type_names)
    if num_types == 0 and profile.samples:
        num_types = max((len(s.values) for s in profile.samples), default=0)
    for idx in range(num_types - 1, -1, -1):
        if _positive_total_for_index(profile.samples, idx) > 0:
            return idx
    return max(0, num_types - 1)


def parse_pprof_protobuf(
    raw_bytes: bytes | bytearray | memoryview,
    *,
    mode: Literal["cpu", "heap", "pprof-cpu", "pprof-heap"] = "cpu",
    top_n: int = 20,
) -> tuple[int, list[ProfileHotspot]]:
    """Parse gzipped or raw Go `pprof` protobuf bytes into `(total_weight, hotspots)`."""
    mode_norm_map: dict[str, Literal["cpu", "heap"]] = {
        "cpu": "cpu",
        "pprof-cpu": "cpu",
        "heap": "heap",
        "pprof-heap": "heap",
    }
    normalized_mode = mode_norm_map.get(str(mode).strip().lower())
    if normalized_mode is None:
        raise ValueError(f"Unsupported pprof mode: {mode!r} (expected 'cpu' or 'heap')")

    profile = _decode_profile(raw_bytes)
    if not profile.samples:
        return 0, []

    val_idx = _select_value_index(profile, normalized_mode)

    def _resolve_line(line: _PprofLine) -> tuple[str, str, int]:
        fn = profile.functions.get(line.function_id)
        if fn is None:
            return "<unknown>", "<unknown>", 0
        fn_name = (
            _lookup_string(profile.string_table, fn.name_idx)
            or _lookup_string(profile.string_table, fn.system_name_idx)
            or "<unknown>"
        )
        filename = _lookup_string(profile.string_table, fn.filename_idx) or "<unknown>"
        line_no = fn.start_line if fn.start_line > 0 else max(0, line.line)
        return fn_name, filename, line_no

    self_counts: dict[tuple[str, str], int] = defaultdict(int)
    total_counts: dict[tuple[str, str], int] = defaultdict(int)
    rep_lines: dict[tuple[str, str], int] = {}
    total_weight = 0

    for sample in profile.samples:
        if val_idx >= len(sample.values):
            continue
        weight = sample.values[val_idx]
        if weight <= 0:
            continue

        # In pprof, Sample.location_id[0] is the leaf location, and within each Location
        # repeated Line entries are ordered innermost (leaf) first to outermost caller last.
        expanded_frames: list[tuple[str, str]] = []
        for loc_id in sample.location_ids:
            loc = profile.locations.get(loc_id)
            if loc is None or not loc.lines:
                expanded_frames.append(("<unknown>", "<unknown>"))
                continue
            for line in loc.lines:
                fn_name, filename, line_no = _resolve_line(line)
                fkey = (fn_name, filename)
                if line_no > 0 and (fkey not in rep_lines or line_no < rep_lines[fkey]):
                    rep_lines[fkey] = line_no
                expanded_frames.append(fkey)

        if not expanded_frames:
            continue

        total_weight += weight
        self_counts[expanded_frames[0]] += weight

        seen_in_stack: set[tuple[str, str]] = set()
        for fkey in expanded_frames:
            if fkey not in seen_in_stack:
                seen_in_stack.add(fkey)
                total_counts[fkey] += weight

    if total_weight <= 0 or not total_counts:
        return 0, []

    ranked = sorted(
        total_counts.items(),
        key=lambda item: (self_counts.get(item[0], 0), item[1]),
        reverse=True,
    )

    hotspots: list[ProfileHotspot] = []
    for (fn_name, filename), inclusive_w in ranked[: max(1, int(top_n))]:
        excl_w = self_counts.get((fn_name, filename), 0)
        line_no = rep_lines.get((fn_name, filename), 0)
        module_name = f"{filename}:{line_no}" if line_no > 0 else filename
        self_pct = max(0.0, min(100.0, round((excl_w / total_weight) * 100.0, 2)))
        total_pct = max(0.0, min(100.0, round((inclusive_w / total_weight) * 100.0, 2)))
        hotspots.append(
            ProfileHotspot(
                function=fn_name[:120],
                module=module_name[:180],
                self_pct=self_pct,
                total_pct=total_pct,
                samples=max(0, int(excl_w if excl_w > 0 else inclusive_w)),
            )
        )
    return int(total_weight), hotspots


def build_pprof_override_dict(*, addr: str = PPROF_INTERNAL_ADDR) -> dict[str, Any]:
    """Build opt-in `docker-compose.pprof.yml` enabling internal `:6060` pprof (no host ports)."""
    clean_addr = str(addr or PPROF_INTERNAL_ADDR).strip() or PPROF_INTERNAL_ADDR
    return {
        "services": {
            "app": {
                "environment": {
                    "LOCALPROD_ENABLE_PPROF": "1",
                    "LOCALPROD_PPROF_ADDR": clean_addr,
                }
            }
        }
    }


def render_pprof_override_yaml(*, addr: str = PPROF_INTERNAL_ADDR) -> str:
    """Serialize the opt-in Go pprof Compose override strictly via `yaml.safe_dump` (LF)."""
    override = build_pprof_override_dict(addr=addr)
    header = (
        "# Generated by LocalProd — opt-in Go net/http/pprof override "
        "(internal localprod_net :6060 only; zero host ports published).\n"
    )
    dumped = yaml.safe_dump(override, sort_keys=False, allow_unicode=True).replace("\r\n", "\n")
    return header + dumped


def write_pprof_override(
    runtime_dir: Path,
    *,
    addr: str = PPROF_INTERNAL_ADDR,
) -> Path:
    """Write `docker-compose.pprof.yml` safely into `runtime_dir` with UTF-8 LF line endings."""
    resolved = Path(runtime_dir).expanduser().resolve(strict=False)
    resolved.mkdir(parents=True, exist_ok=True)
    override_path = safe_join(resolved, PPROF_OVERRIDE_FILENAME)
    with override_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_pprof_override_yaml(addr=addr))
    return override_path


__all__ = [
    "PPROF_INTERNAL_ADDR",
    "PPROF_INTERNAL_PORT",
    "PPROF_OVERRIDE_FILENAME",
    "build_pprof_override_dict",
    "parse_pprof_protobuf",
    "render_pprof_override_yaml",
    "write_pprof_override",
]
