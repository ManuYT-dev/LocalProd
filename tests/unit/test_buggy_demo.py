"""Unit tests for the intentional-bug FastAPI Fault Lab (`examples/buggy-demo/`)."""

from __future__ import annotations

import importlib.util
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.unit

BUGGY_MAIN_PATH = (
    Path(__file__).resolve().parent.parent.parent / "examples" / "buggy-demo" / "main.py"
)


def _load_buggy_module() -> Any:
    spec = importlib.util.spec_from_file_location("localprod_buggy_demo_main", BUGGY_MAIN_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def buggy_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Any, TestClient]]:
    mod = _load_buggy_module()
    monkeypatch.setattr(mod, "MISCONFIG_FLAG_PATH", tmp_path / "misconfig.flag")
    mod.set_misconfig_enabled(False)
    mod.reset_stop_loops()
    with TestClient(mod.app) as client:
        yield mod, client
    mod.signal_stop_loops()
    mod.set_misconfig_enabled(False)


def test_buggy_demo_healthy_baseline_routes(buggy_env: tuple[Any, TestClient]) -> None:
    _, client = buggy_env

    root = client.get("/", headers={"X-Forwarded-Proto": "https"})
    assert root.status_code == 200
    body = root.json()
    assert body["service"] == "localprod-demo-buggy"
    assert body["misconfig_enabled"] is False
    assert "debug" not in body
    assert root.headers["x-content-type-options"] == "nosniff"
    assert root.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in root.headers

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    cookie = client.get("/set-cookie", headers={"X-Forwarded-Proto": "https"})
    assert cookie.status_code == 200
    set_cookie_hdr = cookie.headers["set-cookie"].lower()
    assert "secure" in set_cookie_hdr
    assert "httponly" in set_cookie_hdr

    static_resp = client.get("/static/app.txt")
    assert static_resp.status_code == 200
    assert "localprod-buggy-demo-static-asset" in static_resp.text

    bad_404 = client.get("/does-not-exist")
    assert bad_404.status_code == 404
    assert "Traceback" not in bad_404.text


def test_buggy_demo_cpu_spin_and_infinite_loop_cooperative_stop(
    buggy_env: tuple[Any, TestClient],
) -> None:
    mod, client = buggy_env

    # Bounded spin returns function name and honors safety upper bound.
    spin = client.get("/bug/cpu-spin?seconds=0.08")
    assert spin.status_code == 200
    data = spin.json()
    assert data["function"] == "burn_cpu_forever"
    assert data["bounded"] is True
    assert data["iterations"] > 0

    over_bound = client.get("/bug/cpu-spin?seconds=999")
    assert over_bound.status_code == 422

    # Unbounded loop spins until cooperative stop hook is triggered.
    outcome: dict[str, Any] = {}

    def _run_infinite() -> None:
        outcome["result"] = mod.burn_cpu_forever(max_seconds=None)

    worker = threading.Thread(target=_run_infinite, daemon=True)
    worker.start()
    time.sleep(0.08)
    assert worker.is_alive()
    mod.signal_stop_loops()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert outcome["result"]["status"] == "stopped"
    assert outcome["result"]["function"] == "burn_cpu_forever"
    assert outcome["result"]["bounded"] is False


def test_buggy_demo_slow_block_and_memory_spike_bounds(
    buggy_env: tuple[Any, TestClient],
) -> None:
    _, client = buggy_env

    slow = client.get("/bug/slow-block?ms=20")
    assert slow.status_code == 200
    assert slow.json()["fault"] == "slow_block"
    assert slow.json()["blocked_ms"] == 20

    slow_bad = client.get("/bug/slow-block?ms=99999")
    assert slow_bad.status_code == 422

    mem_ok = client.get("/bug/memory-spike?mb=1&hold_seconds=0.05")
    assert mem_ok.status_code == 200
    assert mem_ok.json()["allocated_mb"] == 1

    mem_bad = client.get("/bug/memory-spike?mb=4096")
    assert mem_bad.status_code == 422


def test_buggy_demo_misconfig_toggle_exposes_audit_findings(
    buggy_env: tuple[Any, TestClient],
) -> None:
    _, client = buggy_env

    on_resp = client.post("/bug/misconfig?enabled=true")
    assert on_resp.status_code == 200
    assert on_resp.json()["misconfig_enabled"] is True

    root = client.get("/", headers={"Origin": "https://evil.example"})
    assert root.status_code == 200
    assert root.json()["debug"] is True
    assert root.headers["access-control-allow-origin"] == "https://evil.example"
    assert "x-frame-options" not in root.headers
    assert "content-security-policy" not in root.headers

    cookie = client.get("/set-cookie", headers={"X-Forwarded-Proto": "https"})
    assert cookie.json()["secure"] is False
    assert cookie.json()["httponly"] is False

    leak_404 = client.get("/missing-secret-route")
    assert leak_404.status_code == 404
    assert "Traceback (most recent call last):" in leak_404.text

    # Toggle back off via GET convenience parameter.
    off_resp = client.get("/bug/misconfig?enabled=false")
    assert off_resp.status_code == 200
    assert off_resp.json()["misconfig_enabled"] is False
    clean_root = client.get("/")
    assert "debug" not in clean_root.json()
