"""Live Docker integration tests for Postgres snapshot/restore/reset and Toxiproxy 3G."""

from __future__ import annotations

import json
import secrets
import shutil
import socket
import ssl
import statistics
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from localprod.config.caddy import render_caddyfile
from localprod.config.store import ProjectStore
from localprod.docker.client import DockerManager
from localprod.docker.db_ops import DbAndMediaOps
from localprod.docker.pg_stats import collect_pg_stat_summary, reset_pg_stat_statements
from localprod.docker.toxiproxy import ToxiproxyClient, resolve_toxiproxy_admin_url
from localprod.models import ProjectConfig, ResourceLimits

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
MINIMAL_APP_DIR = REPO_ROOT / "tests" / "fixtures" / "minimal_app"


def _pick_ephemeral_port(preferred: int) -> int:
    """Return `preferred` loopback TCP port if free on 127.0.0.1, else pick a free high port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as fallback:
        fallback.bind(("127.0.0.1", 0))
        return int(fallback.getsockname()[1])


def _run_docker(args: list[str], timeout_s: float = 20.0) -> subprocess.CompletedProcess[str]:
    """Run a `docker` CLI command safely with `shell=False`."""
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        timeout=timeout_s,
        check=False,
    )


def _wait_for_postgres_ready(
    pg_cid: str,
    db_name: str,
    db_user: str,
    timeout_s: float = 45.0,
) -> None:
    """Poll `pg_isready` inside the Postgres container until accepting connections."""
    deadline = time.monotonic() + timeout_s
    last_out = ""
    while time.monotonic() < deadline:
        res = _run_docker(
            ["exec", pg_cid, "pg_isready", "-U", db_user, "-d", db_name],
            timeout_s=5.0,
        )
        if res.returncode == 0:
            # Verify psql can run a trivial query (initdb finishes after first ready pulse).
            probe = _run_docker(
                ["exec", pg_cid, "psql", "-U", db_user, "-d", db_name, "-tAc", "SELECT 1;"],
                timeout_s=5.0,
            )
            if probe.returncode == 0 and probe.stdout.strip() == "1":
                return
            last_out = probe.stderr.strip() or probe.stdout.strip()
        else:
            last_out = res.stderr.strip() or res.stdout.strip()
        time.sleep(0.5)
    raise TimeoutError(f"Postgres container {pg_cid} did not become ready: {last_out}")


def _wait_for_toxiproxy_ready(admin_url: str, timeout_s: float = 25.0) -> None:
    """Poll Toxiproxy `/version` until its admin HTTP server is accepting requests."""
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{admin_url}/version", timeout=2.0)
            if resp.status_code == 200:
                return
            last_err = f"HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            last_err = str(exc)
        time.sleep(0.3)
    raise TimeoutError(f"Toxiproxy admin API at {admin_url} not ready: {last_err}")


def _wait_for_https_health(
    https_port: int,
    domain: str,
    caddy_cid: str,
    ca_file: Path,
    timeout_s: float = 35.0,
) -> ssl.SSLContext:
    """Extract ephemeral Caddy `root.crt`, verify `/health`, and return the SSLContext."""
    deadline = time.monotonic() + timeout_s
    url = f"https://127.0.0.1:{https_port}/health"
    last_err = "CA certificate not ready"

    while time.monotonic() < deadline:
        cat_res = _run_docker(
            ["exec", caddy_cid, "cat", "/data/caddy/pki/authorities/local/root.crt"],
            timeout_s=5.0,
        )
        if cat_res.returncode == 0 and "BEGIN CERTIFICATE" in cat_res.stdout:
            ca_file.write_text(cat_res.stdout, encoding="utf-8", newline="\n")
            ssl_ctx = ssl.create_default_context(cafile=str(ca_file))
            try:
                with httpx.Client(verify=ssl_ctx, timeout=4.0) as client:
                    resp = client.get(
                        url,
                        headers={"Host": domain},
                        extensions={"sni_hostname": domain.encode("ascii")},
                    )
                if resp.status_code == 200:
                    return ssl_ctx
                last_err = f"HTTP {resp.status_code}: {resp.text}"
            except (httpx.HTTPError, ssl.SSLError) as exc:
                last_err = str(exc)
        time.sleep(0.4)

    raise TimeoutError(f"HTTPS health endpoint did not become ready at {url}: {last_err}")


def _measure_https_health_seconds(
    https_port: int,
    domain: str,
    ssl_ctx: ssl.SSLContext,
    samples: int = 3,
) -> float:
    """Measure median HTTPS GET `/health` duration in seconds using fresh connections."""
    url = f"https://127.0.0.1:{https_port}/health"
    timings: list[float] = []
    for _ in range(samples):
        start = time.perf_counter()
        with httpx.Client(verify=ssl_ctx, timeout=10.0) as client:
            resp = client.get(
                url,
                headers={"Host": domain},
                extensions={"sni_hostname": domain.encode("ascii")},
            )
        elapsed = time.perf_counter() - start
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}
        timings.append(elapsed)
    return statistics.median(timings)


def test_postgres_snapshot_restore_reset_and_toxiproxy_3g_roundtrip(tmp_path: Path) -> None:
    """Verify Postgres dump/wipe/restore, media snapshot, and live Toxiproxy 3G latency."""
    short_id = secrets.token_hex(4)
    slug = f"svc-{short_id}"
    db_name = slug.replace("-", "_")
    db_user = "localprod"
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)
    toxi_admin_port = _pick_ephemeral_port(18474)
    while toxi_admin_port in {http_port, https_port}:
        toxi_admin_port = _pick_ephemeral_port(0)

    home_dir = tmp_path / "localprod_home"
    runtime_dir = tmp_path / "runtime"
    snaps_dir = tmp_path / "snapshots"
    ca_cert_path = tmp_path / "ephemeral_root.crt"
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=slug,
        name="Services Parity Target",
        domain="services.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        throttling_mode="off",
        resources=ResourceLimits(
            preset="tiny",
            cpus=0.5,
            memory_mb=512,
            swap_lock=True,
            pids_limit=256,
        ),
        profiles=["postgres", "toxiproxy"],
    )
    store.save_project(project)
    store.trust_workspace(app_dir)
    trusted_project = store.get_project(slug)

    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )
    db_ops = DbAndMediaOps(localprod_home=home_dir, snapshot_dir=snaps_dir)

    try:
        manager.up(
            trusted_project,
            project_dir=app_dir,
            runtime_dir=runtime_dir,
            http_port=http_port,
            https_port=https_port,
            compose_project=compose_project,
            build=True,
            pki_volume=pki_volume,
            bind_host="127.0.0.1",
            toxiproxy_admin_port=toxi_admin_port,
        )

        # ---- 1. Postgres safe snapshot -> reset -> restore round-trip ----
        pg_cid = manager._find_container_id(compose_project, "postgres", include_stopped=False)
        _wait_for_postgres_ready(pg_cid, db_name, db_user)

        seed_res = _run_docker(
            [
                "exec",
                pg_cid,
                "psql",
                "-U",
                db_user,
                "-d",
                db_name,
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                (
                    "CREATE TABLE items (id SERIAL PRIMARY KEY, label TEXT NOT NULL); "
                    "INSERT INTO items (label) VALUES ('hello-localprod');"
                ),
            ]
        )
        assert seed_res.returncode == 0, f"Seed failed: {seed_res.stderr}"

        dump_path = db_ops.snapshot_postgres(
            compose_project,
            "seeded-v1",
            db_name=db_name,
            db_user=db_user,
        )
        assert dump_path.is_file()
        assert dump_path.stat().st_size > 0

        # Wipe database cleanly via confirmed reset.
        db_ops.reset_postgres(
            compose_project,
            db_name=db_name,
            db_user=db_user,
            confirmed=True,
        )
        check_wiped = _run_docker(
            [
                "exec",
                pg_cid,
                "psql",
                "-U",
                db_user,
                "-d",
                db_name,
                "-tAc",
                "SELECT COALESCE(to_regclass('public.items')::text, 'MISSING');",
            ]
        )
        assert check_wiped.returncode == 0
        assert check_wiped.stdout.strip() == "MISSING"

        # Restore database cleanly and assert seeded row returned.
        db_ops.restore_postgres(
            compose_project,
            "seeded-v1",
            db_name=db_name,
            db_user=db_user,
        )
        check_restored = _run_docker(
            [
                "exec",
                pg_cid,
                "psql",
                "-U",
                db_user,
                "-d",
                db_name,
                "-tAc",
                "SELECT label FROM items;",
            ]
        )
        assert check_restored.returncode == 0, f"Query failed: {check_restored.stderr}"
        assert check_restored.stdout.strip() == "hello-localprod"

        # ---- 2. Media snapshot -> reset -> restore round-trip ----
        app_cid = manager._find_container_id(compose_project, "app", include_stopped=False)
        mk_media = _run_docker(
            [
                "exec",
                app_cid,
                "sh",
                "-c",
                "mkdir -p /srv/media && printf 'media-ok' > /srv/media/hello.txt",
            ]
        )
        assert mk_media.returncode == 0, f"Media seed failed: {mk_media.stderr}"

        tar_path = db_ops.snapshot_media(compose_project, "seeded-v1", media_path="/srv/media")
        assert tar_path.is_file() and tar_path.stat().st_size > 0

        db_ops.reset_media(compose_project, media_path="/srv/media", confirmed=True)
        gone_check = _run_docker(["exec", app_cid, "test", "!", "-e", "/srv/media/hello.txt"])
        assert gone_check.returncode == 0

        db_ops.restore_media(compose_project, "seeded-v1", media_path="/srv/media")
        restored_media = _run_docker(["exec", app_cid, "cat", "/srv/media/hello.txt"])
        assert restored_media.returncode == 0
        assert restored_media.stdout == "media-ok"

        # ---- 3. Toxiproxy 3G latency round-trip (zero NET_ADMIN) ----
        toxi_cid = manager._find_container_id(compose_project, "toxiproxy", include_stopped=False)
        inspect_toxi = _run_docker(["inspect", toxi_cid])
        assert inspect_toxi.returncode == 0
        toxi_host_cfg = json.loads(inspect_toxi.stdout)[0]["HostConfig"]
        assert toxi_host_cfg.get("Privileged") is False
        assert not (toxi_host_cfg.get("CapAdd") or [])

        admin_url = resolve_toxiproxy_admin_url(compose_project)
        assert admin_url == f"http://127.0.0.1:{toxi_admin_port}"
        _wait_for_toxiproxy_ready(admin_url)

        caddy_cid = manager._find_container_id(compose_project, "caddy", include_stopped=False)
        ssl_ctx = _wait_for_https_health(
            https_port,
            trusted_project.domain,
            caddy_cid,
            ca_cert_path,
        )

        # Baseline latency (direct app:8000, throttling off).
        baseline_s = _measure_https_health_seconds(
            https_port,
            trusted_project.domain,
            ssl_ctx,
            samples=3,
        )

        # Configure Toxiproxy 3G (300ms latency toxic) and hot-reload Caddy -> toxiproxy:8888.
        with ToxiproxyClient(base_url=admin_url) as toxi:
            applied_3g = toxi.apply_profile(
                "3g",
                proxy_name="localprod_app",
                listen="0.0.0.0:8888",
                upstream="app:8000",
            )
            assert applied_3g["mode"] == "3g"
            assert len(applied_3g["toxics"]) == 2

            project_3g = trusted_project.model_copy(update={"throttling_mode": "3g"})
            caddy_3g = render_caddyfile(project_3g, enable_global_pki=False)
            assert "reverse_proxy toxiproxy:8888 {" in caddy_3g
            manager.reload_caddy(
                compose_project,
                runtime_dir=runtime_dir,
                caddyfile_content=caddy_3g,
            )

            latency_3g_s = _measure_https_health_seconds(
                https_port,
                trusted_project.domain,
                ssl_ctx,
                samples=3,
            )
            assert latency_3g_s >= baseline_s + 0.20, (
                f"Expected 3G latency >= baseline + 0.20s "
                f"(baseline={baseline_s:.3f}s, 3g={latency_3g_s:.3f}s)"
            )

            # Switch back to Off and reload Caddy to direct bypass.
            applied_off = toxi.apply_profile(
                "off",
                proxy_name="localprod_app",
                listen="0.0.0.0:8888",
                upstream="app:8000",
            )
            assert applied_off["toxics"] == []
            caddy_off = render_caddyfile(trusted_project, enable_global_pki=False)
            assert "reverse_proxy app:8000 {" in caddy_off
            manager.reload_caddy(
                compose_project,
                runtime_dir=runtime_dir,
                caddyfile_content=caddy_off,
            )
    finally:
        try:
            manager.down(
                compose_project,
                runtime_dir=runtime_dir,
                remove_volumes=True,
                remove_orphans=True,
            )
        finally:
            _run_docker(["volume", "rm", "-f", pki_volume], timeout_s=10.0)

    # Verify zero leftover containers, networks, or volumes.
    rem_containers = _run_docker(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_containers.stdout.strip() == ""

    rem_networks = _run_docker(
        ["network", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_networks.stdout.strip() == ""

    rem_volumes = _run_docker(
        ["volume", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_volumes.stdout.strip() == ""

    rem_pki = _run_docker(["volume", "ls", "--filter", f"name=^{pki_volume}$", "-q"])
    assert rem_pki.stdout.strip() == ""


def test_postgres_pg_stat_statements_slow_n_plus_one_redaction_and_reset(
    tmp_path: Path,
) -> None:
    """Verify live Postgres pg_stat_statements flags N+1 + slow queries, redacts secrets, resets."""
    short_id = secrets.token_hex(4)
    slug = f"pgstat-{short_id}"
    db_name = slug.replace("-", "_")
    db_user = "localprod"
    compose_project = f"localprod_test_{short_id}"
    pki_volume = f"localprod_test_pki_{short_id}"
    http_port = _pick_ephemeral_port(18080)
    https_port = _pick_ephemeral_port(18443)
    if https_port == http_port:
        https_port = _pick_ephemeral_port(0)

    home_dir = tmp_path / "localprod_home"
    runtime_dir = tmp_path / "runtime"
    app_dir = tmp_path / "minimal_app"
    shutil.copytree(
        MINIMAL_APP_DIR,
        app_dir,
        ignore=shutil.ignore_patterns(".localprod", "__pycache__", "*.pyc"),
    )

    store = ProjectStore(localprod_home=home_dir)
    project = ProjectConfig(
        slug=slug,
        name="PG Stats Parity Target",
        domain="pgstats.internal",
        mode="managed",
        path=str(app_dir),
        framework="python",
        packager="requirements",
        app_port=8000,
        custom_dockerfile=True,
        use_custom_dockerfile=True,
        start_cmd="",
        resources=ResourceLimits(
            preset="tiny",
            cpus=0.5,
            memory_mb=512,
            swap_lock=True,
            pids_limit=256,
        ),
        profiles=["postgres"],
    )
    store.save_project(project)
    store.trust_workspace(app_dir)
    trusted_project = store.get_project(slug)

    manager = DockerManager(
        localprod_home=home_dir,
        project_store=store,
        probe_cgroup_throttling=False,
    )

    synthetic_secret = f"synth_pg_secret_{short_id}"

    try:
        manager.up(
            trusted_project,
            project_dir=app_dir,
            runtime_dir=runtime_dir,
            http_port=http_port,
            https_port=https_port,
            compose_project=compose_project,
            build=True,
            pki_volume=pki_volume,
            bind_host="127.0.0.1",
        )

        pg_cid = manager._find_container_id(compose_project, "postgres", include_stopped=False)
        _wait_for_postgres_ready(pg_cid, db_name, db_user)

        # Ensure extension is active and start from clean counters.
        initial = collect_pg_stat_summary(
            compose_project,
            db_name=db_name,
            db_user=db_user,
            secret_values=[synthetic_secret],
        )
        assert initial.extension_enabled is True
        reset_pg_stat_statements(compose_project, db_name=db_name, db_user=db_user)

        # Seed rows, run 25 repeated single-row SELECT lookups (N+1), 1 slow pg_sleep,
        # and a query embedding a synthetic secret literal.
        sql_script = "\n".join(
            [
                "CREATE TABLE items (id INT PRIMARY KEY, label TEXT NOT NULL);",
                (
                    "INSERT INTO items (id, label) "
                    "SELECT g, 'item-' || g FROM generate_series(1, 25) AS g;"
                ),
                *[f"SELECT id, label FROM items WHERE id = {idx};" for idx in range(1, 26)],
                "SELECT pg_sleep(0.06);",
                f"SET application_name = '{synthetic_secret}';",
            ]
        )
        exec_res = _run_docker(
            [
                "exec",
                pg_cid,
                "psql",
                "-U",
                db_user,
                "-d",
                db_name,
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                sql_script,
            ],
            timeout_s=30.0,
        )
        assert exec_res.returncode == 0, f"Workload SQL failed: {exec_res.stderr}"

        summary = collect_pg_stat_summary(
            compose_project,
            db_name=db_name,
            db_user=db_user,
            secret_values=[synthetic_secret],
            slow_query_ms=50.0,
            n_plus_one_calls=20,
        )
        assert summary.extension_enabled is True
        assert summary.n_plus_one_count >= 1
        assert summary.slow_query_count >= 1
        assert any(q.probable_n_plus_one and q.calls >= 25 for q in summary.queries)
        assert any(q.is_slow and "pg_sleep" in q.query_fingerprint.lower() for q in summary.queries)

        serialized = summary.model_dump_json()
        assert synthetic_secret not in serialized
        assert "[REDACTED]" in serialized

        # Reset counters and verify summary clears cleanly.
        reset_pg_stat_statements(compose_project, db_name=db_name, db_user=db_user)
        after_reset = collect_pg_stat_summary(
            compose_project,
            db_name=db_name,
            db_user=db_user,
            secret_values=[synthetic_secret],
        )
        assert after_reset.extension_enabled is True
        assert after_reset.slow_query_count == 0
        assert after_reset.n_plus_one_count == 0
        assert after_reset.queries == []
    finally:
        try:
            manager.down(
                compose_project,
                runtime_dir=runtime_dir,
                remove_volumes=True,
                remove_orphans=True,
            )
        finally:
            _run_docker(["volume", "rm", "-f", pki_volume], timeout_s=10.0)

    rem_containers = _run_docker(
        ["ps", "-a", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_containers.stdout.strip() == ""

    rem_networks = _run_docker(
        ["network", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_networks.stdout.strip() == ""

    rem_volumes = _run_docker(
        ["volume", "ls", "--filter", f"label=com.docker.compose.project={compose_project}", "-q"]
    )
    assert rem_volumes.stdout.strip() == ""

    rem_pki = _run_docker(["volume", "ls", "--filter", f"name=^{pki_volume}$", "-q"])
    assert rem_pki.stdout.strip() == ""
