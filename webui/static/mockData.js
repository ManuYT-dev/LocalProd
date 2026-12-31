/* Offline mock workspace fixture matching localprod.models.MockWorkspaceFixture verbatim. */
(function () {
  "use strict";

  window.LocalProdMockData = /* MOCK_JSON_START */ {
    "active_project_slug": "wagtail-blog",
    "projects": [
      {
        "slug": "wagtail-blog",
        "name": "Wagtail Blog",
        "domain": "blog.internal",
        "mode": "managed",
        "path": "/workspace/wagtail-blog",
        "framework": "wagtail",
        "packager": "uv.lock",
        "app_port": 8000,
        "workers": 2,
        "max_upload_mb": 50,
        "custom_dockerfile": false,
        "use_custom_dockerfile": false,
        "apt_packages": ["libpq-dev", "libjpeg-dev", "zlib1g-dev"],
        "pre_start_cmd": "python manage.py migrate --noinput && python manage.py collectstatic --noinput",
        "start_cmd": "gunicorn blog.wsgi:application --bind 0.0.0.0:8000 --workers 2",
        "health_path": "/health",
        "lan_access": false,
        "throttling_mode": "off",
        "workspace_trusted": true,
        "resources": {
          "preset": "small",
          "cpus": 1.0,
          "memory_mb": 2048,
          "swap_lock": true,
          "pids_limit": 256
        },
        "profiles": ["postgres", "redis", "worker", "mailpit"],
        "env_vars": [
          {
            "key": "DJANGO_SETTINGS_MODULE",
            "value": "blog.settings.production",
            "is_secret": false,
            "masked_value": "",
            "storage_target": "project.yaml"
          },
          {
            "key": "ALLOWED_HOSTS",
            "value": "blog.internal",
            "is_secret": false,
            "masked_value": "",
            "storage_target": "project.yaml"
          },
          {
            "key": "DJANGO_SECRET_KEY",
            "value": null,
            "is_secret": true,
            "masked_value": "••••••••••••••",
            "storage_target": ".env.secrets"
          },
          {
            "key": "DATABASE_PASSWORD",
            "value": null,
            "is_secret": true,
            "masked_value": "••••••••••••",
            "storage_target": ".env.secrets"
          }
        ]
      },
      {
        "slug": "fastapi-api",
        "name": "FastAPI Orders API",
        "domain": "api.internal",
        "mode": "attach",
        "path": null,
        "framework": "fastapi",
        "packager": "pyproject.toml",
        "app_port": 8001,
        "workers": 4,
        "max_upload_mb": 25,
        "custom_dockerfile": false,
        "use_custom_dockerfile": false,
        "apt_packages": [],
        "pre_start_cmd": "",
        "start_cmd": "uvicorn app.main:app --host 127.0.0.1 --port 8001",
        "health_path": "/healthz",
        "lan_access": false,
        "throttling_mode": "4g",
        "workspace_trusted": true,
        "resources": {
          "preset": "unlimited",
          "cpus": null,
          "memory_mb": null,
          "swap_lock": false,
          "pids_limit": null
        },
        "profiles": ["mailpit"],
        "env_vars": [
          {
            "key": "APP_ENV",
            "value": "local-prod",
            "is_secret": false,
            "masked_value": "",
            "storage_target": "project.yaml"
          },
          {
            "key": "STRIPE_WEBHOOK_SECRET",
            "value": null,
            "is_secret": true,
            "masked_value": "••••••••••••••",
            "storage_target": ".env.secrets"
          }
        ]
      },
      {
        "slug": "flask-shop",
        "name": "Flask Storefront",
        "domain": "shop.test",
        "mode": "managed",
        "path": "/workspace/flask-shop",
        "framework": "flask",
        "packager": "requirements.txt",
        "app_port": 5000,
        "workers": 2,
        "max_upload_mb": 10,
        "custom_dockerfile": true,
        "use_custom_dockerfile": true,
        "apt_packages": ["libpq-dev"],
        "pre_start_cmd": "flask db upgrade",
        "start_cmd": "gunicorn shop:create_app() --bind 0.0.0.0:5000 --workers 2",
        "health_path": "/health",
        "lan_access": false,
        "throttling_mode": "off",
        "workspace_trusted": true,
        "resources": {
          "preset": "tiny",
          "cpus": 0.5,
          "memory_mb": 512,
          "swap_lock": true,
          "pids_limit": 256
        },
        "profiles": ["postgres", "redis"],
        "env_vars": [
          {
            "key": "FLASK_ENV",
            "value": "production",
            "is_secret": false,
            "masked_value": "",
            "storage_target": "project.yaml"
          },
          {
            "key": "FLASK_SECRET_KEY",
            "value": null,
            "is_secret": true,
            "masked_value": "••••••••••••",
            "storage_target": ".env.secrets"
          }
        ]
      }
    ],
    "prechecks": {
      "docker_available": true,
      "docker_version": "29.7.2",
      "compose_available": true,
      "compose_version": "5.3.1",
      "rootless_port_blocked": false,
      "port_conflicts": [],
      "host_ram_mb": 32768,
      "docker_vm_ram_mb": 8192,
      "warnings": [
        "Docker VM RAM is 8192 MB — headroom warnings evaluate against min(host, Docker VM)."
      ]
    },
    "services": {
      "wagtail-blog": [
        {
          "id": "proxy",
          "name": "Proxy & SSL (Caddy)",
          "role": "proxy",
          "status": "running",
          "port": 443,
          "cpu_pct": 2.4,
          "cpu_cap_pct": 100.0,
          "ram_mb": 42.0,
          "ram_cap_mb": 256.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": false
        },
        {
          "id": "app",
          "name": "Your App (Wagtail)",
          "role": "app",
          "status": "running",
          "port": 8000,
          "cpu_pct": 94.2,
          "cpu_cap_pct": 100.0,
          "ram_mb": 1680.0,
          "ram_cap_mb": 2048.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": true,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": false
        },
        {
          "id": "worker",
          "name": "Background Worker (Celery)",
          "role": "worker",
          "status": "error",
          "port": null,
          "cpu_pct": 0.0,
          "cpu_cap_pct": 100.0,
          "ram_mb": 512.0,
          "ram_cap_mb": 512.0,
          "oom_killed": true,
          "exit_code": 137,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": true
        },
        {
          "id": "db",
          "name": "Database & Cache (Postgres / Redis)",
          "role": "db",
          "status": "running",
          "port": 5432,
          "cpu_pct": 8.6,
          "cpu_cap_pct": 100.0,
          "ram_mb": 284.0,
          "ram_cap_mb": 1024.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": true
        },
        {
          "id": "mailpit",
          "name": "Email Sink (Mailpit)",
          "role": "mailpit",
          "status": "running",
          "port": 8025,
          "cpu_pct": 0.4,
          "cpu_cap_pct": 50.0,
          "ram_mb": 24.0,
          "ram_cap_mb": 128.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": true
        }
      ],
      "fastapi-api": [
        {
          "id": "proxy",
          "name": "Proxy & SSL (Caddy)",
          "role": "proxy",
          "status": "running",
          "port": 443,
          "cpu_pct": 1.8,
          "cpu_cap_pct": null,
          "ram_mb": 38.0,
          "ram_cap_mb": null,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "4g",
          "lan_access": false,
          "optional": false
        },
        {
          "id": "app",
          "name": "Attached Target (127.0.0.1:8001)",
          "role": "app",
          "status": "running",
          "port": 8001,
          "cpu_pct": 14.5,
          "cpu_cap_pct": null,
          "ram_mb": 142.0,
          "ram_cap_mb": null,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "4g",
          "lan_access": false,
          "optional": false
        },
        {
          "id": "mailpit",
          "name": "Email Sink (Mailpit)",
          "role": "mailpit",
          "status": "stopped",
          "port": 8025,
          "cpu_pct": 0.0,
          "cpu_cap_pct": null,
          "ram_mb": 0.0,
          "ram_cap_mb": null,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": true
        }
      ],
      "flask-shop": [
        {
          "id": "proxy",
          "name": "Proxy & SSL (Caddy)",
          "role": "proxy",
          "status": "stopped",
          "port": 443,
          "cpu_pct": 0.0,
          "cpu_cap_pct": 50.0,
          "ram_mb": 0.0,
          "ram_cap_mb": 256.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": false
        },
        {
          "id": "app",
          "name": "Your App (Flask)",
          "role": "app",
          "status": "stopped",
          "port": 5000,
          "cpu_pct": 0.0,
          "cpu_cap_pct": 50.0,
          "ram_mb": 0.0,
          "ram_cap_mb": 512.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": false
        },
        {
          "id": "db",
          "name": "Database & Cache (Postgres / Redis)",
          "role": "db",
          "status": "stopped",
          "port": 5432,
          "cpu_pct": 0.0,
          "cpu_cap_pct": 50.0,
          "ram_mb": 0.0,
          "ram_cap_mb": 512.0,
          "oom_killed": false,
          "exit_code": 0,
          "throttled": false,
          "throttling_mode": "off",
          "lan_access": false,
          "optional": true
        }
      ]
    },
    "smoke_checks": [
      {
        "id": "tls-redirect",
        "category": "TLS & Routing",
        "title": "HTTP to HTTPS 308 permanent redirect",
        "status": "pass",
        "detail": "Port 80 redirects cleanly to blog.internal over TLS 1.3 via localprod_caddy_pki.",
        "duration_ms": 14.2
      },
      {
        "id": "health-endpoint",
        "category": "Healthcheck",
        "title": "GET /health responds 200 OK without redirect loop",
        "status": "pass",
        "detail": "Returned 200 OK in 9.4 ms with X-Forwarded-Proto=https respected.",
        "duration_ms": 9.4
      },
      {
        "id": "static-media",
        "category": "Assets",
        "title": "/static/ and /media/ direct Caddy serving",
        "status": "pass",
        "detail": "Static assets served with Cache-Control immutable and Brotli/gzip.",
        "duration_ms": 18.6
      },
      {
        "id": "security-headers",
        "category": "Security Audit",
        "title": "HSTS, X-Content-Type-Options, and Secure cookies",
        "status": "warn",
        "detail": "Strict-Transport-Security missing preload directive; sessionid has Secure + HttpOnly.",
        "duration_ms": 11.1
      },
      {
        "id": "debug-leak",
        "category": "Security Audit",
        "title": "Production DEBUG=False and sensitive route probes",
        "status": "fail",
        "detail": "GET /__debug__/ returned 200; disable django-debug-toolbar in production settings.",
        "duration_ms": 22.8
      },
      {
        "id": "mailpit-sink",
        "category": "Email Sink",
        "title": "Mailpit SMTP 1025 and REST API 8025 reachable",
        "status": "pass",
        "detail": "Chaos API active (0% fault injection); 3 captured messages in local inbox.",
        "duration_ms": 16.0
      }
    ],
    "flows": [
      {
        "id": "flow-editorial-publish",
        "name": "Wagtail Editorial Publish + Hero Upload",
        "source": "recorded",
        "steps": [
          {
            "id": "step-1",
            "method": "GET",
            "path": "/admin/login/",
            "status_expected": 200,
            "body_contains": "Sign in",
            "wait_after_ms": 850,
            "upload_fixture": null,
            "csrf_templated": true
          },
          {
            "id": "step-2",
            "method": "POST",
            "path": "/admin/login/",
            "status_expected": 302,
            "body_contains": null,
            "wait_after_ms": 1200,
            "upload_fixture": null,
            "csrf_templated": true
          },
          {
            "id": "step-3",
            "method": "POST",
            "path": "/admin/images/multiple/add/",
            "status_expected": 200,
            "body_contains": "success",
            "wait_after_ms": 600,
            "upload_fixture": "2MB JPEG synthetic",
            "csrf_templated": true
          }
        ],
        "redaction_summary": {
          "authorization": 1,
          "cookie": 4,
          "csrf_templated": 3,
          "secret_values": 2
        }
      },
      {
        "id": "flow-reader-browse",
        "name": "Anonymous Reader Browse + Search (.har)",
        "source": "har",
        "steps": [
          {
            "id": "step-10",
            "method": "GET",
            "path": "/",
            "status_expected": 200,
            "body_contains": "Latest Articles",
            "wait_after_ms": 1400,
            "upload_fixture": null,
            "csrf_templated": false
          },
          {
            "id": "step-11",
            "method": "GET",
            "path": "/search/?query=gunicorn",
            "status_expected": 200,
            "body_contains": "results",
            "wait_after_ms": 900,
            "upload_fixture": null,
            "csrf_templated": false
          }
        ],
        "redaction_summary": {
          "authorization": 0,
          "cookie": 2,
          "csrf_templated": 0,
          "secret_values": 0
        }
      }
    ],
    "load_config": {
      "mode": "mix",
      "ramp_up_s": 15,
      "duration_s": 60,
      "step_users": 10,
      "step_interval_s": 15,
      "p95_threshold_ms": 500.0,
      "error_rate_threshold_pct": 2.0,
      "soak_warmup_s": 5.0,
      "personas": [
        {
          "id": "persona-readers",
          "name": "Anonymous Readers",
          "flow_id": "flow-reader-browse",
          "virtual_users": 40,
          "think_time_s": 1.2
        },
        {
          "id": "persona-editors",
          "name": "CMS Editors",
          "flow_id": "flow-editorial-publish",
          "virtual_users": 5,
          "think_time_s": 3.0
        }
      ]
    },
    "load_snapshot": {
      "state": "completed",
      "rps": 142.6,
      "p50_ms": 48.2,
      "p95_ms": 384.5,
      "p99_ms": 712.0,
      "error_rate_pct": 1.4,
      "active_vus": 45,
      "cpu_pct": 34.8,
      "ram_mb": 1412.0,
      "worker_starvation": true,
      "rss_slope_mb_per_min": 18.4,
      "rss_r_squared": 0.94,
      "rss_eta_oom_s": 2070.0,
      "memory_leak_suspected": true,
      "series": [
        { "t": "00:10", "p50": 32, "p95": 88, "p99": 140, "rps": 54, "cpu": 21, "ram": 1120 },
        { "t": "00:20", "p50": 41, "p95": 165, "p99": 280, "rps": 98, "cpu": 29, "ram": 1245 },
        { "t": "00:30", "p50": 46, "p95": 292, "p99": 510, "rps": 128, "cpu": 33, "ram": 1330 },
        { "t": "00:40", "p50": 48, "p95": 385, "p99": 712, "rps": 143, "cpu": 35, "ram": 1412 }
      ],
      "failures": [
        {
          "id": "fail-1",
          "timestamp": "2026-12-25T20:32:11Z",
          "method": "POST",
          "path": "/admin/images/multiple/add/",
          "status_code": 504,
          "latency_ms": 10012.4,
          "error": "Gateway Timeout",
          "redacted_snippet": "upstream request timed out (Authorization: [REDACTED], Cookie: [REDACTED])"
        },
        {
          "id": "fail-2",
          "timestamp": "2026-12-25T20:32:18Z",
          "method": "GET",
          "path": "/search/?query=gunicorn",
          "status_code": 502,
          "latency_ms": 842.1,
          "error": "Bad Gateway",
          "redacted_snippet": "dial tcp app:8000: worker connection reset during queue saturation"
        }
      ]
    },
    "profile": {
      "id": "prof-001",
      "tool": "py-spy",
      "duration_s": 20,
      "total_samples": 1984,
      "status": "completed",
      "hotspots": [
        {
          "function": "render_rendition",
          "module": "wagtail/images/models.py:342",
          "self_pct": 28.4,
          "total_pct": 41.2,
          "samples": 563
        },
        {
          "function": "execute_sql",
          "module": "django/db/models/sql/compiler.py:1562",
          "self_pct": 19.1,
          "total_pct": 24.8,
          "samples": 379
        },
        {
          "function": "render_template",
          "module": "django/template/base.py:175",
          "self_pct": 14.7,
          "total_pct": 18.5,
          "samples": 292
        },
        {
          "function": "hash_password",
          "module": "django/contrib/auth/hashers.py:310",
          "self_pct": 9.3,
          "total_pct": 9.3,
          "samples": 184
        },
        {
          "function": "compress_response",
          "module": "whitenoise/middleware.py:114",
          "self_pct": 6.2,
          "total_pct": 6.8,
          "samples": 123
        }
      ],
      "flamegraph_svg": "<svg viewBox='0 0 600 120'><rect x='0' y='90' width='600' height='24' fill='#1E293B'/><rect x='0' y='60' width='360' height='24' fill='#22D3EE'/><rect x='364' y='60' width='236' height='24' fill='#10B981'/><rect x='0' y='30' width='210' height='24' fill='#F59E0B'/><rect x='214' y='30' width='146' height='24' fill='#F43F5E'/></svg>"
    },
    "history": [
      {
        "id": "run-a",
        "label": "Run A — 2 Gunicorn Workers (Baseline)",
        "kind": "load",
        "created_at": "2026-12-25T19:15:00Z",
        "project_slug": "wagtail-blog",
        "summary": "Worker starvation tripped at 45 VUs with p95 384.5 ms.",
        "metrics": {
          "rps": 142.6,
          "p50_ms": 48.2,
          "p95_ms": 384.5,
          "p99_ms": 712.0,
          "error_rate_pct": 1.4,
          "workers": 2
        }
      },
      {
        "id": "run-b",
        "label": "Run B — 4 Gunicorn Workers + Redis Cache",
        "kind": "load",
        "created_at": "2026-12-25T20:10:00Z",
        "project_slug": "wagtail-blog",
        "summary": "Latency reduced 64% at 45 VUs with zero 502/504 errors.",
        "metrics": {
          "rps": 238.4,
          "p50_ms": 24.6,
          "p95_ms": 138.2,
          "p99_ms": 241.0,
          "error_rate_pct": 0.0,
          "workers": 4
        }
      },
      {
        "id": "run-smoke-01",
        "label": "Smoke & Security Audit #12",
        "kind": "smoke",
        "created_at": "2026-12-25T20:25:00Z",
        "project_slug": "wagtail-blog",
        "summary": "4 passed, 1 warning, 1 failure (/__debug__/ exposed).",
        "metrics": {
          "passed": 4,
          "warnings": 1,
          "failed": 1
        }
      }
    ],
    "demo_apps": [
      {
        "id": "demo-wagtail",
        "name": "Wagtail / Django Editorial",
        "framework": "Wagtail",
        "language": "Python",
        "description": "Gunicorn + WhiteNoise static files, /media/ uploads, Postgres, Redis, and Celery worker.",
        "port": 8000,
        "domain": "wagtail-demo.internal",
        "features": ["HTTPS + Secure Cookies", "Media Uploads", "Celery + Mailpit", "py-spy Ready"]
      },
      {
        "id": "demo-flask",
        "name": "Flask Storefront",
        "framework": "Flask",
        "language": "Python",
        "description": "Gunicorn + ProxyFix middleware, CSRF forms, Postgres, and Mailpit order receipts.",
        "port": 5000,
        "domain": "flask-demo.internal",
        "features": ["ProxyFix Headers", "CSRF Flow Replay", "Swap-Lock OOM Test"]
      },
      {
        "id": "demo-fastapi",
        "name": "FastAPI Async Service",
        "framework": "FastAPI",
        "language": "Python",
        "description": "Uvicorn workers, /healthz probe, streaming upload endpoint, and intentional slow route.",
        "port": 8001,
        "domain": "fastapi-demo.internal",
        "features": ["Async HTTP/2", "Breakpoint Stress", "memray Override"]
      },
      {
        "id": "demo-node",
        "name": "Node.js Express Parity",
        "framework": "Express",
        "language": "Node.js",
        "description": "Trust-proxy headers, graceful SIGTERM HTTP drain, and file upload ceiling checks.",
        "port": 3000,
        "domain": "node-demo.internal",
        "features": ["Graceful SIGTERM", "Upload 413 Cap", "Toxiproxy 3G Test", "V8 CPU/Heap Ready"]
      },
      {
        "id": "demo-go",
        "name": "Go net/http Microservice",
        "framework": "net/http",
        "language": "Go",
        "description": "Multi-stage scratch/distroless binary demonstrating low-memory VPS cgroup limits.",
        "port": 8080,
        "domain": "go-demo.internal",
        "features": ["Tiny VPS 512MB", "Zero-Downtime Reload", "High RPS Baseline", "pprof Ready"]
      },
      {
        "id": "demo-buggy",
        "name": "Buggy Demo (Fault Lab)",
        "framework": "FastAPI",
        "language": "Python",
        "description": "Safe-boot FastAPI fault lab with on-demand CPU loop (burn_cpu_forever), event-loop blocking, OOM 137 spike, and DEBUG=True audit toggle.",
        "port": 8002,
        "domain": "buggy-demo.internal",
        "features": ["CPU Loop + py-spy", "Worker Starvation", "OOM 137 Spike", "DEBUG Audit Toggle"]
      }
    ],
    "caddyfile_preview": {
      "wagtail-blog": "blog.internal {\n    tls internal\n    encode zstd gzip\n    request_body {\n        max_size 50MB\n    }\n    handle_path /static/* {\n        root * /srv/static\n        file_server\n    }\n    handle_path /media/* {\n        root * /srv/media\n        file_server\n    }\n    reverse_proxy app:8000\n}",
      "fastapi-api": "api.internal {\n    tls internal\n    encode zstd gzip\n    request_body {\n        max_size 25MB\n    }\n    reverse_proxy toxiproxy:8474\n}",
      "flask-shop": "shop.test {\n    tls internal\n    encode zstd gzip\n    request_body {\n        max_size 10MB\n    }\n    reverse_proxy app:5000\n}"
    },
    "logs": {
      "wagtail-blog": {
        "proxy": [
          "2026-12-25T20:30:01Z INFO tls.obtain local CA certificate ready for blog.internal",
          "2026-12-25T20:30:02Z INFO http.log.access GET /health 200 9.4ms",
          "2026-12-25T20:32:11Z ERROR http.log.access POST /admin/images/multiple/add/ 504 10012.4ms upstream gateway timeout",
          "2026-12-25T20:32:18Z ERROR http.log.access GET /search/?query=gunicorn 502 842.1ms bad gateway"
        ],
        "app": [
          "2026-12-25T20:30:00Z [INFO] Listening at: 0.0.0.0:8000 (workers=2)",
          "2026-12-25T20:31:45Z [WARN] CPU quota throttled (nr_throttled=42)",
          "2026-12-25T20:32:11Z [ERROR] Worker timeout handling POST /admin/images/multiple/add/ (504)",
          "2026-12-25T20:32:18Z [ERROR] Connection reset on GET /search/?query=gunicorn (502)"
        ],
        "worker": [
          "2026-12-25T20:31:50Z [ERROR] Process 'ForkPoolWorker-2' exited with signal 9 (OOMKilled exit 137)"
        ],
        "db": [
          "2026-12-25T20:29:55Z LOG: database system is ready to accept connections"
        ],
        "mailpit": [
          "2026-12-25T20:29:56Z INFO [mailpit] SMTP listening on :1025, UI on :8025 (chaos enabled)"
        ]
      },
      "fastapi-api": {
        "proxy": [
          "2026-12-25T20:28:11Z INFO forwarding api.internal -> host.docker.internal:8001 via toxiproxy (4g)"
        ],
        "app": [
          "2026-12-25T20:28:12Z INFO Attached target responding on 127.0.0.1:8001"
        ],
        "mailpit": [
          "2026-12-25T20:28:00Z INFO mailpit service stopped"
        ]
      },
      "flask-shop": {
        "proxy": ["Service stopped."],
        "app": ["Service stopped."],
        "db": ["Service stopped."]
      }
    },
    "pg_stats": {
      "extension_enabled": true,
      "slow_query_count": 1,
      "n_plus_one_count": 1,
      "collected_at": "2026-12-25T20:32:30Z",
      "queries": [
        {
          "query_fingerprint": "SELECT id, title, slug FROM wagtailcore_page WHERE id = ?",
          "calls": 48,
          "total_ms": 62.4,
          "mean_ms": 1.3,
          "max_ms": 4.2,
          "rows": 48,
          "is_slow": false,
          "probable_n_plus_one": true
        },
        {
          "query_fingerprint": "SELECT id, title, body FROM blog_post WHERE api_key = '[REDACTED]' ORDER BY published_at DESC",
          "calls": 4,
          "total_ms": 348.8,
          "mean_ms": 87.2,
          "max_ms": 142.6,
          "rows": 120,
          "is_slow": true,
          "probable_n_plus_one": false
        },
        {
          "query_fingerprint": "SELECT count(*) FROM django_session WHERE expire_date > now()",
          "calls": 6,
          "total_ms": 18.6,
          "mean_ms": 3.1,
          "max_ms": 5.4,
          "rows": 6,
          "is_slow": false,
          "probable_n_plus_one": false
        }
      ]
    }
  } /* MOCK_JSON_END */;
})();
