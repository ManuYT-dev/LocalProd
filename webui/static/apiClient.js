/* Decoupled API client adapter supporting ?mock=1 offline fixtures and progressive live FastAPI wiring. */
(function () {
  "use strict";

  /**
   * Clone plain JSON-compatible fixture payloads without mutating the source snapshot.
   * @param {*} value
   * @returns {*}
   */
  function deepClone(value) {
    return JSON.parse(JSON.stringify(value));
  }

  class LocalProdApiClient {
    /**
     * @param {object} [options]
     * @param {boolean} [options.forceMock=false]
     */
    constructor(options) {
      const opts = options || {};
      this.forceMock = Boolean(opts.forceMock);
      this.token = "";
      this.mockState = null;
    }

    /**
     * Return true when running in deterministic offline mock mode (?mock=1 or forced fallback).
     * @returns {boolean}
     */
    isMockMode() {
      const params = new URLSearchParams(window.location.search);
      return params.get("mock") === "1" || this.forceMock;
    }

    /**
     * Ensure an isolated mutable clone of window.LocalProdMockData exists for the session.
     * @returns {object}
     */
    _ensureMockState() {
      if (!this.mockState) {
        if (!window.LocalProdMockData) {
          throw new Error("LocalProdMockData fixture is not loaded.");
        }
        this.mockState = deepClone(window.LocalProdMockData);
      }
      return this.mockState;
    }

    /**
     * Build headers for same-origin FastAPI calls (never targeting external origins).
     * @param {boolean} includeJson
     * @returns {Record<string, string>}
     */
    _buildHeaders(includeJson) {
      const headers = { Accept: "application/json" };
      if (includeJson) {
        headers["Content-Type"] = "application/json";
      }
      if (this.token) {
        headers["X-LocalProd-Token"] = this.token;
      }
      return headers;
    }

    /**
     * Execute a same-origin API request and fall back to mock state only on HTTP 404
     * (unwired backend routes during UI-only commits).
     * @param {string} path
     * @param {RequestInit} [init]
     * @param {Function} mockHandler
     * @returns {Promise<*>}
     */
    async _request(path, init, mockHandler) {
      if (this.isMockMode()) {
        return mockHandler(this._ensureMockState());
      }

      const response = await window.fetch(path, init);
      if (response.status === 404) {
        this.forceMock = true;
        return mockHandler(this._ensureMockState());
      }

      if (!response.ok) {
        let detail = "HTTP " + response.status;
        try {
          const errPayload = await response.json();
          if (errPayload && errPayload.detail) {
            detail = String(errPayload.detail);
          }
        } catch (_parseErr) {
          // Preserve HTTP status detail when body is non-JSON.
        }
        throw new Error("API request failed (" + path + "): " + detail);
      }

      return response.json();
    }

    /**
     * Load initial workspace state (projects, services, prechecks, smoke, flows, load, profile, history, demos).
     * @returns {Promise<object>}
     */
    async getBootstrapState() {
      return this._request(
        "/api/projects",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => deepClone(state)
      );
    }

    /**
     * Switch active project, optionally stopping services on the previously active project.
     * @param {string} slug
     * @param {boolean} stopCurrent
     * @returns {Promise<object>}
     */
    async switchProject(slug, stopCurrent) {
      return this._request(
        "/api/projects/switch",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify({ slug: slug, stop_current: Boolean(stopCurrent) }),
        },
        (state) => {
          const exists = state.projects.some((project) => project.slug === slug);
          if (!exists) {
            throw new Error("Unknown project slug: " + slug);
          }
          if (stopCurrent && state.services[state.active_project_slug]) {
            state.services[state.active_project_slug].forEach((svc) => {
              svc.status = "stopped";
              svc.cpu_pct = 0.0;
              svc.ram_mb = 0.0;
              svc.throttled = false;
            });
          }
          state.active_project_slug = slug;
          return {
            active_project_slug: state.active_project_slug,
            services: deepClone(state.services),
          };
        }
      );
    }

    /**
     * Start all services for a project stack.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async startAll(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/start",
        { method: "POST", headers: this._buildHeaders(true), body: JSON.stringify({}) },
        (state) => {
          const list = state.services[slug] || [];
          list.forEach((svc) => {
            svc.status = "running";
            svc.oom_killed = false;
            svc.exit_code = 0;
            svc.cpu_pct = svc.role === "app" ? 28.4 : 4.2;
            svc.ram_mb = svc.role === "app" ? 412.0 : 64.0;
          });
          return { slug: slug, services: deepClone(list) };
        }
      );
    }

    /**
     * Stop all running services for a project stack.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async stopAll(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/stop",
        { method: "POST", headers: this._buildHeaders(true), body: JSON.stringify({}) },
        (state) => {
          const list = state.services[slug] || [];
          list.forEach((svc) => {
            svc.status = "stopped";
            svc.cpu_pct = 0.0;
            svc.ram_mb = 0.0;
            svc.throttled = false;
          });
          return { slug: slug, services: deepClone(list) };
        }
      );
    }

    /**
     * Run Stage 1 Smoke & Security checks for the target project.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async runSmokeTest(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/smoke",
        { method: "POST", headers: this._buildHeaders(true), body: JSON.stringify({}) },
        (state) => {
          return {
            slug: slug,
            smoke_checks: deepClone(state.smoke_checks),
          };
        }
      );
    }

    /**
     * Toggle the transparent ASGI flow recorder sidecar on or off.
     * @param {string} slug
     * @param {boolean} active
     * @returns {Promise<object>}
     */
    async toggleRecording(slug, active) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/recorder",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify({ active: Boolean(active) }),
        },
        (state) => {
          return {
            slug: slug,
            recording: Boolean(active),
            flows: deepClone(state.flows),
          };
        }
      );
    }

    /**
     * Trigger a Python spark-style CPU (py-spy) or memory (memray) profile run.
     * @param {string} slug
     * @param {"py-spy"|"memray"} [tool="py-spy"]
     * @returns {Promise<object>}
     */
    async startProfile(slug, tool) {
      const selectedTool = tool === "memray" ? "memray" : "py-spy";
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/profile",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify({ tool: selectedTool }),
        },
        (state) => {
          state.profile.tool = selectedTool;
          state.profile.status = "completed";
          return {
            slug: slug,
            profile: deepClone(state.profile),
          };
        }
      );
    }

    /**
     * Start a Stage 2 Traffic Mix or Auto-Breakpoint load test.
     * @param {string} slug
     * @param {object} config
     * @returns {Promise<object>}
     */
    async startLoadTest(slug, config) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/load/start",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify(config || {}),
        },
        (state) => {
          if (config) {
            state.load_config = deepClone(config);
          }
          state.load_snapshot.state = "running";
          return {
            slug: slug,
            load_snapshot: deepClone(state.load_snapshot),
          };
        }
      );
    }

    /**
     * Trigger the immediate hard Abort kill-switch for an active load test.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async abortLoadTest(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/load/abort",
        { method: "POST", headers: this._buildHeaders(true), body: JSON.stringify({}) },
        (state) => {
          state.load_snapshot.state = "aborted";
          state.load_snapshot.active_vus = 0;
          return {
            slug: slug,
            load_snapshot: deepClone(state.load_snapshot),
          };
        }
      );
    }

    /**
     * Execute a single-service lifecycle or maintenance action (start, stop, restart, sigkill,
     * reload, snapshot, restore, reset).
     * @param {string} slug
     * @param {string} serviceId
     * @param {string} action
     * @returns {Promise<object>}
     */
    async serviceAction(slug, serviceId, action) {
      return this._request(
        "/api/projects/" +
          encodeURIComponent(slug) +
          "/services/" +
          encodeURIComponent(serviceId) +
          "/" +
          encodeURIComponent(action),
        { method: "POST", headers: this._buildHeaders(true), body: JSON.stringify({}) },
        (state) => {
          const list = state.services[slug] || [];
          const svc = list.find((item) => item.id === serviceId);
          if (!svc) {
            throw new Error("Unknown service: " + serviceId);
          }

          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          if (!state.logs[slug][serviceId]) {
            state.logs[slug][serviceId] = [];
          }
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          const logs = state.logs[slug][serviceId];

          if (action === "start") {
            svc.status = "running";
            svc.oom_killed = false;
            svc.exit_code = 0;
            svc.cpu_pct = svc.role === "app" ? 24.5 : svc.role === "db" ? 6.2 : 1.4;
            svc.ram_mb = svc.role === "app" ? 418.0 : svc.role === "db" ? 210.0 : 36.0;
            logs.push(stamp + " [INFO] Service started cleanly.");
          } else if (action === "stop") {
            svc.status = "stopped";
            svc.cpu_pct = 0.0;
            svc.ram_mb = 0.0;
            svc.throttled = false;
            logs.push(stamp + " [INFO] Graceful stop completed (SIGTERM).");
          } else if (action === "restart") {
            svc.status = "running";
            svc.oom_killed = false;
            svc.exit_code = 0;
            svc.throttled = false;
            svc.cpu_pct = svc.role === "app" ? 19.8 : 4.1;
            svc.ram_mb = svc.role === "app" ? 390.0 : 128.0;
            logs.push(stamp + " [INFO] Restarted via SIGTERM with stop_grace_period=10s (0 dropped requests).");
          } else if (action === "sigkill") {
            svc.status = "error";
            svc.oom_killed = false;
            svc.exit_code = 137;
            svc.cpu_pct = 0.0;
            svc.ram_mb = 0.0;
            svc.throttled = false;
            logs.push(stamp + " [ERROR] Process terminated abruptly by SIGKILL (exit code 137 — crash-recovery test).");
          } else if (action === "reload") {
            svc.status = "running";
            logs.push(stamp + " [INFO] Caddyfile reloaded without dropping local CA TLS certificates.");
          } else if (action === "snapshot") {
            logs.push(stamp + " [INFO] pg_dump -Fc snapshot saved cleanly (mock-snapshot.dump).");
          } else if (action === "restore") {
            svc.status = "running";
            logs.push(stamp + " [INFO] pg_terminate_backend + pg_restore --clean --if-exists completed.");
          } else if (action === "reset") {
            svc.status = "running";
            svc.ram_mb = 96.0;
            logs.push(stamp + " [WARN] Database reset executed; schema wiped and ready for fresh migrations.");
          }

          return {
            slug: slug,
            service: deepClone(svc),
            services: deepClone(list),
            logs: deepClone(logs),
          };
        }
      );
    }

    /**
     * Update Toxiproxy network throttling mode (off / 4g / 3g) on the proxy service.
     * @param {string} slug
     * @param {"off"|"4g"|"3g"} mode
     * @returns {Promise<object>}
     */
    async setProxyThrottling(slug, mode) {
      const normalized = mode === "3g" || mode === "4g" ? mode : "off";
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/proxy/throttling",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify({ mode: normalized }),
        },
        (state) => {
          const list = state.services[slug] || [];
          const proxy = list.find((item) => item.role === "proxy");
          if (proxy) {
            proxy.throttling_mode = normalized;
          }
          const proj = state.projects.find((item) => item.slug === slug);
          if (proj) {
            proj.throttling_mode = normalized;
          }
          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          if (!state.logs[slug].proxy) {
            state.logs[slug].proxy = [];
          }
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          state.logs[slug].proxy.push(
            stamp + " [INFO] Toxiproxy network throttling profile set to '" + normalized + "'."
          );
          return {
            slug: slug,
            throttling_mode: normalized,
            services: deepClone(list),
            logs: deepClone(state.logs[slug].proxy),
          };
        }
      );
    }

    /**
     * Toggle opt-in LAN Access (127.0.0.1 loopback vs 0.0.0.0 + sslip.io) on the proxy service.
     * @param {string} slug
     * @param {boolean} enabled
     * @returns {Promise<object>}
     */
    async setProxyLanAccess(slug, enabled) {
      const active = Boolean(enabled);
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/proxy/lan-access",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify({ enabled: active }),
        },
        (state) => {
          const list = state.services[slug] || [];
          const proxy = list.find((item) => item.role === "proxy");
          if (proxy) {
            proxy.lan_access = active;
          }
          const proj = state.projects.find((item) => item.slug === slug);
          if (proj) {
            proj.lan_access = active;
          }
          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          if (!state.logs[slug].proxy) {
            state.logs[slug].proxy = [];
          }
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          state.logs[slug].proxy.push(
            stamp +
              (active
                ? " [WARN] LAN Access enabled: binding 0.0.0.0:80/443 with sslip.io route."
                : " [INFO] LAN Access disabled: restored safe 127.0.0.1:80/443 loopback bind.")
          );
          return {
            slug: slug,
            lan_access: active,
            services: deepClone(list),
            logs: deepClone(state.logs[slug].proxy),
          };
        }
      );
    }

    /**
     * Dynamically toggle Mailpit SMTP Chaos mode without restarting the container.
     * @param {string} slug
     * @param {boolean} enabled
     * @returns {Promise<object>}
     */
    async toggleMailpitChaos(slug, enabled) {
      const active = Boolean(enabled);
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/mailpit/chaos",
        {
          method: "POST",
          headers: this._buildHeaders(true),
          body: JSON.stringify({ enabled: active }),
        },
        (state) => {
          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          if (!state.logs[slug].mailpit) {
            state.logs[slug].mailpit = [];
          }
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          state.logs[slug].mailpit.push(
            stamp +
              (active
                ? " [WARN] PUT /api/v1/chaos -> SMTP fault injection ENABLED (no container restart)."
                : " [INFO] PUT /api/v1/chaos -> SMTP fault injection DISABLED (0% errors).")
          );
          return {
            slug: slug,
            chaos_enabled: active,
            logs: deepClone(state.logs[slug].mailpit),
          };
        }
      );
    }
  }

  window.LocalProdApiClient = LocalProdApiClient;
  window.LocalProdApi = new LocalProdApiClient();
})();
