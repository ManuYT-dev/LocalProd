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
  }

  window.LocalProdApiClient = LocalProdApiClient;
  window.LocalProdApi = new LocalProdApiClient();
})();
