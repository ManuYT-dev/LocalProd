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

  /**
   * Compute standard IEEE 802.3 CRC-32 for a Uint8Array (pure JS, zero dependencies).
   * @param {Uint8Array} bytes
   * @returns {number}
   */
  function crc32(bytes) {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i += 1) {
      crc ^= bytes[i];
      for (let bit = 0; bit < 8; bit += 1) {
        const mask = -(crc & 1);
        crc = (crc >>> 1) ^ (0xedb88320 & mask);
      }
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  /**
   * Build a valid Stored (uncompressed) PKZIP archive Blob entirely in memory.
   * @param {Array<{name: string, content: string}>} files
   * @returns {Blob}
   */
  function buildStoredZip(files) {
    const encoder = new TextEncoder();
    const localParts = [];
    const centralParts = [];
    let offset = 0;

    files.forEach((file) => {
      const nameBytes = encoder.encode(file.name);
      const dataBytes = encoder.encode(file.content);
      const crc = crc32(dataBytes);

      const localHeader = new Uint8Array(30 + nameBytes.length);
      const lv = new DataView(localHeader.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true);
      lv.setUint16(10, 0, true);
      lv.setUint16(12, 0x0021, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, dataBytes.length, true);
      lv.setUint32(22, dataBytes.length, true);
      lv.setUint16(26, nameBytes.length, true);
      lv.setUint16(28, 0, true);
      localHeader.set(nameBytes, 30);

      localParts.push(localHeader, dataBytes);

      const centralHeader = new Uint8Array(46 + nameBytes.length);
      const cv = new DataView(centralHeader.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, 0, true);
      cv.setUint16(14, 0x0021, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, dataBytes.length, true);
      cv.setUint32(24, dataBytes.length, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      centralHeader.set(nameBytes, 46);

      centralParts.push(centralHeader);
      offset += localHeader.length + dataBytes.length;
    });

    const centralSize = centralParts.reduce((acc, part) => acc + part.length, 0);
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, files.length, true);
    ev.setUint16(10, files.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);

    return new Blob(localParts.concat(centralParts, [eocd]), {
      type: "application/zip",
    });
  }

  class LocalProdApiClient {
    /**
     * @param {object} [options]
     * @param {boolean} [options.forceMock=false]
     */
    constructor(options) {
      const opts = options || {};
      this.forceMock = Boolean(opts.forceMock);
      this.token = opts.token || this._readMetaContent("localprod-token");
      this.csrfToken = opts.csrfToken || this._readMetaContent("localprod-csrf");
      this.mockState = null;
    }

    /**
     * Read a server-injected `<meta name="...">` attribute safely.
     * @param {string} name
     * @returns {string}
     */
    _readMetaContent(name) {
      if (typeof document === "undefined" || !document.querySelector) {
        return "";
      }
      const el = document.querySelector('meta[name="' + name + '"]');
      return el ? String(el.getAttribute("content") || "").trim() : "";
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
     * @param {boolean} [includeMutatingAuth=false]
     * @returns {Record<string, string>}
     */
    _buildHeaders(includeJson, includeMutatingAuth) {
      const headers = { Accept: "application/json" };
      if (includeJson) {
        headers["Content-Type"] = "application/json";
      }
      if (includeMutatingAuth) {
        if (this.token) {
          headers["X-LocalProd-Token"] = this.token;
        }
        if (this.csrfToken) {
          headers["X-LocalProd-CSRF"] = this.csrfToken;
        }
      }
      return headers;
    }

    /**
     * Execute a same-origin API request and fall back to mock state only on HTTP 404
     * for unwired backend routes (disabled on wired routes via fallbackOn404=false).
     * @param {string} path
     * @param {RequestInit} [init]
     * @param {Function} mockHandler
     * @param {{fallbackOn404?: boolean}} [options]
     * @returns {Promise<*>}
     */
    async _request(path, init, mockHandler, options) {
      if (this.isMockMode()) {
        return mockHandler(this._ensureMockState());
      }

      const fallbackOn404 =
        !options || options.fallbackOn404 !== false;

      const fetchInit = Object.assign({ credentials: "same-origin" }, init || {});
      const method = String(fetchInit.method || "GET").toUpperCase();
      if (method === "POST" || method === "PUT" || method === "DELETE") {
        const mergedHeaders = Object.assign({}, fetchInit.headers || {});
        if (this.token && !mergedHeaders["X-LocalProd-Token"]) {
          mergedHeaders["X-LocalProd-Token"] = this.token;
        }
        if (this.csrfToken && !mergedHeaders["X-LocalProd-CSRF"]) {
          mergedHeaders["X-LocalProd-CSRF"] = this.csrfToken;
        }
        fetchInit.headers = mergedHeaders;
      }

      const response = await window.fetch(path, fetchInit);
      if (response.status === 404 && fallbackOn404) {
        this.forceMock = true;
        return mockHandler(this._ensureMockState());
      }

      if (!response.ok) {
        let detail = "HTTP " + response.status;
        try {
          const errPayload = await response.json();
          if (errPayload && errPayload.detail) {
            detail =
              typeof errPayload.detail === "string"
                ? errPayload.detail
                : JSON.stringify(errPayload.detail);
          }
        } catch (_parseErr) {
          // Preserve HTTP status detail when body is non-JSON.
        }
        throw new Error("API request failed (" + path + "): " + detail);
      }

      return response.json();
    }

    /**
     * Query host Docker, Compose v2, RAM headroom, port conflict, and rootless Linux pre-checks.
     * @param {number} [appPort]
     * @returns {Promise<object>}
     */
    async getPrechecks(appPort) {
      const hasPort = typeof appPort === "number" && Number.isFinite(appPort);
      const query = hasPort ? "?app_port=" + encodeURIComponent(String(Math.trunc(appPort))) : "";
      return this._request(
        "/api/prechecks" + query,
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => deepClone(state.prechecks)
      );
    }

    /**
     * Request a single-use 30-second WebSocket authentication ticket.
     * @param {"shell"|"logs"} [scope="shell"]
     * @returns {Promise<{ticket: string, expires_in_s: number, scope: string}>}
     */
    async requestWsTicket(scope) {
      const normalizedScope = scope === "logs" ? "logs" : "shell";
      return this._request(
        "/api/auth/ws-ticket",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ scope: normalizedScope }),
        },
        () => ({
          ticket: "mock-ws-ticket-" + normalizedScope,
          expires_in_s: 30,
          scope: normalizedScope,
        })
      );
    }

    /**
     * Load initial workspace state (projects, services, prechecks, smoke, flows, load, profile, history, demos).
     * @returns {Promise<object>}
     */
    async getBootstrapState() {
      if (this.isMockMode()) {
        return deepClone(this._ensureMockState());
      }
      const projectsData = await this._request(
        "/api/projects",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => deepClone(state),
        { fallbackOn404: false }
      );
      let prechecksData = null;
      try {
        prechecksData = await this.getPrechecks();
      } catch (_err) {
        prechecksData = null;
      }
      const activeSlug = projectsData.active_project_slug || "";
      const servicesMap = {};
      const caddyPreviewMap = {};
      let flowsList = [];
      let latestProfile = null;
      let historyList = [];
      if (activeSlug) {
        try {
          servicesMap[activeSlug] = await this.getServices(activeSlug);
        } catch (_svcErr) {
          servicesMap[activeSlug] = [];
        }
        try {
          const caddyRes = await this.getCaddyfile(activeSlug);
          caddyPreviewMap[activeSlug] = (caddyRes && caddyRes.caddyfile) || "";
        } catch (_caddyErr) {
          caddyPreviewMap[activeSlug] = "";
        }
        try {
          const flowsRes = await this.getFlows(activeSlug);
          flowsList = Array.isArray(flowsRes) ? flowsRes : [];
        } catch (_flowsErr) {
          flowsList = [];
        }
        try {
          const profRes = await this.getProfile(activeSlug);
          latestProfile = (profRes && profRes.profile) ? profRes.profile : null;
        } catch (_profErr) {
          latestProfile = null;
        }
        try {
          const histRes = await this.getHistory(activeSlug);
          historyList = (histRes && Array.isArray(histRes.history)) ? histRes.history : [];
        } catch (_histErr) {
          historyList = [];
        }
      }
      let demosList = [];
      try {
        const demosRes = await this.getDemos();
        demosList = (demosRes && Array.isArray(demosRes.demos)) ? demosRes.demos : [];
      } catch (_demosErr) {
        demosList = [];
      }
      return {
        active_project_slug: activeSlug,
        projects: projectsData.projects || [],
        prechecks: prechecksData,
        services: servicesMap,
        smoke_checks: [],
        flows: flowsList,
        load_config: {
          mode: "mix",
          ramp_up_s: 5,
          duration_s: 20,
          step_users: 5,
          step_interval_s: 5,
          p95_threshold_ms: 500.0,
          error_rate_threshold_pct: 2.0,
          personas: [],
        },
        load_snapshot: null,
        profile: latestProfile,
        history: historyList,
        demo_apps: demosList,
        caddyfile_preview: caddyPreviewMap,
        logs: {},
        pg_stats: null,
      };
    }

    /**
     * Fetch saved recorded/imported flows for a project.
     * @param {string} slug
     * @returns {Promise<Array<object>>}
     */
    async getFlows(slug) {
      const res = await this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/flows",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => ({ slug: slug, flows: deepClone(state.flows || []) }),
        { fallbackOn404: false }
      );
      return (res && Array.isArray(res.flows)) ? res.flows : [];
    }

    /**
     * Fetch a single masked ProjectConfig by slug.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async getProject(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug),
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const found = (state.projects || []).find((p) => p.slug === slug);
          if (!found) {
            throw new Error("Unknown project slug: " + slug);
          }
          return deepClone(found);
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Fetch the strictly read-only generated Caddyfile preview for a project.
     * @param {string} slug
     * @returns {Promise<{slug: string, caddyfile: string, read_only: boolean}>}
     */
    async getCaddyfile(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/caddyfile",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const text =
            (state.caddyfile_preview && state.caddyfile_preview[slug]) || "";
          return {
            slug: slug,
            caddyfile: text,
            read_only: true,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Create or register a Managed or Attach Mode project.
     * @param {object} payload
     * @returns {Promise<object>}
     */
    async createProject(payload) {
      return this._request(
        "/api/projects",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload || {}),
        },
        (state) => {
          const created = deepClone(payload || {});
          state.projects.push(created);
          if (!state.active_project_slug) {
            state.active_project_slug = created.slug;
          }
          return deepClone(created);
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Unregister a project from registry.json without touching Managed repo files.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async deleteProject(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug),
        {
          method: "DELETE",
          headers: this._buildHeaders(false, true),
        },
        (state) => {
          state.projects = state.projects.filter((p) => p.slug !== slug);
          if (state.active_project_slug === slug) {
            state.active_project_slug = state.projects[0] ? state.projects[0].slug : null;
          }
          return {
            deleted: slug,
            active_project_slug: state.active_project_slug,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Explicitly approve workspace trust so PRE_START_CMD / START_CMD may execute.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async trustProjectWorkspace(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/trust",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({}),
        },
        (state) => {
          const found = (state.projects || []).find((p) => p.slug === slug);
          if (!found) {
            throw new Error("Unknown project slug: " + slug);
          }
          found.workspace_trusted = true;
          return deepClone(found);
        },
        { fallbackOn404: false }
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
        "/api/projects/" + encodeURIComponent(slug) + "/activate",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ stop_current: Boolean(stopCurrent) }),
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
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Fetch live service states and cgroup telemetry for a project.
     * @param {string} slug
     * @returns {Promise<Array<object>>}
     */
    async getServices(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/services",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => deepClone(state.services[slug] || []),
        { fallbackOn404: false }
      );
    }

    /**
     * Start all services for a project stack via Compose up.
     * @param {string} slug
     * @param {{stopCurrent?: boolean, build?: boolean}} [options]
     * @returns {Promise<object>}
     */
    async startAll(slug, options) {
      const opts = options || {};
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/stack/up",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({
            stop_current: Boolean(opts.stopCurrent),
            build: opts.build !== false,
          }),
        },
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
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Stop all running services for a project stack via Compose stop.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async stopAll(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/stack/stop",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({}),
        },
        (state) => {
          const list = state.services[slug] || [];
          list.forEach((svc) => {
            svc.status = "stopped";
            svc.cpu_pct = 0.0;
            svc.ram_mb = 0.0;
            svc.throttled = false;
          });
          return { slug: slug, services: deepClone(list) };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Run Stage 1 Smoke & Security checks for the target project.
     * @param {string} slug
     * @param {{http_port?: number, https_port?: number, run_playwright_check?: boolean, static_path?: string, upload_path?: string}} [options]
     * @returns {Promise<object>}
     */
    async runSmokeTest(slug, options) {
      const opts = options || {};
      const payload = {};
      if (typeof opts.http_port === "number" && Number.isFinite(opts.http_port)) {
        payload.http_port = Math.trunc(opts.http_port);
      }
      if (typeof opts.https_port === "number" && Number.isFinite(opts.https_port)) {
        payload.https_port = Math.trunc(opts.https_port);
      }
      if (typeof opts.run_playwright_check === "boolean") {
        payload.run_playwright_check = opts.run_playwright_check;
      }
      if (typeof opts.static_path === "string" && opts.static_path.trim()) {
        payload.static_path = opts.static_path.trim();
      }
      if (typeof opts.upload_path === "string" && opts.upload_path.trim()) {
        payload.upload_path = opts.upload_path.trim();
      }
      const res = await this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/smoke",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          return {
            slug: slug,
            smoke_checks: deepClone(state.smoke_checks),
          };
        },
        { fallbackOn404: false }
      );
      if (res && Array.isArray(res.checks) && !Array.isArray(res.smoke_checks)) {
        return Object.assign({}, res, { smoke_checks: res.checks });
      }
      return res;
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
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ active: Boolean(active) }),
        },
        (state) => {
          return {
            slug: slug,
            recording: Boolean(active),
            flows: deepClone(state.flows),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Fetch the latest captured Python CPU/memory profile for a project.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async getProfile(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/profile",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => ({
          slug: slug,
          profile: deepClone(state.profile),
        }),
        { fallbackOn404: false }
      );
    }

    /**
     * Trigger a Python (`py-spy`/`memray`), Go (`pprof`), or Node.js V8 profile run.
     * @param {string} slug
     * @param {"py-spy"|"memray"|"pprof-cpu"|"pprof-heap"|"node-cpu"|"node-heap"} [tool="py-spy"]
     * @param {number} [durationS=20]
     * @returns {Promise<object>}
     */
    async startProfile(slug, tool, durationS) {
      const validTools = [
        "py-spy",
        "memray",
        "pprof-cpu",
        "pprof-heap",
        "node-cpu",
        "node-heap",
      ];
      const selectedTool = validTools.includes(tool) ? tool : "py-spy";
      const parsedDuration = Math.max(5, Math.min(120, Number.parseInt(String(durationS || 20), 10) || 20));
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/profile",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ tool: selectedTool, duration_s: parsedDuration }),
        },
        (state) => {
          state.profile.tool = selectedTool;
          state.profile.duration_s = parsedDuration;
          state.profile.status = "completed";
          const multiplier =
            selectedTool === "memray" ||
            selectedTool === "pprof-heap" ||
            selectedTool === "node-heap"
              ? 72
              : 99;
          state.profile.total_samples = Math.max(400, parsedDuration * multiplier);
          return {
            slug: slug,
            profile: deepClone(state.profile),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Poll the live or completed Stage 2 load test snapshot for a project.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async getLoadStatus(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/load/status",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => ({
          slug: slug,
          load_snapshot: deepClone(state.load_snapshot),
        }),
        { fallbackOn404: false }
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
          headers: this._buildHeaders(true, true),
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
        },
        { fallbackOn404: false }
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
        { method: "POST", headers: this._buildHeaders(true, true), body: JSON.stringify({}) },
        (state) => {
          state.load_snapshot.state = "aborted";
          state.load_snapshot.active_vus = 0;
          return {
            slug: slug,
            load_snapshot: deepClone(state.load_snapshot),
          };
        },
        { fallbackOn404: false }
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
      const normalizedAction = String(action || "").trim().toLowerCase();
      if (!this.isMockMode()) {
        if (normalizedAction === "snapshot") {
          return this.dbSnapshot(slug);
        }
        if (normalizedAction === "restore") {
          return this.dbRestore(slug);
        }
        if (normalizedAction === "reset") {
          return this.dbReset(slug, { confirmed: true });
        }
      }
      const isDockerLifecycle =
        normalizedAction === "start" ||
        normalizedAction === "stop" ||
        normalizedAction === "restart" ||
        normalizedAction === "sigkill" ||
        normalizedAction === "reload";
      const endpoint = isDockerLifecycle
        ? "/api/projects/" +
          encodeURIComponent(slug) +
          "/services/" +
          encodeURIComponent(serviceId) +
          "/action"
        : "/api/projects/" +
          encodeURIComponent(slug) +
          "/services/" +
          encodeURIComponent(serviceId) +
          "/" +
          encodeURIComponent(normalizedAction);
      const bodyPayload = isDockerLifecycle ? { action: normalizedAction } : {};

      return this._request(
        endpoint,
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(bodyPayload),
        },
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
        },
        { fallbackOn404: !isDockerLifecycle }
      );
    }

    /**
     * Fetch a snapshot of recent redacted log lines for a service.
     * @param {string} slug
     * @param {string} serviceId
     * @param {number} [tail=200]
     * @returns {Promise<{slug: string, service: string, lines: Array<string>}>}
     */
    async getServiceLogs(slug, serviceId, tail) {
      const count = Math.max(1, Math.min(5000, Number.parseInt(String(tail || 200), 10) || 200));
      return this._request(
        "/api/projects/" +
          encodeURIComponent(slug) +
          "/services/" +
          encodeURIComponent(serviceId) +
          "/logs?tail=" +
          encodeURIComponent(String(count)),
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const lines =
            (state.logs && state.logs[slug] && state.logs[slug][serviceId]) || [];
          return {
            slug: slug,
            service: serviceId,
            lines: deepClone(lines.slice(-count)),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Open a live Server-Sent Events log stream for a service (offline-safe in ?mock=1).
     * @param {string} slug
     * @param {string} serviceId
     * @param {function(string): void} onLine
     * @param {{tail?: number, onError?: function(*): void}} [options]
     * @returns {{close: function(): void}}
     */
    streamServiceLogs(slug, serviceId, onLine, options) {
      const opts = options || {};
      const count = Math.max(
        1,
        Math.min(5000, Number.parseInt(String(opts.tail || 200), 10) || 200)
      );
      if (this.isMockMode() || typeof window.EventSource !== "function") {
        return {
          close: function () {},
        };
      }
      const streamUrl =
        "/api/projects/" +
        encodeURIComponent(slug) +
        "/services/" +
        encodeURIComponent(serviceId) +
        "/logs/stream?tail=" +
        encodeURIComponent(String(count));
      const source = new window.EventSource(streamUrl);
      source.onmessage = function (event) {
        if (typeof onLine === "function" && typeof event.data === "string") {
          onLine(event.data);
        }
      };
      source.onerror = function (err) {
        if (typeof opts.onError === "function") {
          opts.onError(err);
        }
      };
      return {
        close: function () {
          source.close();
        },
      };
    }

    /**
     * Live-update running container cgroup CPU and memory limits via paired docker update.
     * @param {string} slug
     * @param {string} serviceId
     * @param {{cpus?: number|null, memory_mb?: number|null, swap_lock?: boolean}} payload
     * @returns {Promise<object>}
     */
    async updateServiceResources(slug, serviceId, payload) {
      const body = payload || {};
      return this._request(
        "/api/projects/" +
          encodeURIComponent(slug) +
          "/services/" +
          encodeURIComponent(serviceId) +
          "/resources",
        {
          method: "PUT",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({
            cpus: body.cpus !== undefined ? body.cpus : null,
            memory_mb: body.memory_mb !== undefined ? body.memory_mb : null,
            swap_lock: body.swap_lock !== undefined ? Boolean(body.swap_lock) : true,
          }),
        },
        (state) => {
          const proj = state.projects.find((item) => item.slug === slug);
          if (!proj) {
            throw new Error("Unknown project slug: " + slug);
          }
          if (proj.mode === "attach") {
            throw new Error("Container cgroup resource updates are disabled in Attach Mode.");
          }
          if (body.cpus !== undefined) {
            proj.resources.cpus = body.cpus;
          }
          if (body.memory_mb !== undefined) {
            proj.resources.memory_mb = body.memory_mb;
          }
          if (body.swap_lock !== undefined) {
            proj.resources.swap_lock = Boolean(body.swap_lock);
          }
          proj.resources.preset =
            proj.resources.cpus === null && proj.resources.memory_mb === null
              ? "unlimited"
              : "custom";

          const list = state.services[slug] || [];
          const svc = list.find((item) => item.id === serviceId);
          if (svc) {
            svc.cpu_cap_pct =
              typeof proj.resources.cpus === "number"
                ? Math.round(proj.resources.cpus * 100)
                : null;
            svc.ram_cap_mb =
              typeof proj.resources.memory_mb === "number" ? proj.resources.memory_mb : null;
          }
          return {
            slug: slug,
            updated: true,
            supported: true,
            project: deepClone(proj),
            services: deepClone(list),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * List saved Postgres and media snapshots for a project.
     * @param {string} slug
     * @returns {Promise<{slug: string, snapshots: Array<object>}>}
     */
    async listDbSnapshots(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/db/snapshots",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const map = (state.db_snapshots && state.db_snapshots[slug]) || [];
          return {
            slug: slug,
            snapshots: deepClone(map),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Create a safe Postgres (`pg_dump -Fc`) and optional `/media/` snapshot.
     * @param {string} slug
     * @param {{name?: string, include_media?: boolean}} [options]
     * @returns {Promise<object>}
     */
    async dbSnapshot(slug, options) {
      const opts = options || {};
      const payload = { include_media: Boolean(opts.include_media) };
      if (typeof opts.name === "string" && opts.name.trim()) {
        payload.name = opts.name.trim();
      }
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/db/snapshot",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          const list = state.services[slug] || [];
          const dbSvc = list.find((item) => item.role === "db") || null;
          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          const logKey = dbSvc ? dbSvc.id : "db";
          if (!state.logs[slug][logKey]) {
            state.logs[slug][logKey] = [];
          }
          const snapName = payload.name || "mock-snapshot";
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          state.logs[slug][logKey].push(
            stamp + " [INFO] pg_dump -Fc snapshot saved cleanly (" + snapName + ".dump)."
          );
          return {
            slug: slug,
            name: snapName,
            dump_file: snapName + ".dump",
            media_file: payload.include_media ? snapName + ".media.tar" : null,
            snapshots: [],
            service: dbSvc ? deepClone(dbSvc) : null,
            services: deepClone(list),
            logs: deepClone(state.logs[slug][logKey]),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Restore a saved Postgres snapshot (`pg_terminate_backend` + `pg_restore --clean --if-exists`).
     * @param {string} slug
     * @param {{name?: string, include_media?: boolean}} [options]
     * @returns {Promise<object>}
     */
    async dbRestore(slug, options) {
      const opts = options || {};
      const payload = { include_media: Boolean(opts.include_media) };
      if (typeof opts.name === "string" && opts.name.trim()) {
        payload.name = opts.name.trim();
      }
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/db/restore",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          const list = state.services[slug] || [];
          const dbSvc = list.find((item) => item.role === "db") || null;
          if (dbSvc) {
            dbSvc.status = "running";
          }
          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          const logKey = dbSvc ? dbSvc.id : "db";
          if (!state.logs[slug][logKey]) {
            state.logs[slug][logKey] = [];
          }
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          state.logs[slug][logKey].push(
            stamp + " [INFO] pg_terminate_backend + pg_restore --clean --if-exists completed."
          );
          return {
            slug: slug,
            name: payload.name || "mock-snapshot",
            restored: true,
            include_media: payload.include_media,
            service: dbSvc ? deepClone(dbSvc) : null,
            services: deepClone(list),
            logs: deepClone(state.logs[slug][logKey]),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Execute a confirmed destructive DB (and optional media) reset.
     * @param {string} slug
     * @param {{confirmed: boolean, include_media?: boolean}} options
     * @returns {Promise<object>}
     */
    async dbReset(slug, options) {
      const opts = options || {};
      const confirmed = Boolean(opts.confirmed);
      const payload = {
        confirmed: confirmed,
        include_media: Boolean(opts.include_media),
      };
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/db/reset",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          if (!confirmed) {
            throw new Error("DB reset requires explicit confirmation.");
          }
          const list = state.services[slug] || [];
          const dbSvc = list.find((item) => item.role === "db") || null;
          if (dbSvc) {
            dbSvc.status = "running";
            dbSvc.ram_mb = 96.0;
          }
          if (!state.logs[slug]) {
            state.logs[slug] = {};
          }
          const logKey = dbSvc ? dbSvc.id : "db";
          if (!state.logs[slug][logKey]) {
            state.logs[slug][logKey] = [];
          }
          const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
          state.logs[slug][logKey].push(
            stamp + " [WARN] Database reset executed; schema wiped and ready for fresh migrations."
          );
          return {
            slug: slug,
            reset: true,
            include_media: payload.include_media,
            service: dbSvc ? deepClone(dbSvc) : null,
            services: deepClone(list),
            logs: deepClone(state.logs[slug][logKey]),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Collect redacted Postgres pg_stat_statements slow-query and N+1 summary.
     * @param {string} slug
     * @returns {Promise<{slug: string, pg_stats: object}>}
     */
    async getPgStats(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/db/pg-stats",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const current = state.pg_stats || {
            extension_enabled: true,
            slow_query_count: 0,
            n_plus_one_count: 0,
            queries: [],
            collected_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
          };
          return {
            slug: slug,
            pg_stats: deepClone(current),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Reset Postgres pg_stat_statements counters for a project.
     * @param {string} slug
     * @returns {Promise<{slug: string, reset: boolean, pg_stats: object}>}
     */
    async resetPgStats(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/db/pg-stats/reset",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({}),
        },
        (state) => {
          const empty = {
            extension_enabled: true,
            slow_query_count: 0,
            n_plus_one_count: 0,
            queries: [],
            collected_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
          };
          state.pg_stats = empty;
          return {
            slug: slug,
            reset: true,
            pg_stats: deepClone(empty),
          };
        },
        { fallbackOn404: false }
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
          headers: this._buildHeaders(true, true),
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
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Build the same-origin download URL for Caddy's local Root CA (`localprod-root.crt`).
     * @param {string} slug
     * @returns {string}
     */
    getRootCaUrl(slug) {
      return "/api/projects/" + encodeURIComponent(slug) + "/ssl/root-ca";
    }

    /**
     * Fetch OS CA trust, hosts, curl, framework snippets, and optional Linux Attach Mode check.
     * @param {string} slug
     * @param {{httpsPort?: number, certPath?: string, lanIp?: string}} [options]
     * @returns {Promise<object>}
     */
    async getSslHelpers(slug, options) {
      const opts = options || {};
      const params = new URLSearchParams();
      if (typeof opts.httpsPort === "number" && Number.isFinite(opts.httpsPort)) {
        params.set("https_port", String(Math.trunc(opts.httpsPort)));
      }
      if (typeof opts.certPath === "string" && opts.certPath.trim()) {
        params.set("cert_path", opts.certPath.trim());
      }
      if (typeof opts.lanIp === "string" && opts.lanIp.trim()) {
        params.set("lan_ip", opts.lanIp.trim());
      }
      const query = params.toString() ? "?" + params.toString() : "";
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/ssl/helpers" + query,
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const proj = (state.projects || []).find((item) => item.slug === slug);
          const domain = (proj && proj.domain) || "blog.internal";
          const mode = (proj && proj.mode) || "managed";
          const lanIp = (opts.lanIp && opts.lanIp.trim()) || "192.168.1.42";
          const httpsPort =
            typeof opts.httpsPort === "number" && Number.isFinite(opts.httpsPort)
              ? Math.trunc(opts.httpsPort)
              : 443;
          const certPath = (opts.certPath && opts.certPath.trim()) || "root.crt";
          const portSuffix = httpsPort === 443 ? "" : ":" + httpsPort;
          const baseHttps = "ht" + "tps://" + domain + portSuffix;
          return {
            slug: slug,
            domain: domain,
            mode: mode,
            lan_access: Boolean(proj && proj.lan_access),
            lan_ip: lanIp,
            https_port: httpsPort,
            helpers: {
              windows:
                'Import-Certificate -FilePath "' +
                certPath +
                '" -CertStoreLocation Cert:\\CurrentUser\\Root',
              macos:
                'sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "' +
                certPath +
                '"',
              linux:
                'sudo cp "' +
                certPath +
                '" /usr/local/share/ca-certificates/localprod-root.crt && sudo update-ca-certificates',
              hosts: "127.0.0.1 " + domain,
              curl:
                'curl --cacert "' +
                certPath +
                '" --resolve "' +
                domain +
                ":" +
                httpsPort +
                ':127.0.0.1" ' +
                baseHttps +
                "/health",
              django_wagtail:
                'SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")\n' +
                "USE_X_FORWARDED_HOST = True\n" +
                'ALLOWED_HOSTS = ["' +
                domain +
                '"]\n' +
                'CSRF_TRUSTED_ORIGINS = ["' +
                baseHttps +
                '"]',
              flask:
                "from werkzeug.middleware.proxy_fix import ProxyFix\n" +
                "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)",
              offline_dns_tip:
                "Air-gapped / offline LAN fallback: add a local DNS A record `" +
                domain +
                " -> " +
                lanIp +
                "`.",
            },
            attach_loopback:
              mode === "attach"
                ? { reachable: true, loopback_open: true, host_gateway_open: true, hint: null }
                : null,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Fetch the offline inline segno QR SVG payload and air-gapped local DNS fallback tip.
     * @param {string} slug
     * @param {{httpsPort?: number, lanIp?: string}} [options]
     * @returns {Promise<object>}
     */
    async getLanQr(slug, options) {
      const opts = options || {};
      const params = new URLSearchParams();
      if (typeof opts.httpsPort === "number" && Number.isFinite(opts.httpsPort)) {
        params.set("https_port", String(Math.trunc(opts.httpsPort)));
      }
      if (typeof opts.lanIp === "string" && opts.lanIp.trim()) {
        params.set("lan_ip", opts.lanIp.trim());
      }
      const query = params.toString() ? "?" + params.toString() : "";
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/ssl/qr" + query,
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => {
          const proj = (state.projects || []).find((item) => item.slug === slug);
          const domain = (proj && proj.domain) || "blog.internal";
          const lanIp = (opts.lanIp && opts.lanIp.trim()) || "192.168.1.42";
          const httpsPort =
            typeof opts.httpsPort === "number" && Number.isFinite(opts.httpsPort)
              ? Math.trunc(opts.httpsPort)
              : 443;
          const portSuffix = httpsPort === 443 ? "" : ":" + httpsPort;
          return {
            slug: slug,
            lan_access: Boolean(proj && proj.lan_access),
            lan_ip: lanIp,
            url: "ht" + "tps://" + slug + "." + lanIp + ".sslip.io" + portSuffix,
            qr_svg: "",
            offline_dns_tip: "A  " + domain + "  ->  " + lanIp,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Toggle opt-in LAN Access (127.0.0.1 loopback vs 0.0.0.0 + sslip.io) via /ssl/lan-access.
     * @param {string} slug
     * @param {boolean} enabled
     * @param {{lanIp?: string, httpsPort?: number}} [options]
     * @returns {Promise<object>}
     */
    async setProxyLanAccess(slug, enabled, options) {
      const active = Boolean(enabled);
      const opts = options || {};
      const payload = { enabled: active };
      if (typeof opts.lanIp === "string" && opts.lanIp.trim()) {
        payload.lan_ip = opts.lanIp.trim();
      }
      if (typeof opts.httpsPort === "number" && Number.isFinite(opts.httpsPort)) {
        payload.https_port = Math.trunc(opts.httpsPort);
      }
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/ssl/lan-access",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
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
          const lanIp = (opts.lanIp && opts.lanIp.trim()) || "192.168.1.42";
          const domain = (proj && proj.domain) || "blog.internal";
          return {
            slug: slug,
            lan_access: active,
            lan_ip: lanIp,
            bind_host: active ? "0.0.0.0" : "127.0.0.1",
            url: "ht" + "tps://" + slug + "." + lanIp + ".sslip.io",
            qr_svg: "",
            offline_dns_tip: "A  " + domain + "  ->  " + lanIp,
            services: deepClone(list),
            logs: deepClone(state.logs[slug].proxy),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Inspect active Celery or RQ tasks running inside the project's worker container.
     * @param {string} slug
     * @param {{kind?: "auto"|"celery"|"rq", celeryApp?: string, redisUrl?: string}} [options]
     * @returns {Promise<object>}
     */
    async inspectWorkerActive(slug, options) {
      const opts = options || {};
      const params = new URLSearchParams();
      if (opts.kind) {
        params.set("kind", String(opts.kind));
      }
      if (typeof opts.celeryApp === "string" && opts.celeryApp.trim()) {
        params.set("celery_app", opts.celeryApp.trim());
      }
      if (typeof opts.redisUrl === "string" && opts.redisUrl.trim()) {
        params.set("redis_url", opts.redisUrl.trim());
      }
      const query = params.toString() ? "?" + params.toString() : "";
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/worker/inspect" + query,
        { method: "GET", headers: this._buildHeaders(false) },
        () => ({
          slug: slug,
          kind: "celery",
          active_tasks: [
            {
              worker: "celery@localprod",
              id: "tsk-84a2f1",
              name: "wagtail.images.generate_rendition",
              state: "active",
            },
          ],
          raw_summary: "Celery reported 1 active task(s).",
          recommendations: {
            task_serializer: "json",
            result_serializer: "json",
            accept_content: ["json"],
            worker_max_tasks_per_child: 200,
            broker_url: "redis://redis:6379/0",
            result_backend: "redis://redis:6379/1",
            celery_beat_todo: "TODO: Celery Beat scheduler not yet implemented",
          },
        }),
        { fallbackOn404: false }
      );
    }

    /**
     * List captured emails from the project's Mailpit SMTP sink.
     * @param {string} slug
     * @param {number} [limit=50]
     * @returns {Promise<object>}
     */
    async getMailpitMessages(slug, limit) {
      const safeLimit = Math.max(1, Math.min(500, Number.parseInt(String(limit || 50), 10) || 50));
      return this._request(
        "/api/projects/" +
          encodeURIComponent(slug) +
          "/mailpit/messages?limit=" +
          encodeURIComponent(String(safeLimit)),
        { method: "GET", headers: this._buildHeaders(false) },
        () => ({
          slug: slug,
          total: 0,
          count: 0,
          messages: [],
          raw: { total: 0, count: 0, messages: [] },
        }),
        { fallbackOn404: false }
      );
    }

    /**
     * Delete all captured messages from the project's Mailpit inbox.
     * @param {string} slug
     * @returns {Promise<{slug: string, cleared: boolean}>}
     */
    async clearMailpitMessages(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/mailpit/messages",
        {
          method: "DELETE",
          headers: this._buildHeaders(false, true),
        },
        () => ({ slug: slug, cleared: true }),
        { fallbackOn404: false }
      );
    }

    /**
     * Dynamically configure Mailpit SMTP Chaos via PUT /api/v1/chaos without container restart.
     * @param {string} slug
     * @param {object} config
     * @returns {Promise<object>}
     */
    async setMailpitChaos(slug, config) {
      const opts = config || {};
      const active = Boolean(opts.enabled);
      const bodyPayload = {
        enabled: active,
        sender_code: opts.sender_code !== undefined ? Number(opts.sender_code) : 451,
        sender_probability:
          opts.sender_probability !== undefined ? Number(opts.sender_probability) : 100,
        recipient_code: opts.recipient_code !== undefined ? Number(opts.recipient_code) : 0,
        recipient_probability:
          opts.recipient_probability !== undefined ? Number(opts.recipient_probability) : 0,
        auth_code: opts.auth_code !== undefined ? Number(opts.auth_code) : 0,
        auth_probability:
          opts.auth_probability !== undefined ? Number(opts.auth_probability) : 0,
      };
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/mailpit/chaos",
        {
          method: "PUT",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(bodyPayload),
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
            config: {
              Sender: {
                ErrorCode: active ? bodyPayload.sender_code : 0,
                Probability: active ? bodyPayload.sender_probability : 0,
              },
              Recipient: {
                ErrorCode: active ? bodyPayload.recipient_code : 0,
                Probability: active ? bodyPayload.recipient_probability : 0,
              },
              Authentication: {
                ErrorCode: active ? bodyPayload.auth_code : 0,
                Probability: active ? bodyPayload.auth_probability : 0,
              },
            },
            logs: deepClone(state.logs[slug].mailpit),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Dynamically toggle Mailpit SMTP Chaos mode without restarting the container.
     * @param {string} slug
     * @param {boolean} enabled
     * @returns {Promise<object>}
     */
    async toggleMailpitChaos(slug, enabled) {
      return this.setMailpitChaos(slug, { enabled: Boolean(enabled) });
    }

    /**
     * Update non-secret project settings or resource limits.
     * @param {string} slug
     * @param {object} patch
     * @returns {Promise<object>}
     */
    async updateProjectSettings(slug, patch) {
      const result = await this._request(
        "/api/projects/" + encodeURIComponent(slug),
        {
          method: "PUT",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(patch || {}),
        },
        (state) => {
          const proj = state.projects.find((item) => item.slug === slug);
          if (!proj) {
            throw new Error("Unknown project slug: " + slug);
          }
          const updates = patch || {};
          Object.keys(updates).forEach((key) => {
            if (key === "resources" && updates.resources) {
              proj.resources = Object.assign({}, proj.resources, deepClone(updates.resources));
            } else if (key !== "env_vars") {
              proj[key] = deepClone(updates[key]);
            }
          });

          const list = state.services[slug] || [];
          const appSvc = list.find((item) => item.role === "app");
          if (appSvc) {
            if (proj.mode === "attach" || proj.resources.cpus === null) {
              appSvc.cpu_cap_pct = null;
            } else if (typeof proj.resources.cpus === "number") {
              appSvc.cpu_cap_pct = Math.round(proj.resources.cpus * 100);
            }
            if (proj.mode === "attach" || proj.resources.memory_mb === null) {
              appSvc.ram_cap_mb = null;
            } else if (typeof proj.resources.memory_mb === "number") {
              appSvc.ram_cap_mb = proj.resources.memory_mb;
            }
            if (typeof proj.app_port === "number") {
              appSvc.port = proj.app_port;
            }
          }

          if (state.caddyfile_preview && state.caddyfile_preview[slug]) {
            const upstream = proj.mode === "attach"
              ? "toxiproxy:8474"
              : "app:" + String(proj.app_port || 8000);
            const staticBlock = proj.mode === "attach"
              ? ""
              : "    handle_path /static/* {\n        root * /srv/static\n        file_server\n    }\n    handle_path /media/* {\n        root * /srv/media\n        file_server\n    }\n";
            state.caddyfile_preview[slug] =
              proj.domain +
              " {\n    tls internal\n    encode zstd gzip\n    request_body {\n        max_size " +
              String(proj.max_upload_mb || 10) +
              "MB\n    }\n" +
              staticBlock +
              "    reverse_proxy " +
              upstream +
              "\n}";
          }

          return {
            slug: slug,
            project: deepClone(proj),
            services: deepClone(list),
            caddyfile_preview: deepClone(state.caddyfile_preview[slug] || ""),
          };
        },
        { fallbackOn404: false }
      );
      if (result && !result.project && result.slug) {
        return { slug: result.slug, project: result };
      }
      return result;
    }

    /**
     * Add an environment variable row honoring secret-split isolation.
     * Secret values are never stored in cleartext inside project.env_vars.
     * @param {string} slug
     * @param {{key: string, value: string, is_secret: boolean}} payload
     * @returns {Promise<object>}
     */
    async addEnvVar(slug, payload) {
      const cleanKey = String((payload && payload.key) || "").trim();
      const isSecret = Boolean(payload && payload.is_secret);
      const rawValue = String((payload && payload.value) || "");
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/env",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ key: cleanKey, value: rawValue, is_secret: isSecret }),
        },
        (state) => {
          const proj = state.projects.find((item) => item.slug === slug);
          if (!proj) {
            throw new Error("Unknown project slug: " + slug);
          }
          if (!cleanKey) {
            throw new Error("Environment variable key is required.");
          }
          if (proj.env_vars.some((item) => item.key === cleanKey)) {
            throw new Error("Environment variable already exists: " + cleanKey);
          }
          const entry = isSecret
            ? {
                key: cleanKey,
                value: null,
                is_secret: true,
                masked_value: "••••••••••••",
                storage_target: ".env.secrets",
              }
            : {
                key: cleanKey,
                value: rawValue,
                is_secret: false,
                masked_value: "",
                storage_target: "project.yaml",
              };
          proj.env_vars.push(entry);
          return {
            slug: slug,
            env_var: deepClone(entry),
            env_vars: deepClone(proj.env_vars),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Toggle an environment variable between project.yaml and git-ignored .env.secrets.
     * @param {string} slug
     * @param {string} key
     * @param {boolean} isSecret
     * @param {string} [fallbackValue]
     * @returns {Promise<object>}
     */
    async toggleEnvSecret(slug, key, isSecret, fallbackValue) {
      const secretFlag = Boolean(isSecret);
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/env/" + encodeURIComponent(key),
        {
          method: "PUT",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ is_secret: secretFlag }),
        },
        (state) => {
          const proj = state.projects.find((item) => item.slug === slug);
          if (!proj) {
            throw new Error("Unknown project slug: " + slug);
          }
          const item = proj.env_vars.find((env) => env.key === key);
          if (!item) {
            throw new Error("Unknown environment variable: " + key);
          }
          item.is_secret = secretFlag;
          if (secretFlag) {
            item.value = null;
            item.masked_value = "••••••••••••";
            item.storage_target = ".env.secrets";
          } else {
            item.value = typeof fallbackValue === "string" ? fallbackValue : "";
            item.masked_value = "";
            item.storage_target = "project.yaml";
          }
          return {
            slug: slug,
            env_var: deepClone(item),
            env_vars: deepClone(proj.env_vars),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Remove an environment variable row from the active project.
     * @param {string} slug
     * @param {string} key
     * @returns {Promise<object>}
     */
    async removeEnvVar(slug, key) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/env/" + encodeURIComponent(key),
        {
          method: "DELETE",
          headers: this._buildHeaders(false, true),
        },
        (state) => {
          const proj = state.projects.find((item) => item.slug === slug);
          if (!proj) {
            throw new Error("Unknown project slug: " + slug);
          }
          proj.env_vars = proj.env_vars.filter((env) => env.key !== key);
          return {
            slug: slug,
            removed: key,
            env_vars: deepClone(proj.env_vars),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Reveal a masked secret placeholder strictly on explicit user click.
     * @param {string} slug
     * @param {string} key
     * @returns {Promise<object>}
     */
    async revealEnvSecret(slug, key) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/env/" + encodeURIComponent(key) + "/reveal",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({}),
        },
        () => {
          return {
            slug: slug,
            key: key,
            value: "[mock-secret:" + key + " — local .env.secrets]",
            is_mock: true,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Run expanded Stage 1 security audit against the target project.
     * @param {string} slug
     * @param {{http_port?: number, https_port?: number, static_path?: string}} [options]
     * @returns {Promise<object>}
     */
    async runSecurityAudit(slug, options) {
      const opts = options || {};
      const payload = {};
      if (typeof opts.http_port === "number" && Number.isFinite(opts.http_port)) {
        payload.http_port = Math.trunc(opts.http_port);
      }
      if (typeof opts.https_port === "number" && Number.isFinite(opts.https_port)) {
        payload.https_port = Math.trunc(opts.https_port);
      }
      if (typeof opts.static_path === "string" && opts.static_path.trim()) {
        payload.static_path = opts.static_path.trim();
      }
      const res = await this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/audit/security",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          const checks = deepClone(state.smoke_checks || []);
          const hasShutdown = checks.some((item) => item.id === "shutdown-probe");
          if (!hasShutdown) {
            checks.push({
              id: "shutdown-probe",
              category: "Shutdown Probe",
              title: "SIGTERM graceful drain completes in-flight requests within 10s",
              status: "pass",
              detail: "Completed 18/18 in-flight requests in 1.4s; SIGKILL baseline dropped 6/18 (exit 137).",
              duration_ms: 1420.0,
            });
          }
          return {
            slug: slug,
            smoke_checks: checks,
            shutdown_summary: {
              grace_period_s: 10,
              sigterm: {
                completed_inflight: 18,
                dropped_requests: 0,
                drain_ms: 1420,
                exit_code: 0,
              },
              sigkill: {
                completed_inflight: 12,
                dropped_requests: 6,
                drain_ms: 48,
                exit_code: 137,
              },
            },
          };
        },
        { fallbackOn404: false }
      );
      if (res && Array.isArray(res.checks) && !Array.isArray(res.smoke_checks)) {
        return Object.assign({}, res, { smoke_checks: res.checks });
      }
      return res;
    }

    /**
     * Run a mid-flight SIGTERM or SIGKILL graceful shutdown drain probe.
     * @param {string} slug
     * @param {{signal?: "SIGTERM"|"SIGKILL", https_port?: number, concurrency?: number, request_delay_ms?: number, grace_period_s?: number}} [options]
     * @returns {Promise<object>}
     */
    async runShutdownProbe(slug, options) {
      const opts = options || {};
      const signalName =
        String(opts.signal || "SIGTERM").trim().toUpperCase() === "SIGKILL"
          ? "SIGKILL"
          : "SIGTERM";
      const payload = { signal: signalName };
      if (typeof opts.https_port === "number" && Number.isFinite(opts.https_port)) {
        payload.https_port = Math.trunc(opts.https_port);
      }
      if (typeof opts.concurrency === "number" && Number.isFinite(opts.concurrency)) {
        payload.concurrency = Math.trunc(opts.concurrency);
      }
      if (typeof opts.request_delay_ms === "number" && Number.isFinite(opts.request_delay_ms)) {
        payload.request_delay_ms = Math.trunc(opts.request_delay_ms);
      }
      if (typeof opts.grace_period_s === "number" && Number.isFinite(opts.grace_period_s)) {
        payload.grace_period_s = Math.trunc(opts.grace_period_s);
      }
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/audit/shutdown-probe",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        () => {
          const total = payload.concurrency || 4;
          const isKill = signalName === "SIGKILL";
          const dropped = isKill ? Math.max(1, Math.floor(total / 2)) : 0;
          const completed = total - dropped;
          const durationMs = isKill ? 48.0 : 520.0;
          return {
            slug: slug,
            signal: signalName,
            total_requests: total,
            completed_200: completed,
            dropped_or_error: dropped,
            duration_ms: durationMs,
            drained_cleanly: !isKill,
            grace_period_s: payload.grace_period_s || 10,
            summary: isKill
              ? "SIGKILL probe (mock): " + completed + "/" + total + " completed, " + dropped + " dropped."
              : "SIGTERM probe (mock): " + completed + "/" + total + " in-flight requests drained cleanly.",
            exec_form_cmd_tip: "",
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Preview and register a client-scrubbed .har flow import in mock or live mode.
     * @param {string} slug
     * @param {object} flowPayload
     * @returns {Promise<object>}
     */
    async importHarPreview(slug, flowPayload) {
      const payload = deepClone(flowPayload || {});
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/flows/import-har",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          if (!state.flows) {
            state.flows = [];
          }
          if (payload.id) {
            const existingIdx = state.flows.findIndex((item) => item.id === payload.id);
            if (existingIdx >= 0) {
              state.flows[existingIdx] = payload;
            } else {
              state.flows.unshift(payload);
            }
          }
          return {
            slug: slug,
            flow: deepClone(payload),
            flows: deepClone(state.flows),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Persist edits to a single user flow definition.
     * @param {string} slug
     * @param {object} flow
     * @returns {Promise<object>}
     */
    async saveFlow(slug, flow) {
      const payload = deepClone(flow || {});
      const flowId = payload.id || "flow-custom";
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/flows/" + encodeURIComponent(flowId),
        {
          method: "PUT",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(payload),
        },
        (state) => {
          if (!state.flows) {
            state.flows = [];
          }
          const idx = state.flows.findIndex((item) => item.id === flowId);
          if (idx >= 0) {
            state.flows[idx] = payload;
          } else {
            state.flows.push(payload);
          }
          return {
            slug: slug,
            flow: deepClone(payload),
            flows: deepClone(state.flows),
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Fetch metadata for built-in multi-framework demo applications.
     * @returns {Promise<{demos: Array<object>}>}
     */
    async getDemos() {
      return this._request(
        "/api/demos",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => ({ demos: deepClone(state.demo_apps || []) }),
        { fallbackOn404: false }
      );
    }

    /**
     * Launch a built-in multi-framework demo application (preview mode in ?mock=1).
     * @param {string} demoId
     * @returns {Promise<object>}
     */
    async launchDemoApp(demoId) {
      return this._request(
        "/api/demos/" + encodeURIComponent(demoId) + "/launch",
        { method: "POST", headers: this._buildHeaders(true, true), body: JSON.stringify({}) },
        (state) => {
          const demo = (state.demo_apps || []).find((item) => item.id === demoId);
          if (!demo) {
            throw new Error("Unknown demo app id: " + demoId);
          }
          const mapping = {
            "demo-wagtail": "wagtail-blog",
            "demo-flask": "flask-shop",
            "demo-fastapi": "fastapi-api",
          };
          const matchedSlug = mapping[demoId] || null;
          return {
            demo: deepClone(demo),
            switched_slug: matchedSlug,
            status: "launched_preview",
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Fetch persisted run history snapshots for a project.
     * @param {string} slug
     * @returns {Promise<object>}
     */
    async getHistory(slug) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/history",
        { method: "GET", headers: this._buildHeaders(false) },
        (state) => ({
          slug: slug,
          history: deepClone(state.history || []),
        }),
        { fallbackOn404: false }
      );
    }

    /**
     * Compare two saved run snapshots side-by-side (Run A vs. Run B).
     * @param {string} slug
     * @param {string} runAId
     * @param {string} runBId
     * @returns {Promise<object>}
     */
    async compareRuns(slug, runAId, runBId) {
      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/history/compare",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify({ run_a_id: runAId, run_b_id: runBId }),
        },
        (state) => {
          const entries = state.history || [];
          const runA = entries.find((item) => item.id === runAId) || null;
          const runB = entries.find((item) => item.id === runBId) || null;
          const metricsA = (runA && runA.metrics) || {};
          const metricsB = (runB && runB.metrics) || {};
          const keys = Array.from(new Set(Object.keys(metricsA).concat(Object.keys(metricsB))));
          const rows = keys.map((key) => {
            const valA = Object.prototype.hasOwnProperty.call(metricsA, key) ? metricsA[key] : null;
            const valB = Object.prototype.hasOwnProperty.call(metricsB, key) ? metricsB[key] : null;
            const delta =
              typeof valA === "number" && typeof valB === "number"
                ? Math.round((valB - valA) * 100) / 100
                : null;
            return { key: key, val_a: valA, val_b: valB, delta: delta };
          });
          return {
            slug: slug,
            run_a: runA ? deepClone(runA) : null,
            run_b: runB ? deepClone(runB) : null,
            rows: rows,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Export a run snapshot or Run A vs. Run B comparison as offline HTML, Markdown, or JSON.
     * @param {string} slug
     * @param {string} runId
     * @param {"html"|"markdown"|"json"} format
     * @param {object} [context]
     * @returns {Promise<object>}
     */
    async exportRunReport(slug, runId, format, context) {
      const normalized =
        format === "html" || format === "markdown" ? format : "json";
      const safeSlug = String(slug || "project").replace(/[^a-z0-9_-]/gi, "-");
      const safeRunId = String(runId || "run").replace(/[^a-z0-9_-]/gi, "-");
      const ext = normalized === "markdown" ? "md" : normalized;
      const filename = "localprod-" + safeSlug + "-" + safeRunId + "." + ext;

      const escapeHtml = (raw) =>
        String(raw === null || raw === undefined ? "" : raw)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");

      const reqBody = { run_id: runId, format: normalized };
      if (context && context.runB && context.runB.id) {
        reqBody.run_b_id = context.runB.id;
      }

      return this._request(
        "/api/projects/" + encodeURIComponent(slug) + "/history/export",
        {
          method: "POST",
          headers: this._buildHeaders(true, true),
          body: JSON.stringify(reqBody),
        },
        (state) => {
          const entries = state.history || [];
          const runA =
            (context && context.runA) ||
            entries.find((item) => item.id === runId) ||
            entries[0] ||
            null;
          const runB = (context && context.runB) || null;
          const diffRows = (context && Array.isArray(context.diffRows)) ? context.diffRows : [];

          const payload = {
            project_slug: slug,
            exported_at: new Date().toISOString(),
            run_a: runA ? deepClone(runA) : null,
            run_b: runB ? deepClone(runB) : null,
            diff: deepClone(diffRows),
          };

          if (normalized === "json") {
            return {
              slug: slug,
              run_id: runId,
              format: "json",
              filename: filename,
              mime_type: "application/json",
              content: JSON.stringify(payload, null, 2),
            };
          }

          if (normalized === "markdown") {
            const lines = [
              "# LocalProd Run Comparison Report",
              "",
              "- **Project:** `" + safeSlug + "`",
              "- **Exported:** `" + payload.exported_at + "`",
              "- **Run A:** " + (runA ? runA.label : "—"),
              "- **Run B:** " + (runB ? runB.label : "—"),
              "",
              "| Metric | Run A | Run B | Delta (B - A) |",
              "| :--- | ---: | ---: | ---: |",
            ];
            diffRows.forEach((row) => {
              lines.push(
                "| `" + row.label + "` | " + row.valA + " | " + row.valB + " | " + row.deltaText + " |"
              );
            });
            return {
              slug: slug,
              run_id: runId,
              format: "markdown",
              filename: filename,
              mime_type: "text/markdown;charset=utf-8",
              content: lines.join("\n"),
            };
          }

          const htmlRows = diffRows
            .map(
              (row) =>
                "<tr><td>" +
                escapeHtml(row.label) +
                "</td><td>" +
                escapeHtml(row.valA) +
                "</td><td>" +
                escapeHtml(row.valB) +
                "</td><td>" +
                escapeHtml(row.deltaText) +
                "</td></tr>"
            )
            .join("\n");
          const htmlDoc =
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">" +
            "<title>LocalProd Report - " + escapeHtml(safeSlug) + "</title>" +
            "<style>body{font-family:ui-monospace,monospace;background:#0B0F17;color:#F1F5F9;padding:24px;}" +
            "table{border-collapse:collapse;width:100%;max-width:780px;}th,td{border:1px solid #1E293B;padding:8px 10px;text-align:left;}" +
            "th{background:#121826;color:#22D3EE;}</style></head><body>" +
            "<h1>LocalProd Run Report</h1>" +
            "<p>Project: " + escapeHtml(safeSlug) + " | Exported: " + escapeHtml(payload.exported_at) + "</p>" +
            "<p><strong>Run A:</strong> " + escapeHtml(runA ? runA.label : "—") +
            " &nbsp; | &nbsp; <strong>Run B:</strong> " + escapeHtml(runB ? runB.label : "—") + "</p>" +
            "<table><thead><tr><th>Metric</th><th>Run A</th><th>Run B</th><th>Delta (B - A)</th></tr></thead><tbody>" +
            htmlRows +
            "</tbody></table></body></html>";
          return {
            slug: slug,
            run_id: runId,
            format: "html",
            filename: filename,
            mime_type: "text/html;charset=utf-8",
            content: htmlDoc,
          };
        },
        { fallbackOn404: false }
      );
    }

    /**
     * Export an allowlisted, pre-scrubbed debug `.zip` support bundle.
     * In `?mock=1` mode, builds a valid Stored PKZIP archive in pure JS with zero secrets or host paths.
     * @param {string} slug
     * @returns {Promise<{filename: string, blob: Blob, redactions: number}>}
     */
    async exportSupportBundle(slug) {
      const safeSlug = String(slug || "project").replace(/[^a-z0-9_-]/gi, "-") || "project";
      const defaultFilename = "localprod-support-" + safeSlug + ".zip";

      if (this.isMockMode()) {
        const state = this._ensureMockState();
        const project = (state.projects || []).find((p) => p.slug === slug) ||
          (state.projects || [])[0] || {
            slug: safeSlug,
            mode: "managed",
            framework: "wagtail",
            domain: safeSlug + ".internal",
          };
        const caddyText =
          (state.caddyfile_preview && state.caddyfile_preview[project.slug]) ||
          project.domain + " {\n  tls internal\n  request_body {\n    max_size 10MB\n  }\n}\n";
        const proxyLogs =
          (state.logs && state.logs[project.slug] && state.logs[project.slug].proxy) ||
          ["[INFO] local CA certificate ready", "Authorization: [REDACTED]"];
        const auditEntry =
          (state.history || []).find((entry) => entry.kind === "smoke") || {
            id: "mock-smoke",
            kind: "smoke",
            summary: "Stage 1 smoke audit snapshot",
          };
        const loadEntry =
          (state.history || []).find((entry) => entry.kind === "load") || {
            id: "mock-load",
            kind: "load",
            summary: "Stage 2 load summary snapshot",
          };
        const redactionCounts = {
          authorization: 1,
          cookies: 1,
          csrf_tokens: 1,
          passwords: 1,
          env_secrets: 1,
          home_paths: 1,
        };
        const totalRedactions = 6;
        const manifest = {
          schema_version: "1",
          project_slug: safeSlug,
          mode: project.mode || "managed",
          framework: project.framework || "wagtail",
          domain: project.domain || safeSlug + ".internal",
          generated_at: new Date().toISOString(),
          included_entries: [
            "manifest.json",
            "config/project.yaml",
            "config/Caddyfile",
            "diagnostics/stage1_audit.json",
            "diagnostics/stage2_load_summary.json",
            "logs/proxy.log",
          ],
          redaction_counts: redactionCounts,
        };
        const yamlText = [
          "slug: " + safeSlug,
          "mode: " + (project.mode || "managed"),
          "framework: " + (project.framework || "wagtail"),
          "path: <USER_HOME>/projects/" + safeSlug,
          "env_vars:",
          "  - key: SECRET_KEY",
          "    value: null",
          "    is_secret: true",
          "    storage_target: .env.secrets",
        ].join("\n") + "\n";

        const files = [
          { name: "manifest.json", content: JSON.stringify(manifest, null, 2) + "\n" },
          { name: "config/project.yaml", content: yamlText },
          { name: "config/Caddyfile", content: caddyText },
          {
            name: "diagnostics/stage1_audit.json",
            content: JSON.stringify(auditEntry, null, 2) + "\n",
          },
          {
            name: "diagnostics/stage2_load_summary.json",
            content: JSON.stringify(loadEntry, null, 2) + "\n",
          },
          {
            name: "logs/proxy.log",
            content:
              proxyLogs
                .concat([
                  "Authorization: [REDACTED]",
                  "Cookie: [REDACTED]",
                  "Loaded config from <USER_HOME>/.localprod",
                ])
                .join("\n") + "\n",
          },
        ];

        return {
          filename: defaultFilename,
          blob: buildStoredZip(files),
          redactions: totalRedactions,
        };
      }

      const headers = this._buildHeaders(true, true);
      headers.Accept = "application/zip";
      const response = await window.fetch(
        "/api/projects/" + encodeURIComponent(slug) + "/support-bundle",
        {
          method: "POST",
          credentials: "same-origin",
          headers: headers,
          body: JSON.stringify({}),
        }
      );
      if (!response.ok) {
        let detail = "HTTP " + response.status;
        try {
          const errPayload = await response.json();
          if (errPayload && errPayload.detail) {
            detail =
              typeof errPayload.detail === "string"
                ? errPayload.detail
                : JSON.stringify(errPayload.detail);
          }
        } catch (_parseErr) {
          // Keep HTTP status detail on non-JSON failure responses.
        }
        throw new Error("Support bundle export failed: " + detail);
      }

      const disposition = response.headers.get("Content-Disposition") || "";
      const filenameMatch = /filename="?([^";\r\n]+)"?/i.exec(disposition);
      const filename = filenameMatch && filenameMatch[1] ? filenameMatch[1] : defaultFilename;
      const redactions = Number.parseInt(
        response.headers.get("X-LocalProd-Redactions") || "0",
        10
      ) || 0;
      const blob = await response.blob();
      return { filename: filename, blob: blob, redactions: redactions };
    }
  }

  window.LocalProdApiClient = LocalProdApiClient;
  window.LocalProdApi = new LocalProdApiClient();
})();
