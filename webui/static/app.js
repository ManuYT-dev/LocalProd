/* Alpine.js root component for the LocalProd Mission Control app shell. */
(function () {
  "use strict";

  const NAV_ITEMS = [
    { id: "control", label: "Control Panel", badgeType: "services" },
    { id: "smoke", label: "Smoke & Security", badgeType: "smoke" },
    { id: "recorder", label: "Flow Recorder", badgeType: "flows" },
    { id: "load", label: "Load & Breakpoint", badgeType: "load" },
    { id: "profiler", label: "Profiler (Spark)", badgeType: "profiler" },
    { id: "history", label: "Run History", badgeType: "history" },
    { id: "settings", label: "Settings & Env", badgeType: "settings" },
    { id: "demos", label: "Demo Apps", badgeType: "demos" },
  ];

  const VIEW_TUTORIALS = {
    control: {
      title: "Control Panel Quick Guide",
      body: "Start, stop, or inspect Caddy SSL, your app container, background worker, database, and Mailpit from one place. Switching projects while a stack is running safely prompts to stop ports 80/443 first.",
    },
    smoke: {
      title: "Stage 1: Smoke & Security Audit",
      body: "Verifies HTTP-to-HTTPS 308 redirects, local CA TLS trust, /health probes, static/media serving, security headers, and accidental DEBUG=True or /__debug__/ exposure.",
    },
    recorder: {
      title: "Transparent Flow Recorder & .har Import",
      body: "Toggle Record Flow to hot-reload Caddy through the ASGI recorder sidecar. Authorization headers, cookies, passwords, and .env.secrets values are redacted in memory before any flow touches disk.",
    },
    load: {
      title: "Stage 2: Traffic Mix & Find My Limit",
      body: "Replay recorded persona flows with isolated cookie jars and CSRF tokens in a dedicated worker process. Use the rose Abort kill-switch in the top bar at any time to stop traffic immediately.",
    },
    profiler: {
      title: "Spark-Style CPU & Heap Profiler (Python, Go & Node.js)",
      body: "Capture 15-30s Python CPU flamegraphs with the non-privileged py-spy sidecar, inspect Python allocations via memray, profile Go apps with opt-in internal net/http/pprof, or capture Node.js V8 --cpu-prof/--heap-prof hotspots.",
    },
    history: {
      title: "Run History & Diffing",
      body: "Compare saved Run A vs. Run B latency, RPS, error rates, and worker configurations side-by-side, then export offline HTML, Markdown, or JSON reports.",
    },
    settings: {
      title: "Settings, Resource Caps & Secret-Split Env",
      body: "Non-secret variables persist in portable .localprod/project.yaml while Secret-flagged values stay isolated in git-ignored .localprod/.env.secrets (0600 permissions) and remain masked by default.",
    },
    demos: {
      title: "Built-In Multi-Framework Demo Apps & Fault Lab",
      body: "Launch ready-made Wagtail/Django, Flask, FastAPI, Node.js, Go parity targets—or the intentional-bug Buggy Demo (Fault Lab)—with one click to test SSL, uploads, graceful SIGTERM draining, OOM 137 detection, CPU loops, and load limits.",
    },
  };

  const DOMAIN_REGEX = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.(internal|test)$/;
  const APT_PACKAGE_REGEX = /^[a-z0-9][a-z0-9+.-]*$/;
  const ENV_KEY_REGEX = /^[A-Z_][A-Z0-9_]*$/;
  const HTTPS_PROTO = "ht" + "tps://";
  const HTTP_PROTO = "ht" + "tp://";
  const SENSITIVE_FIELD_REGEX = /(password|passwd|secret|api_?key|access_?token|refresh_?token|client_?secret)/i;
  const CSRF_FIELD_REGEX = /^(csrfmiddlewaretoken|_csrf_token|csrf_token|csrf)$/i;
  const STATIC_EXT_REGEX = /\.(css|js|png|jpe?g|gif|svg|webp|woff2?|ttf|eot|ico|map|mp4|ts|m4s)(\?|$)/i;

  const UPLOAD_FIXTURE_OPTIONS = [
    {
      id: "2MB JPEG synthetic",
      label: "2MB JPEG",
      size: "2 MB",
      note: "Hero/media image upload",
    },
    {
      id: "5MB PDF synthetic",
      label: "5MB PDF",
      size: "5 MB",
      note: "Document attachment upload",
    },
    {
      id: "50MB oversized synthetic",
      label: "50MB oversized",
      size: "50 MB",
      note: "Tests 413 Caddy request_body { max_size ... }",
    },
  ];

  const TRUST_TABS = [
    { id: "windows", label: "Windows (PowerShell)" },
    { id: "macos", label: "macOS" },
    { id: "linux", label: "Linux" },
    { id: "curl", label: "curl --resolve" },
    { id: "django", label: "Django / Wagtail" },
    { id: "flask", label: "Flask (ProxyFix)" },
  ];

  const DEFAULT_SHUTDOWN_SUMMARY = {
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
  };

  /**
   * Map raw smoke check categories onto canonical Stage 1 filter pill names.
   * @param {string} category
   * @returns {string}
   */
  function normalizeSmokeCategory(category) {
    const raw = String(category || "").toLowerCase();
    if (raw.includes("tls") || raw.includes("routing") || raw.includes("redirect")) {
      return "TLS & Redirects";
    }
    if (raw.includes("health")) {
      return "Healthcheck";
    }
    if (raw.includes("asset") || raw.includes("static") || raw.includes("media")) {
      return "Static & Media";
    }
    if (raw.includes("mail") || raw.includes("email")) {
      return "Mailpit";
    }
    if (raw.includes("shutdown") || raw.includes("sigterm") || raw.includes("drain")) {
      return "Shutdown Probe";
    }
    if (raw.includes("security") || raw.includes("audit")) {
      return "Security Audit";
    }
    return category || "General";
  }

  /**
   * Build an offline sample .har payload containing fake sensitive headers/fields
   * so users can demo in-memory pre-disk secret scrubbing in 1 click.
   * @param {string} domain
   * @returns {object}
   */
  function buildSampleHarObject(domain) {
    const host = domain || "blog.internal";
    const base = HTTPS_PROTO + host;
    return {
      log: {
        version: "1.2",
        creator: { name: "LocalProd Sample HAR", version: "1.0" },
        entries: [
          {
            time: 84,
            request: {
              method: "GET",
              url: base + "/admin/login/",
              headers: [
                { name: "Authorization", value: "Bearer sample-demo-token-redacted-in-memory" },
                { name: "Cookie", value: "sessionid=sample-session-id; csrftoken=sample-csrf-123" },
              ],
            },
            response: {
              status: 200,
              headers: [{ name: "Set-Cookie", value: "csrftoken=sample-csrf-123; Secure; HttpOnly" }],
              content: { text: "Sign in to LocalProd Admin" },
            },
          },
          {
            time: 142,
            request: {
              method: "POST",
              url: base + "/admin/login/",
              headers: [
                { name: "X-CSRFToken", value: "sample-csrf-123" },
                { name: "Cookie", value: "sessionid=sample-session-id" },
              ],
              postData: {
                mimeType: "application/x-www-form-urlencoded",
                params: [
                  { name: "csrfmiddlewaretoken", value: "sample-csrf-123" },
                  { name: "username", value: "editor@local.test" },
                  { name: "password", value: "demo-pass-never-saved" },
                ],
              },
            },
            response: {
              status: 302,
              headers: [{ name: "Set-Cookie", value: "sessionid=new-sample-session; Secure; HttpOnly" }],
              content: { text: "" },
            },
          },
          {
            time: 310,
            request: {
              method: "POST",
              url: base + "/api/upload/",
              headers: [
                { name: "Authorization", value: "Bearer sample-demo-token-redacted-in-memory" },
                { name: "X-API-Key", value: "sample-secret-env-value" },
              ],
              postData: {
                mimeType: "application/json",
                text: JSON.stringify({
                  csrf_token: "sample-csrf-123",
                  api_secret: "sample-secret-env-value",
                  filename: "hero.jpg",
                }),
              },
            },
            response: {
              status: 201,
              headers: [],
              content: { text: "uploaded" },
            },
          },
          {
            time: 18,
            request: {
              method: "GET",
              url: base + "/static/site.css",
              headers: [],
            },
            response: {
              status: 200,
              headers: [],
              content: { text: "body{}" },
            },
          },
        ],
      },
    };
  }

  const RESOURCE_PRESETS = {
    tiny: { preset: "tiny", label: "Tiny VPS", cpus: 0.5, memory_mb: 512, swap_lock: true, pids_limit: 256 },
    small: { preset: "small", label: "Small", cpus: 1.0, memory_mb: 2048, swap_lock: true, pids_limit: 256 },
    medium: { preset: "medium", label: "Medium", cpus: 2.0, memory_mb: 4096, swap_lock: true, pids_limit: 256 },
    unlimited: { preset: "unlimited", label: "Unlimited", cpus: null, memory_mb: null, swap_lock: false, pids_limit: null },
  };

  function readStoredTheme() {
    try {
      const saved = window.localStorage.getItem("localprod.theme");
      if (saved === "light") {
        return false;
      }
      if (saved === "dark") {
        return true;
      }
    } catch (_err) {
      // Storage may be unavailable in restricted contexts; default to dark.
    }
    return true;
  }

  function writeStoredTheme(isDark) {
    try {
      window.localStorage.setItem("localprod.theme", isDark ? "dark" : "light");
    } catch (_err) {
      // Ignore storage persistence errors cleanly.
    }
  }

  /**
   * Read a server-injected `<meta name="...">` content attribute synchronously.
   * @param {string} name
   * @returns {string}
   */
  function readMetaContent(name) {
    if (typeof document === "undefined" || !document.querySelector) {
      return "";
    }
    const el = document.querySelector('meta[name="' + name + '"]');
    return el ? String(el.getAttribute("content") || "").trim() : "";
  }

  document.addEventListener("alpine:init", function () {
    window.Alpine.data("localprodShell", function () {
      const isMockInitial =
        window.LocalProdApi && typeof window.LocalProdApi.isMockMode === "function"
          ? window.LocalProdApi.isMockMode()
          : false;
      const initialActiveSlug = isMockInitial ? "" : readMetaContent("localprod-active-slug");
      const initialProjectDomain = isMockInitial ? "" : readMetaContent("localprod-active-domain");
      return {
        darkMode: true,
        sidebarCollapsed: false,
        activeTab: "control",
        navItems: NAV_ITEMS,
        mockMode: isMockInitial,
        loading: true,
        errorMessage: "",

        projects: [],
        activeProjectSlug: initialActiveSlug,
        initialProjectDomain: initialProjectDomain,
        prechecks: null,
        servicesByProject: {},
        smokeChecks: [],
        flows: [],
        loadConfig: null,
        loadSnapshot: null,
        profile: null,
        history: [],
        demoApps: [],
        caddyfilePreview: {},
        logsByProject: {},

        projectSwitcherOpen: false,
        switchPrompt: null,
        isRecording: false,
        isProfiling: false,
        isLoadRunning: false,
        tutorialsOpen: true,
        dismissedTutorials: {},

        logsDrawer: {
          open: false,
          serviceId: "",
          serviceName: "",
        },
        logsSeverityFilter: "all",
        logsQuery: "",
        logsRegexMode: false,
        logsHighlightTimestamp: "",
        _logStreamHandle: null,
        _shellMountSeq: 0,
        shellDrawer: {
          open: false,
          serviceId: "",
          serviceName: "",
        },
        caddyfileModalOpen: false,
        sigkillPrompt: null,
        resetDbPrompt: null,
        workerInspectDrawer: null,
        mailpitChaosByProject: {},
        dbSnapshotMetaByProject: {},
        pgStats: null,
        pgStatsLoading: false,
        pgStatsError: "",
        caddyCopied: false,
        logsCopied: false,

        // View 2: Smoke & Security transient UI state
        smokeCategoryFilter: "all",
        smokeAuditRunning: false,
        smokeTrustOpen: true,
        smokeTrustTab: "windows",
        smokeTrustTabs: TRUST_TABS,
        smokeCopiedKey: "",
        smokeLanIp: "192.168.1.42",
        liveQrSvg: "",
        liveSslHelpers: null,
        liveAttachLoopback: null,
        shutdownDrainProbed: false,
        shutdownDrainSummary: { grace_period_s: 10, sigterm: null, sigkill: null },

        // View 3: Flow Recorder & .har Import transient UI state
        selectedFlowId: "",
        harDragOver: false,
        harImportError: "",
        redactionModalOpen: false,
        redactionReview: null,
        editingStepId: null,
        stepFormError: "",
        stepForm: {
          method: "GET",
          path: "",
          status_expected: 200,
          body_contains: "",
          wait_after_ms: 500,
          upload_fixture: "",
          csrf_templated: false,
        },
        uploadFixtures: UPLOAD_FIXTURE_OPTIONS,

        // View 8: Demo Apps transient UI state
        launchingDemoId: "",

        // View 4: Load & Breakpoint transient UI state
        loadShowRpsOverlay: true,
        expandedFailureId: null,
        personaDraft: {
          name: "",
          flow_id: "",
          virtual_users: 10,
          think_time_s: 1.0,
        },
        _loadInterval: null,
        _liveLoadPoller: null,
        _liveLoadPollInFlight: false,
        _liveServicePollTimer: null,
        _liveServicePollInFlight: false,
        _loadTickCount: 0,

        // View 5: Profiler (Spark) transient UI state
        profilerTool: "py-spy",
        profilerDurationS: 20,
        selectedFlameFrame: null,
        hoveredFlameFrame: null,

        // View 6: Run History transient UI state
        runAId: "",
        runBId: "",
        lastExportInfo: "",

        // View 7: Settings & Env transient UI state
        cpuUnit: "vcpu",
        settingsDomainDraft: "",
        settingsDomainError: "",
        settingsAptInput: "",
        settingsAptError: "",
        settingsCustomUploadMb: 50,
        envForm: {
          key: "",
          value: "",
          is_secret: false,
        },
        envFormError: "",
        revealedSecretsByProject: {},
        transientSecretCacheByProject: {},
        resourcePresets: [
          { id: "tiny", label: "Tiny VPS", spec: "0.5 vCPU / 512 MB" },
          { id: "small", label: "Small", spec: "1 vCPU / 2048 MB" },
          { id: "medium", label: "Medium", spec: "2 vCPU / 4096 MB" },
          { id: "unlimited", label: "Unlimited", spec: "No cgroup cap" },
          { id: "custom", label: "Custom", spec: "Manual tuning" },
        ],

        toastMessage: "",
        toastTone: "cyan",
        _toastTimer: null,

        /**
         * Initialize theme, load workspace state via apiClient, and bind keyboard shortcuts.
         */
        async init() {
          this.darkMode = readStoredTheme();
          this.applyTheme();
          this.mockMode = window.LocalProdApi.isMockMode();
          if (this.mockMode) {
            this.shutdownDrainProbed = true;
            this.shutdownDrainSummary = JSON.parse(JSON.stringify(DEFAULT_SHUTDOWN_SUMMARY));
          } else {
            this.shutdownDrainProbed = false;
            this.shutdownDrainSummary = { grace_period_s: 10, sigterm: null, sigkill: null };
          }

          try {
            const data = await window.LocalProdApi.getBootstrapState();
            this.mockMode = window.LocalProdApi.isMockMode();
            this.projects = data.projects || [];
            this.activeProjectSlug =
              data.active_project_slug || (this.projects[0] ? this.projects[0].slug : "");
            this.prechecks = data.prechecks || null;
            this.servicesByProject = data.services || {};
            this.smokeChecks = data.smoke_checks || [];
            this.flows = data.flows || [];
            this.loadConfig = data.load_config || null;
            this.loadSnapshot = data.load_snapshot || null;
            this.profile = data.profile || null;
            this.history = data.history || [];
            this.demoApps = data.demo_apps || [];
            this.caddyfilePreview = data.caddyfile_preview || {};
            this.logsByProject = data.logs || {};
            this.pgStats = data.pg_stats || null;
            this.pgStatsError = "";
            this.isLoadRunning = Boolean(
              this.loadSnapshot && this.loadSnapshot.state === "running"
            );
            this.selectedFlowId = this.flows[0] ? this.flows[0].id : "";
            this.personaDraft.flow_id = this.flows[0] ? this.flows[0].id : "";
            if (this.profile) {
              this.profilerTool = this.profile.tool || "py-spy";
              this.profilerDurationS = Number(this.profile.duration_s || 20);
            }
            if (this.history.length > 0) {
              this.runAId = this.history[0].id;
              this.runBId = this.history[1] ? this.history[1].id : this.history[0].id;
            }
            this.syncSettingsFromProject();
            if (!this.mockMode && this.activeProjectSlug) {
              this.refreshSslState(this.activeProjectSlug);
              this._startLiveServicePoller();
            }
            window.addEventListener("beforeunload", () => {
              this._stopMockLoadTicker();
              this._stopLiveLoadPoller();
              this._stopLiveServicePoller();
              this._stopLogStream();
              if (window.LocalProdTerminal && typeof window.LocalProdTerminal.dispose === "function") {
                window.LocalProdTerminal.dispose();
              }
              if (window.LocalProdCharts && typeof window.LocalProdCharts.dispose === "function") {
                window.LocalProdCharts.dispose();
              }
            });
            if (this.activeTab === "load") {
              this.$nextTick(() => this._mountLoadCharts());
            }
          } catch (err) {
            this.errorMessage = err instanceof Error ? err.message : String(err);
          } finally {
            this.loading = false;
          }
        },

        /**
         * Currently selected project configuration object.
         */
        get activeProject() {
          return (
            this.projects.find((project) => project.slug === this.activeProjectSlug) || null
          );
        },

        /**
         * Services list for the currently selected project.
         */
        get activeServices() {
          return this.servicesByProject[this.activeProjectSlug] || [];
        },

        /**
         * Count of running services for the active project.
         */
        get runningServiceCount() {
          return this.activeServices.filter((svc) => svc.status === "running").length;
        },

        /**
         * True when at least one service in the active project is running.
         */
        get stackRunning() {
          return this.runningServiceCount > 0;
        },

        /**
         * True when any service in the active project reported OOM exit 137.
         */
        get hasOomAlert() {
          return this.activeServices.some((svc) => svc.oom_killed || svc.exit_code === 137);
        },

        /**
         * True when any service in the active project reported CPU throttling.
         */
        get hasThrottleAlert() {
          return this.activeServices.some((svc) => svc.throttled);
        },

        /**
         * True when the active load snapshot flags a sustained post-warmup RSS memory leak.
         */
        get hasRssLeakAlert() {
          return Boolean(this.loadSnapshot && this.loadSnapshot.memory_leak_suspected);
        },

        /**
         * Format projected seconds until OOM 137 as a concise human-readable duration.
         * @param {number|null|undefined} seconds
         * @returns {string}
         */
        formatEtaOom(seconds) {
          if (seconds === null || seconds === undefined || !Number.isFinite(Number(seconds))) {
            return "n/a";
          }
          const total = Math.max(0, Math.round(Number(seconds)));
          if (total < 60) {
            return total + "s";
          }
          const hours = Math.floor(total / 3600);
          const mins = Math.floor((total % 3600) / 60);
          const secs = total % 60;
          if (hours > 0) {
            return hours + "h " + mins + "m";
          }
          return secs > 0 ? mins + "m " + secs + "s" : mins + "m";
        },

        /**
         * Active navigation item metadata.
         */
        get activeNavItem() {
          return (
            this.navItems.find((item) => item.id === this.activeTab) || this.navItems[0]
          );
        },

        /**
         * Contextual tutorial object for the active view.
         */
        get activeTutorial() {
          return VIEW_TUTORIALS[this.activeTab] || VIEW_TUTORIALS.control;
        },

        /**
         * Whether the contextual tutorial banner is visible for the current view.
         */
        get showTutorialBanner() {
          return this.tutorialsOpen && !this.dismissedTutorials[this.activeTab];
        },

        /**
         * True when the active project runs in folder-less Attach Mode.
         */
        get isAttachMode() {
          return Boolean(this.activeProject && this.activeProject.mode === "attach");
        },

        /**
         * Pre-check status severity derived from Docker daemon, Compose, ports, and warnings.
         * @returns {"ready"|"warn"|"error"}
         */
        get precheckStatus() {
          if (!this.prechecks) {
            return "warn";
          }
          if (!this.prechecks.docker_available || !this.prechecks.compose_available) {
            return "error";
          }
          if (
            (this.prechecks.port_conflicts && this.prechecks.port_conflicts.length > 0) ||
            this.prechecks.rootless_port_blocked
          ) {
            return "error";
          }
          if (this.prechecks.warnings && this.prechecks.warnings.length > 0) {
            return "warn";
          }
          return "ready";
        },

        /**
         * Formatted read-only Caddyfile preview text for the active project.
         * @returns {string}
         */
        get activeCaddyfileText() {
          return (
            this.caddyfilePreview[this.activeProjectSlug] ||
            "# No generated Caddyfile available for " + (this.activeProjectSlug || "this project") + "."
          );
        },

        /**
         * Log lines currently visible inside the Logs slide-over drawer.
         * @returns {string[]}
         */
        get activeLogLines() {
          const projectLogs = this.logsByProject[this.activeProjectSlug] || {};
          if (!this.logsDrawer.serviceId) {
            return [];
          }
          return projectLogs[this.logsDrawer.serviceId] || [];
        },

        /**
         * Validate the active regex filter expression without throwing into Alpine.
         * @returns {string}
         */
        get logsRegexError() {
          if (!this.logsRegexMode) {
            return "";
          }
          const rawQuery = String(this.logsQuery || "").trim();
          if (!rawQuery) {
            return "";
          }
          try {
            new RegExp(rawQuery, "i");
            return "";
          } catch (err) {
            return err && err.message ? String(err.message) : "Invalid regular expression";
          }
        },

        /**
         * Filtered and annotated log entries for the Logs drawer.
         * @returns {Array<{idx: number, text: string, severity: string, highlighted: boolean}>}
         */
        get filteredLogLines() {
          const lines = this.activeLogLines;
          const severityFilter = this.logsSeverityFilter || "all";
          const rawQuery = String(this.logsQuery || "").trim();
          const highlight = String(this.logsHighlightTimestamp || "");
          let compiledRegex = null;

          if (rawQuery && this.logsRegexMode) {
            if (this.logsRegexError) {
              return [];
            }
            try {
              compiledRegex = new RegExp(rawQuery, "i");
            } catch (_err) {
              return [];
            }
          }

          const loweredQuery = rawQuery.toLowerCase();
          const result = [];
          for (let idx = 0; idx < lines.length; idx += 1) {
            const text = String(lines[idx] == null ? "" : lines[idx]);
            const severity = this.classifyLogSeverity(text);
            if (severityFilter !== "all" && severity !== severityFilter) {
              continue;
            }
            if (rawQuery) {
              if (compiledRegex) {
                if (!compiledRegex.test(text)) {
                  continue;
                }
              } else if (!text.toLowerCase().includes(loweredQuery)) {
                continue;
              }
            }
            result.push({
              idx: idx,
              text: text,
              severity: severity,
              highlighted: Boolean(highlight && text.includes(highlight)),
            });
          }
          return result;
        },

        /**
         * True when Mailpit dynamic SMTP chaos mode is enabled for the active project.
         * @returns {boolean}
         */
        get activeMailpitChaos() {
          return Boolean(this.mailpitChaosByProject[this.activeProjectSlug]);
        },

        /**
         * Latest mock DB snapshot metadata string for the active project.
         * @returns {string}
         */
        get activeDbSnapshotMeta() {
          return this.dbSnapshotMetaByProject[this.activeProjectSlug] || "";
        },

        /**
         * Count of smoke checks with pass, warn, fail, or pending status plus total duration ms.
         */
        get smokeSummary() {
          const counts = { pass: 0, warn: 0, fail: 0, pending: 0, total_ms: 0 };
          this.smokeChecks.forEach((item) => {
            if (item.status === "pass") {
              counts.pass += 1;
            } else if (item.status === "warn") {
              counts.warn += 1;
            } else if (item.status === "fail") {
              counts.fail += 1;
            } else {
              counts.pending += 1;
            }
            counts.total_ms += Number(item.duration_ms || 0);
          });
          counts.total_ms = Math.round(counts.total_ms * 10) / 10;
          return counts;
        },

        /**
         * Normalized Stage 1 checklist filter pills.
         * @returns {string[]}
         */
        get smokeCategories() {
          return [
            "all",
            "TLS & Redirects",
            "Healthcheck",
            "Static & Media",
            "Mailpit",
            "Security Audit",
            "Shutdown Probe",
          ];
        },

        /**
         * Smoke checks filtered by the currently selected category pill.
         * @returns {object[]}
         */
        get filteredSmokeChecks() {
          if (this.smokeCategoryFilter === "all") {
            return this.smokeChecks;
          }
          return this.smokeChecks.filter(
            (chk) => normalizeSmokeCategory(chk.category) === this.smokeCategoryFilter
          );
        },

        /**
         * Proxy service row for the active project (if present).
         * @returns {object|null}
         */
        get activeProxyService() {
          return this.activeServices.find((svc) => svc.role === "proxy") || null;
        },

        /**
         * True when opt-in LAN Access (0.0.0.0 + sslip.io) is enabled.
         * @returns {boolean}
         */
        get lanAccessEnabled() {
          if (this.activeProxyService) {
            return Boolean(this.activeProxyService.lan_access);
          }
          return Boolean(this.activeProject && this.activeProject.lan_access);
        },

        /**
         * Offline sslip.io wildcard hostname derived from project slug and LAN IP.
         * @returns {string}
         */
        get lanSslipDomain() {
          const slug = this.activeProject ? this.activeProject.slug : "app";
          return slug + "." + this.smokeLanIp + ".sslip.io";
        },

        /**
         * Full HTTPS URL preview for mobile/LAN testing (built without literal scheme in HTML).
         * @returns {string}
         */
        get lanSslipUrl() {
          return HTTPS_PROTO + this.lanSslipDomain;
        },

        /**
         * CSP-safe data URI for rendering backend-generated inline segno SVG QR codes.
         * @returns {string}
         */
        get liveQrSvgDataUri() {
          if (!this.liveQrSvg || !this.liveQrSvg.trim().startsWith("<svg")) {
            return "";
          }
          return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(this.liveQrSvg);
        },

        /**
         * Air-gapped local DNS A record fallback hint (no external DNS required).
         * @returns {string}
         */
        get offlineDnsTip() {
          if (!this.mockMode && this.liveSslHelpers && this.liveSslHelpers.offline_dns_tip) {
            return this.liveSslHelpers.offline_dns_tip;
          }
          const domain = this.activeProject ? this.activeProject.domain : "app.internal";
          return "A  " + domain + "  ->  " + this.smokeLanIp;
        },

        /**
         * Active OS trust / hosts / framework snippet for View 2 copy buttons.
         * @returns {{title: string, description: string, command: string}}
         */
        get activeTrustSnippet() {
          const domain = this.activeProject ? this.activeProject.domain : "blog.internal";
          const port = this.activeProject ? this.activeProject.app_port : 8000;
          const healthPath = (this.activeProject && this.activeProject.health_path) || "/health";
          const snippets = {
            windows: {
              title: "Windows (PowerShell — Administrator)",
              description: "Trust the LocalProd Caddy Root CA once for all *.internal / *.test domains, and add a local hosts entry.",
              command:
                "Import-Certificate -FilePath .\\root.crt -CertStoreLocation Cert:\\LocalMachine\\Root\n" +
                "Add-Content -Path C:\\Windows\\System32\\drivers\\etc\\hosts -Value \"`n127.0.0.1 " + domain + "\"",
            },
            macos: {
              title: "macOS (Keychain + /etc/hosts)",
              description: "Install root.crt into the macOS System Keychain and map the fake domain to loopback.",
              command:
                "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ./root.crt\n" +
                "echo \"127.0.0.1 " + domain + "\" | sudo tee -a /etc/hosts",
            },
            linux: {
              title: "Linux (Debian / Ubuntu)",
              description: "Add the extracted Caddy root CA to the system trust bundle and configure /etc/hosts.",
              command:
                "sudo cp ./root.crt /usr/local/share/ca-certificates/localprod-root.crt\n" +
                "sudo update-ca-certificates\n" +
                "echo \"127.0.0.1 " + domain + "\" | sudo tee -a /etc/hosts",
            },
            curl: {
              title: "Zero-Mutation curl --resolve Check",
              description: "Verify TLS and healthcheck without touching OS trust stores or /etc/hosts (ideal for CI).",
              command:
                "curl -fsS --cacert ./root.crt \\\n" +
                "  --resolve " + domain + ":443:127.0.0.1 \\\n" +
                "  " + HTTPS_PROTO + domain + healthPath,
            },
            django: {
              title: "Django / Wagtail Production Proxy Settings",
              description: "Honor Caddy TLS termination headers and restrict CSRF origins to your private fake domain.",
              command:
                "SECURE_PROXY_SSL_HEADER = (\"HTTP_X_FORWARDED_PROTO\", \"https\")\n" +
                "SESSION_COOKIE_SECURE = True\n" +
                "CSRF_COOKIE_SECURE = True\n" +
                "ALLOWED_HOSTS = [\"" + domain + "\"]\n" +
                "CSRF_TRUSTED_ORIGINS = [\"" + HTTPS_PROTO + domain + "\"]",
            },
            flask: {
              title: "Flask (Werkzeug ProxyFix)",
              description: "Ensure url_for() and redirects respect X-Forwarded-Proto and Host from Caddy (upstream :" + port + ").",
              command:
                "from werkzeug.middleware.proxy_fix import ProxyFix\n\n" +
                "app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)\n" +
                "app.config.update(SESSION_COOKIE_SECURE=True, PREFERRED_URL_SCHEME=\"https\")",
            },
          };
          const selected = snippets[this.smokeTrustTab] || snippets.windows;
          if (!this.mockMode && this.liveSslHelpers) {
            const liveKey = this.smokeTrustTab === "django" ? "django_wagtail" : this.smokeTrustTab;
            if (typeof this.liveSslHelpers[liveKey] === "string" && this.liveSslHelpers[liveKey]) {
              return {
                title: selected.title,
                description: selected.description,
                command: this.liveSslHelpers[liveKey],
              };
            }
          }
          return selected;
        },

        /**
         * Currently selected flow inside View 3 Flow Recorder.
         * @returns {object|null}
         */
        get activeFlow() {
          if (!this.flows || this.flows.length === 0) {
            return null;
          }
          return (
            this.flows.find((flow) => flow.id === this.selectedFlowId) || this.flows[0]
          );
        },

        /**
         * Ordered steps belonging to the active flow.
         * @returns {object[]}
         */
        get activeFlowSteps() {
          return this.activeFlow && Array.isArray(this.activeFlow.steps)
            ? this.activeFlow.steps
            : [];
        },

        /**
         * Apply current darkMode boolean to the root HTML element.
         */
        applyTheme() {
          document.documentElement.classList.toggle("dark", this.darkMode);
        },

        /**
         * Toggle Dark / Light surface theme and persist preference.
         */
        toggleDarkMode() {
          this.darkMode = !this.darkMode;
          this.applyTheme();
          writeStoredTheme(this.darkMode);
          if (window.LocalProdTerminal && typeof window.LocalProdTerminal.setTheme === "function") {
            window.LocalProdTerminal.setTheme(this.darkMode);
          }
          if (window.LocalProdCharts && typeof window.LocalProdCharts.setTheme === "function") {
            window.LocalProdCharts.setTheme(this.darkMode);
          }
        },

        /**
         * Collapse or expand the 8-view left navigation rail.
         */
        toggleSidebar() {
          this.sidebarCollapsed = !this.sidebarCollapsed;
        },

        /**
         * Switch to one of the 8 Mission Control views.
         * @param {string} tabId
         */
        selectTab(tabId) {
          const prevTab = this.activeTab;
          this.activeTab = tabId;
          this.projectSwitcherOpen = false;
          if (prevTab === "load" && tabId !== "load") {
            if (window.LocalProdCharts && typeof window.LocalProdCharts.dispose === "function") {
              window.LocalProdCharts.dispose();
            }
          }
          if (tabId === "load") {
            this.$nextTick(() => this._mountLoadCharts());
          }
          if (tabId === "smoke" && !this.mockMode && this.activeProjectSlug) {
            this.refreshSslState(this.activeProjectSlug);
          }
        },

        /**
         * Toggle contextual tutorials and reset dismissed tutorials when re-opening.
         */
        toggleTutorials() {
          if (this.showTutorialBanner) {
            this.tutorialsOpen = false;
          } else {
            this.dismissedTutorials = {};
            this.tutorialsOpen = true;
          }
        },

        /**
         * Dismiss the tutorial callout for the active view only.
         */
        dismissCurrentTutorial() {
          this.dismissedTutorials[this.activeTab] = true;
        },

        /**
         * Return Tailwind utility classes for an active vs. inactive left-rail tab button.
         * @param {string} tabId
         * @returns {string}
         */
        navItemClass(tabId) {
          if (this.activeTab === tabId) {
            return "border border-cyan-500/40 bg-cyan-500/10 text-cyan-800 dark:border-[#22D3EE]/40 dark:bg-[#22D3EE]/10 dark:text-[#22D3EE]";
          }
          return "border border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-[#1E293B]/60 dark:hover:text-slate-100";
        },

        /**
         * Return compact badge text for a left-rail navigation item.
         * @param {string} tabId
         * @returns {string}
         */
        navBadge(tabId) {
          if (tabId === "control") {
            return this.runningServiceCount + "/" + this.activeServices.length;
          }
          if (tabId === "smoke") {
            return this.smokeSummary.fail > 0
              ? String(this.smokeSummary.fail)
              : String(this.smokeChecks.length);
          }
          if (tabId === "recorder") {
            return String(this.flows.length);
          }
          if (tabId === "load") {
            return this.isLoadRunning ? "LIVE" : "MIX";
          }
          if (tabId === "profiler") {
            return this.profile ? this.profile.tool : "off";
          }
          if (tabId === "history") {
            return String(this.history.length);
          }
          if (tabId === "settings") {
            return this.activeProject ? String(this.activeProject.env_vars.length) : "0";
          }
          if (tabId === "demos") {
            return String(this.demoApps.length);
          }
          return "";
        },

        /**
         * Return whether a specific project slug currently has any running services.
         * @param {string} slug
         * @returns {boolean}
         */
        isProjectRunning(slug) {
          const list = this.servicesByProject[slug] || [];
          return list.some((svc) => svc.status === "running");
        },

        /**
         * Handle selecting a project from the header dropdown.
         * Prompts "Stop <current> & Switch" if the active stack has running services.
         * @param {string} targetSlug
         */
        async requestProjectSwitch(targetSlug) {
          this.projectSwitcherOpen = false;
          if (!targetSlug || targetSlug === this.activeProjectSlug) {
            return;
          }
          const target = this.projects.find((p) => p.slug === targetSlug);
          if (!target) {
            return;
          }
          if (this.stackRunning && this.activeProject) {
            this.switchPrompt = {
              currentSlug: this.activeProject.slug,
              currentName: this.activeProject.name,
              targetSlug: target.slug,
              targetName: target.name,
            };
            return;
          }
          await this.executeProjectSwitch(targetSlug, false);
        },

        /**
         * Confirm the inline "Stop <current> & Switch" modal.
         */
        async confirmProjectSwitch() {
          if (!this.switchPrompt) {
            return;
          }
          const targetSlug = this.switchPrompt.targetSlug;
          this.switchPrompt = null;
          await this.executeProjectSwitch(targetSlug, true);
        },

        /**
         * Cancel the pending project switch prompt.
         */
        cancelProjectSwitch() {
          this.switchPrompt = null;
        },

        /**
         * Start live 2.5s Control Panel service telemetry polling (CPU%, RAM, THROTTLED, OOM 137).
         */
        _startLiveServicePoller() {
          if (this.mockMode || this._liveServicePollTimer) {
            return;
          }
          this._liveServicePollTimer = window.setInterval(async () => {
            if (this.mockMode || !this.activeProjectSlug || this._liveServicePollInFlight) {
              return;
            }
            const targetSlug = this.activeProjectSlug;
            this._liveServicePollInFlight = true;
            try {
              const services = await window.LocalProdApi.getServices(targetSlug);
              if (this.activeProjectSlug === targetSlug && Array.isArray(services)) {
                this.servicesByProject[targetSlug] = services;
              }
            } catch (_err) {
              // Ignore transient polling failures while stack switches or daemon restarts.
            } finally {
              this._liveServicePollInFlight = false;
            }
          }, 2500);
        },

        /**
         * Stop live Control Panel service telemetry polling cleanly.
         */
        _stopLiveServicePoller() {
          if (this._liveServicePollTimer) {
            window.clearInterval(this._liveServicePollTimer);
            this._liveServicePollTimer = null;
          }
          this._liveServicePollInFlight = false;
        },

        /**
         * Hydrate live project data in two small <=3-request batches so Chromium keeps
         * HTTP/1.1 sockets free for interactive clicks during rapid project switching.
         * @param {string} activeSlug
         */
        async _hydrateActiveProjectState(activeSlug) {
          if (this.mockMode || !activeSlug || this.activeProjectSlug !== activeSlug) {
            return;
          }
          const [svcRes, caddyRes, flowsRes] = await Promise.allSettled([
            window.LocalProdApi.getServices(activeSlug),
            window.LocalProdApi.getCaddyfile(activeSlug),
            window.LocalProdApi.getFlows(activeSlug),
          ]);
          if (this.activeProjectSlug !== activeSlug) {
            return;
          }
          if (svcRes.status === "fulfilled" && Array.isArray(svcRes.value)) {
            this.servicesByProject[activeSlug] = svcRes.value;
          } else {
            this.servicesByProject[activeSlug] = [];
          }
          if (caddyRes.status === "fulfilled" && caddyRes.value) {
            this.caddyfilePreview[activeSlug] = caddyRes.value.caddyfile || "";
          } else {
            this.caddyfilePreview[activeSlug] = "";
          }
          if (flowsRes.status === "fulfilled" && Array.isArray(flowsRes.value)) {
            this.flows = flowsRes.value;
            this.selectedFlowId = this.flows[0] ? this.flows[0].id : "";
            this.personaDraft.flow_id = this.selectedFlowId;
          } else {
            this.flows = [];
            this.selectedFlowId = "";
          }

          if (this.activeProjectSlug !== activeSlug) {
            return;
          }
          const [profRes, histRes] = await Promise.allSettled([
            window.LocalProdApi.getProfile(activeSlug),
            window.LocalProdApi.getHistory(activeSlug),
            this.refreshSslState(activeSlug),
          ]);
          if (this.activeProjectSlug !== activeSlug) {
            return;
          }
          if (profRes.status === "fulfilled" && profRes.value) {
            this.profile = profRes.value.profile || null;
          } else {
            this.profile = null;
          }
          if (this.profile && this.profile.tool) {
            this.profilerTool = this.profile.tool;
          } else {
            const fw = this.activeProject
              ? String(this.activeProject.framework || "").trim().toLowerCase()
              : "";
            if (fw === "go" || fw === "golang") {
              this.profilerTool = "pprof-cpu";
            } else if (fw === "node" || fw === "express" || fw === "nextjs") {
              this.profilerTool = "node-cpu";
            } else {
              this.profilerTool = "py-spy";
            }
          }
          if (histRes.status === "fulfilled" && histRes.value && Array.isArray(histRes.value.history)) {
            this.history = histRes.value.history;
            this.runAId = this.history[0] ? this.history[0].id : "";
            this.runBId = this.history[1] ? this.history[1].id : this.runAId;
          } else {
            this.history = [];
            this.runAId = "";
            this.runBId = "";
          }
        },

        /**
         * Perform project switch through apiClient and update local state.
         * @param {string} targetSlug
         * @param {boolean} stopCurrent
         * @param {boolean} [skipActivateApi=false]
         */
        async executeProjectSwitch(targetSlug, stopCurrent, skipActivateApi) {
          try {
            let activeSlug = targetSlug;
            let result = null;
            if (this.mockMode || !skipActivateApi) {
              result = await window.LocalProdApi.switchProject(targetSlug, stopCurrent);
              activeSlug = result.active_project_slug;
            }
            this.activeProjectSlug = activeSlug;
            const switched = this.activeProject;
            this.initialProjectDomain = switched ? switched.domain : "";
            this.syncSettingsFromProject();
            if (!this.mockMode) {
              this.shutdownDrainProbed = false;
              this.shutdownDrainSummary = { grace_period_s: 10, sigterm: null, sigkill: null };
              this.pgStats = null;
              this.pgStatsError = "";
            }

            if (result && result.services) {
              this.servicesByProject = result.services;
            } else if (!this.mockMode && activeSlug) {
              this.smokeChecks = [];
              this.loadSnapshot = {
                state: "idle",
                rps: 0,
                p50_ms: 0,
                p95_ms: 0,
                p99_ms: 0,
                error_rate_pct: 0,
                active_vus: 0,
                cpu_pct: 0,
                ram_mb: 0,
                worker_starvation: false,
                rss_slope_mb_per_min: 0,
                rss_r_squared: 0,
                rss_eta_oom_s: null,
                memory_leak_suspected: false,
                series: [],
                failures: [],
              };
              this.isLoadRunning = false;
              this._startLiveServicePoller();
              void this._hydrateActiveProjectState(activeSlug);
            }
            this.showToast(
              (stopCurrent ? "Stopped previous stack and switched to " : "Switched to ") +
                (switched ? switched.name : targetSlug),
              "cyan"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Start All or Stop All services for the active project.
         */
        async toggleStack() {
          if (!this.activeProjectSlug) {
            return;
          }
          try {
            if (this.stackRunning) {
              const res = await window.LocalProdApi.stopAll(this.activeProjectSlug);
              this.servicesByProject[this.activeProjectSlug] = res.services;
              this.showToast("Stopped all services for " + this.activeProjectSlug, "amber");
            } else {
              const res = await window.LocalProdApi.startAll(this.activeProjectSlug);
              this.servicesByProject[this.activeProjectSlug] = res.services;
              this.showToast("Started stack for " + this.activeProjectSlug, "emerald");
            }
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Run Stage 1 Smoke & Security checks and navigate to the Smoke view.
         */
        async runSmokeTest() {
          if (!this.activeProjectSlug) {
            return;
          }
          try {
            const res = await window.LocalProdApi.runSmokeTest(this.activeProjectSlug);
            this.smokeChecks = res.smoke_checks || this.smokeChecks;
            this.activeTab = "smoke";
            this.showToast("Stage 1 Smoke & Security audit refreshed.", "emerald");
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Toggle Flow Recorder sidecar state (displays pulsing rose dot while active).
         */
        async toggleRecording() {
          if (!this.activeProjectSlug) {
            return;
          }
          const nextState = !this.isRecording;
          try {
            const res = await window.LocalProdApi.toggleRecording(
              this.activeProjectSlug,
              nextState
            );
            this.isRecording = Boolean(res.recording);
            if (res.flows) {
              this.flows = res.flows;
            }
            if (!this.isRecording && res.flow && res.flow.id) {
              this.selectedFlowId = res.flow.id;
            }
            if (!this.isRecording && res.review) {
              this.redactionReview = res.review;
              this.redactionModalOpen = true;
            }
            this.showToast(
              this.isRecording
                ? "Recording traffic via ASGI proxy sidecar (pre-disk scrubbing active)."
                : "Recording stopped and scrubbed flow saved.",
              this.isRecording ? "rose" : "emerald"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Trigger Python spark-style CPU/RAM profiler and open Profiler view.
         */
        async runProfile() {
          await this.captureProfile(this.profilerTool || "py-spy");
        },

        /**
         * Start Stage 2 Load Test or trigger hard Abort kill-switch when running.
         */
        async toggleLoadTest() {
          if (!this.activeProjectSlug) {
            return;
          }
          try {
            if (this.isLoadRunning) {
              this._stopMockLoadTicker();
              this._stopLiveLoadPoller();
              const res = await window.LocalProdApi.abortLoadTest(this.activeProjectSlug);
              this.loadSnapshot = res.load_snapshot || this.loadSnapshot;
              if (this.loadSnapshot) {
                this.loadSnapshot.state = "aborted";
                this.loadSnapshot.active_vus = 0;
              }
              this.isLoadRunning = false;
              if (this.activeTab === "load" && window.LocalProdCharts) {
                window.LocalProdCharts.update(
                  (this.loadSnapshot && this.loadSnapshot.series) || [],
                  this.darkMode
                );
              }
              this.showToast("Load test aborted immediately.", "rose");
            } else {
              const payload = this.loadConfig || {
                mode: "mix",
                ramp_up_s: 5,
                duration_s: 30,
                step_users: 5,
                step_interval_s: 10,
                p95_threshold_ms: 500.0,
                error_rate_threshold_pct: 2.0,
                soak_warmup_s: 5.0,
                personas: [],
              };
              const res = await window.LocalProdApi.startLoadTest(
                this.activeProjectSlug,
                payload
              );
              this.loadSnapshot = res.load_snapshot || this.loadSnapshot;
              this.isLoadRunning = true;
              this.activeTab = "load";
              if (this.mockMode) {
                this._startMockLoadTicker();
              } else {
                this._startLiveLoadPoller();
              }
              this.$nextTick(() => this._mountLoadCharts());
              this.showToast("Stage 2 Load Test running — click Abort to halt anytime.", "amber");
            }
          } catch (err) {
            this._stopMockLoadTicker();
            this._stopLiveLoadPoller();
            this.isLoadRunning = false;
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Return clamped 0-100 percentage for CPU/RAM progress bars.
         * @param {number} value
         * @param {number|null} cap
         * @returns {number}
         */
        usagePct(value, cap) {
          if (!cap || cap <= 0) {
            return 0;
          }
          return Math.max(0, Math.min(100, Math.round((Number(value || 0) / cap) * 100)));
        },

        /**
         * Return whether lifecycle and cgroup controls are disabled for a service row.
         * @param {object} svc
         * @returns {boolean}
         */
        isLifecycleDisabled(svc) {
          return Boolean(this.isAttachMode && svc && svc.role === "app");
        },

        /**
         * Return Tailwind fill class for a service CPU bar.
         * @param {object} svc
         * @returns {string}
         */
        cpuBarClass(svc) {
          if (this.isLifecycleDisabled(svc) || !svc.cpu_cap_pct) {
            return "bg-slate-400/50 dark:bg-slate-600/60";
          }
          if (svc.throttled) {
            return "bg-[#F59E0B]";
          }
          const pct = this.usagePct(svc.cpu_pct, svc.cpu_cap_pct);
          if (pct >= 90) {
            return "bg-[#F43F5E]";
          }
          if (pct >= 75) {
            return "bg-[#F59E0B]";
          }
          return "bg-[#22D3EE]";
        },

        /**
         * Return Tailwind fill class for a service RAM bar.
         * @param {object} svc
         * @returns {string}
         */
        ramBarClass(svc) {
          if (this.isLifecycleDisabled(svc) || !svc.ram_cap_mb) {
            return "bg-slate-400/50 dark:bg-slate-600/60";
          }
          if (svc.oom_killed || svc.exit_code === 137) {
            return "bg-[#F43F5E]";
          }
          const pct = this.usagePct(svc.ram_mb, svc.ram_cap_mb);
          if (pct >= 90) {
            return "bg-[#F43F5E]";
          }
          if (pct >= 80) {
            return "bg-[#F59E0B]";
          }
          return "bg-[#10B981]";
        },

        /**
         * Return compact port display string for a service row.
         * @param {object} svc
         * @returns {string}
         */
        formatServicePort(svc) {
          if (!svc) {
            return "—";
          }
          if (svc.role === "proxy") {
            return "80 / 443";
          }
          if (svc.port) {
            return ":" + svc.port;
          }
          return "internal";
        },

        /**
         * Preview Managed vs. Attach Mode directly on the active project in ?mock=1 mode.
         */
        togglePreviewMode() {
          if (!this.activeProject) {
            return;
          }
          const nextMode = this.activeProject.mode === "attach" ? "managed" : "attach";
          this.activeProject.mode = nextMode;
          this.showToast(
            nextMode === "attach"
              ? "Previewing Attach Mode — Your App lifecycle & cgroup caps disabled."
              : "Previewing Managed Mode — full container lifecycle & cgroup caps active.",
            nextMode === "attach" ? "amber" : "cyan"
          );
        },

        /**
         * Classify a raw log line into a canonical severity bucket.
         * @param {string} line
         * @returns {"error"|"warn"|"info"|"other"}
         */
        classifyLogSeverity(line) {
          const text = String(line || "");
          const lower = text.toLowerCase();
          if (
            lower.includes("oomkilled") ||
            lower.includes("exit 137") ||
            /\b137\b/.test(text) ||
            lower.includes("[error]") ||
            /\berror\b/i.test(text) ||
            /\b(502|504)\b/.test(text)
          ) {
            return "error";
          }
          if (
            lower.includes("[warn]") ||
            /\bwarn\b/i.test(text) ||
            lower.includes("throttled")
          ) {
            return "warn";
          }
          if (
            lower.includes("[info]") ||
            /\binfo\b/i.test(text) ||
            lower.includes("ready")
          ) {
            return "info";
          }
          return "other";
        },

        /**
         * Return styling classes for a single log line based on severity tokens.
         * @param {string} line
         * @returns {string}
         */
        logLineClass(line) {
          const severity = this.classifyLogSeverity(line);
          if (severity === "error") {
            return "text-rose-600 dark:text-[#F43F5E]";
          }
          if (severity === "warn") {
            return "text-amber-700 dark:text-[#F59E0B]";
          }
          if (severity === "info") {
            return "text-emerald-700 dark:text-[#10B981]";
          }
          return "text-slate-700 dark:text-slate-300";
        },

        /**
         * Invoke a single-service action with Attach Mode and inline confirmation guards.
         * @param {object} svc
         * @param {string} action
         */
        async serviceAction(svc, action) {
          if (!svc || !this.activeProjectSlug) {
            return;
          }
          if (
            this.isLifecycleDisabled(svc) &&
            (action === "start" || action === "stop" || action === "restart" || action === "sigkill")
          ) {
            this.showToast(
              "Disabled in Attach Mode — manage the external host process directly.",
              "amber"
            );
            return;
          }

          if (action === "sigkill") {
            this.sigkillPrompt = {
              serviceId: svc.id,
              serviceName: svc.name,
            };
            return;
          }

          if (action === "reset") {
            this.resetDbPrompt = {
              serviceId: svc.id,
              serviceName: svc.name,
            };
            return;
          }

          await this._executeServiceAction(svc.id, svc.name, action);
        },

        /**
         * Confirm inline SIGKILL crash-recovery modal.
         */
        async confirmSigkill() {
          if (!this.sigkillPrompt) {
            return;
          }
          const prompt = this.sigkillPrompt;
          this.sigkillPrompt = null;
          await this._executeServiceAction(prompt.serviceId, prompt.serviceName, "sigkill");
        },

        /**
         * Cancel inline SIGKILL confirmation modal.
         */
        cancelSigkill() {
          this.sigkillPrompt = null;
        },

        /**
         * Confirm inline Database Reset confirmation modal.
         */
        async confirmDbReset() {
          if (!this.resetDbPrompt) {
            return;
          }
          const prompt = this.resetDbPrompt;
          this.resetDbPrompt = null;
          await this._executeServiceAction(prompt.serviceId, prompt.serviceName, "reset");
        },

        /**
         * Cancel inline Database Reset confirmation modal.
         */
        cancelDbReset() {
          this.resetDbPrompt = null;
        },

        /**
         * Run the confirmed service action via apiClient and sync service rows + logs.
         * @param {string} serviceId
         * @param {string} serviceName
         * @param {string} action
         */
        async _executeServiceAction(serviceId, serviceName, action) {
          try {
            const res = await window.LocalProdApi.serviceAction(
              this.activeProjectSlug,
              serviceId,
              action
            );
            if (res.services) {
              this.servicesByProject[this.activeProjectSlug] = res.services;
            }
            if (res.logs) {
              if (!this.logsByProject[this.activeProjectSlug]) {
                this.logsByProject[this.activeProjectSlug] = {};
              }
              this.logsByProject[this.activeProjectSlug][serviceId] = res.logs;
            }
            if (action === "snapshot") {
              const stamp = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
              this.dbSnapshotMetaByProject[this.activeProjectSlug] = "Saved " + stamp + " (pg_dump -Fc)";
              this.showToast("Snapshot created for " + serviceName + " (pg_dump -Fc).", "emerald");
            } else if (action === "restore") {
              this.showToast("Snapshot restored cleanly via pg_restore --clean --if-exists.", "emerald");
            } else if (action === "reset") {
              this.showToast("Database wiped and reset for " + this.activeProjectSlug + ".", "amber");
            } else if (action === "sigkill") {
              this.showToast("Sent SIGKILL to " + serviceName + " (exit 137 crash test).", "rose");
            } else if (action === "reload") {
              this.showToast("Caddyfile reloaded without dropping local CA TLS certs.", "cyan");
            } else if (action === "start") {
              this.showToast("Started " + serviceName + ".", "emerald");
            } else if (action === "stop") {
              this.showToast("Stopped " + serviceName + ".", "amber");
            } else if (action === "restart") {
              this.showToast("Restarted " + serviceName + " cleanly (SIGTERM).", "cyan");
            }
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Refresh DB-side Postgres pg_stat_statements slow-query & N+1 summary.
         * @param {boolean} [scrollToCard=false]
         */
        async refreshPgStats(scrollToCard) {
          if (!this.activeProjectSlug) {
            return;
          }
          this.pgStatsLoading = true;
          this.pgStatsError = "";
          try {
            const res = await window.LocalProdApi.getPgStats(this.activeProjectSlug);
            this.pgStats = (res && res.pg_stats) || null;
            if (scrollToCard) {
              this.$nextTick(() => {
                const el = document.getElementById("pg-stats-card");
                if (el && typeof el.scrollIntoView === "function") {
                  el.scrollIntoView({ behavior: "smooth", block: "nearest" });
                }
              });
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            this.pgStatsError = msg;
            this.showToast(msg, "rose");
          } finally {
            this.pgStatsLoading = false;
          }
        },

        /**
         * Reset Postgres pg_stat_statements counters and clear displayed rows.
         */
        async resetPgStats() {
          if (!this.activeProjectSlug) {
            return;
          }
          this.pgStatsLoading = true;
          this.pgStatsError = "";
          try {
            const res = await window.LocalProdApi.resetPgStats(this.activeProjectSlug);
            this.pgStats = (res && res.pg_stats) || {
              extension_enabled: true,
              slow_query_count: 0,
              n_plus_one_count: 0,
              queries: [],
              collected_at: "",
            };
            this.showToast("Postgres pg_stat_statements counters reset.", "emerald");
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            this.pgStatsError = msg;
            this.showToast(msg, "rose");
          } finally {
            this.pgStatsLoading = false;
          }
        },

        /**
         * Update Toxiproxy network throttling mode (off / 4g / 3g) on Proxy & SSL.
         * @param {object} svc
         * @param {string} mode
         */
        async setThrottling(svc, mode) {
          if (!this.activeProjectSlug) {
            return;
          }
          try {
            const res = await window.LocalProdApi.setProxyThrottling(this.activeProjectSlug, mode);
            if (res.services) {
              this.servicesByProject[this.activeProjectSlug] = res.services;
            }
            if (res.logs) {
              if (!this.logsByProject[this.activeProjectSlug]) {
                this.logsByProject[this.activeProjectSlug] = {};
              }
              this.logsByProject[this.activeProjectSlug][svc.id] = res.logs;
            }
            if (this.activeProject) {
              this.activeProject.throttling_mode = res.throttling_mode;
            }
            if (typeof res.caddyfile === "string" && res.caddyfile) {
              this.caddyfilePreview[this.activeProjectSlug] = res.caddyfile;
            }
            this.showToast(
              "Network throttling set to " + String(res.throttling_mode).toUpperCase() + " (Toxiproxy).",
              res.throttling_mode === "off" ? "emerald" : "amber"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Toggle opt-in LAN Access on Proxy & SSL (127.0.0.1 loopback vs 0.0.0.0 + sslip.io).
         * @param {object} svc
         */
        async toggleLanAccess(svc) {
          if (!svc || !this.activeProjectSlug) {
            return;
          }
          const nextState = !svc.lan_access;
          try {
            const res = await window.LocalProdApi.setProxyLanAccess(
              this.activeProjectSlug,
              nextState
            );
            if (res.services) {
              this.servicesByProject[this.activeProjectSlug] = res.services;
            }
            if (res.logs) {
              if (!this.logsByProject[this.activeProjectSlug]) {
                this.logsByProject[this.activeProjectSlug] = {};
              }
              this.logsByProject[this.activeProjectSlug][svc.id] = res.logs;
            }
            if (this.activeProject) {
              this.activeProject.lan_access = res.lan_access;
            }
            if (typeof res.lan_ip === "string" && res.lan_ip) {
              this.smokeLanIp = res.lan_ip;
            }
            if (typeof res.qr_svg === "string" && res.qr_svg) {
              this.liveQrSvg = res.qr_svg;
            }
            if (typeof res.caddyfile === "string" && res.caddyfile) {
              this.caddyfilePreview[this.activeProjectSlug] = res.caddyfile;
            }
            this.showToast(
              res.lan_access
                ? "LAN Access enabled: binds 0.0.0.0:80/443 (+ sslip.io). Disable on public Wi-Fi."
                : "LAN Access disabled: safe 127.0.0.1:80/443 loopback bind restored.",
              res.lan_access ? "amber" : "emerald"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Toggle dynamic Mailpit SMTP Chaos mode without restarting the container.
         * @param {object} svc
         */
        async toggleMailpitChaos(svc) {
          if (!svc || !this.activeProjectSlug) {
            return;
          }
          const nextState = !this.activeMailpitChaos;
          try {
            const res = await window.LocalProdApi.toggleMailpitChaos(
              this.activeProjectSlug,
              nextState
            );
            this.mailpitChaosByProject[this.activeProjectSlug] = Boolean(res.chaos_enabled);
            if (res.logs) {
              if (!this.logsByProject[this.activeProjectSlug]) {
                this.logsByProject[this.activeProjectSlug] = {};
              }
              this.logsByProject[this.activeProjectSlug][svc.id] = res.logs;
            }
            this.showToast(
              res.chaos_enabled
                ? "Mailpit Chaos Mode ON (dynamic PUT /api/v1/chaos, no restart)."
                : "Mailpit Chaos Mode OFF (normal SMTP capture restored).",
              res.chaos_enabled ? "amber" : "emerald"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Safe offline-friendly handler for Open Site on Proxy & SSL.
         */
        openSite() {
          const domain = this.activeProject ? this.activeProject.domain : "localhost";
          this.showToast(
            "Site endpoint: " + domain + " (TLS via localprod_caddy_pki; offline mock preview).",
            "cyan"
          );
        },

        /**
         * Safe offline-friendly handler for Open Inbox on Mailpit.
         * @param {object} svc
         */
        openInbox(svc) {
          const port = svc && svc.port ? svc.port : 8025;
          this.showToast(
            "Mailpit inbox endpoint: 127.0.0.1:" + port + " (offline mock preview).",
            "cyan"
          );
        },

        /**
         * Open the active Celery/RQ task inspector for the background worker.
         * @param {object} svc
         */
        async openWorkerInspect(svc) {
          if (!this.mockMode && this.activeProjectSlug) {
            try {
              const res = await window.LocalProdApi.inspectWorkerActive(this.activeProjectSlug);
              const rawTasks = Array.isArray(res && res.active_tasks) ? res.active_tasks : [];
              this.workerInspectDrawer = {
                serviceName: svc ? svc.name : "Background Worker",
                queue: (res && res.kind ? res.kind : "worker") + " (live inspect)",
                tasks: rawTasks.map((t, idx) => ({
                  id: String(t.id || ("task-" + idx)),
                  name: String(t.name || t.func_name || "unknown"),
                  state: String(t.state || "active"),
                  runtime: t.runtime ? String(t.runtime) : (t.time_start ? "running" : "—"),
                })),
              };
              return;
            } catch (err) {
              this.showToast(err instanceof Error ? err.message : String(err), "rose");
              return;
            }
          }
          this.workerInspectDrawer = {
            serviceName: svc ? svc.name : "Background Worker",
            queue: "celery (redis db=0)",
            tasks: [
              {
                id: "tsk-84a2f1",
                name: "wagtail.images.generate_rendition",
                state: "active",
                runtime: "1.42s",
              },
              {
                id: "tsk-91c7d4",
                name: "blog.notifications.send_digest",
                state: "reserved",
                runtime: "0.00s",
              },
              {
                id: "tsk-30e5b8",
                name: "search.index.refresh_page",
                state: svc && svc.oom_killed ? "failed (exit 137)" : "scheduled",
                runtime: svc && svc.oom_killed ? "4.88s" : "0.00s",
              },
            ],
          };
        },

        /**
         * Close the worker active task inspector modal.
         */
        closeWorkerInspect() {
          this.workerInspectDrawer = null;
        },

        /**
         * Stop any active live SSE log stream cleanly.
         */
        _stopLogStream() {
          if (this._logStreamHandle && typeof this._logStreamHandle.close === "function") {
            this._logStreamHandle.close();
          }
          this._logStreamHandle = null;
        },

        /**
         * Connect snapshot + SSE log streaming for the open Logs drawer in live mode.
         * @param {string} serviceId
         */
        async _connectLiveLogStream(serviceId) {
          this._stopLogStream();
          if (this.mockMode || !this.activeProjectSlug || !serviceId) {
            return;
          }
          const slug = this.activeProjectSlug;
          try {
            const snap = await window.LocalProdApi.getServiceLogs(slug, serviceId, 200);
            if (!this.logsByProject[slug]) {
              this.logsByProject[slug] = {};
            }
            this.logsByProject[slug][serviceId] = Array.isArray(snap.lines) ? snap.lines : [];
          } catch (_err) {
            // Keep existing buffer if snapshot probe fails while stack is stopped.
          }
          if (!this.logsDrawer.open || this.logsDrawer.serviceId !== serviceId) {
            return;
          }
          this._logStreamHandle = window.LocalProdApi.streamServiceLogs(
            slug,
            serviceId,
            (line) => {
              if (!this.logsByProject[slug]) {
                this.logsByProject[slug] = {};
              }
              if (!Array.isArray(this.logsByProject[slug][serviceId])) {
                this.logsByProject[slug][serviceId] = [];
              }
              const buf = this.logsByProject[slug][serviceId];
              buf.push(line);
              if (buf.length > 500) {
                buf.shift();
              }
            },
            { tail: 25 }
          );
        },

        /**
         * Open the right-hand slide-over Logs drawer for a service row.
         * @param {object} svc
         * @param {{deferStream?: boolean}} [options]
         */
        openLogs(svc, options) {
          if (!svc) {
            return;
          }
          const opts = options || {};
          this.logsCopied = false;
          this.logsHighlightTimestamp = "";
          this.logsDrawer = {
            open: true,
            serviceId: svc.id,
            serviceName: svc.name,
          };
          if (!this.mockMode && !opts.deferStream) {
            this._connectLiveLogStream(svc.id);
          }
        },

        /**
         * Jump from a Sample Failure Inspector row into correlated service logs.
         * @param {object} fail
         * @param {string} targetRole
         */
        async jumpToFailureLogs(fail, targetRole) {
          const target =
            this.activeServices.find((item) => item.role === targetRole) ||
            this.activeServices.find((item) => item.id === targetRole) ||
            this.activeServices[0];
          if (!target) {
            return;
          }
          this.logsSeverityFilter = "all";
          this.logsRegexMode = false;
          this.openLogs(target, { deferStream: true });
          if (!this.mockMode) {
            await this._connectLiveLogStream(target.id);
          }

          const rawTs = fail && fail.timestamp ? String(fail.timestamp) : "";
          const isoMatch = rawTs.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})/);
          const timeMatch = rawTs.match(/(\d{2}:\d{2}:\d{2})/);
          const isoSecond = isoMatch ? isoMatch[1] : "";
          const hhmmss = timeMatch ? timeMatch[1] : "";
          const hhmm = hhmmss ? hhmmss.slice(0, 5) : "";
          const failPath = fail && fail.path ? String(fail.path) : "";
          const lines = this.activeLogLines;

          let targetToken = "";
          if (isoSecond && lines.some((line) => String(line).includes(isoSecond))) {
            targetToken = isoSecond;
          } else if (hhmmss && lines.some((line) => String(line).includes(hhmmss))) {
            targetToken = hhmmss;
          } else if (hhmm && lines.some((line) => String(line).includes(hhmm))) {
            targetToken = hhmm;
          } else if (failPath && lines.some((line) => String(line).includes(failPath))) {
            targetToken = failPath;
          } else {
            targetToken = hhmmss || isoSecond || "";
          }

          this.logsQuery = targetToken;
          this.logsHighlightTimestamp = targetToken;

          this.$nextTick(() => {
            const el = document.querySelector('#drawer-logs [data-log-highlighted="true"]');
            if (el && typeof el.scrollIntoView === "function") {
              el.scrollIntoView({ behavior: "smooth", block: "center" });
            }
          });
        },

        /**
         * Toggle regex matching mode for the Logs drawer filter input.
         */
        toggleLogsRegex() {
          this.logsRegexMode = !this.logsRegexMode;
        },

        /**
         * Reset Logs drawer severity, query, regex, and highlight state.
         */
        resetLogsFilters() {
          this.logsSeverityFilter = "all";
          this.logsQuery = "";
          this.logsRegexMode = false;
          this.logsHighlightTimestamp = "";
        },

        /**
         * Switch active service inside the open Logs drawer.
         * @param {string} serviceId
         */
        switchLogsService(serviceId) {
          const target = this.activeServices.find((item) => item.id === serviceId);
          if (!target) {
            return;
          }
          this.logsCopied = false;
          this.logsHighlightTimestamp = "";
          this.logsDrawer = {
            open: true,
            serviceId: target.id,
            serviceName: target.name,
          };
          if (!this.mockMode) {
            this._connectLiveLogStream(target.id);
          }
        },

        /**
         * Clear in-memory log lines for the service currently viewed in the Logs drawer.
         */
        clearLogs() {
          if (!this.activeProjectSlug || !this.logsDrawer.serviceId) {
            return;
          }
          if (!this.logsByProject[this.activeProjectSlug]) {
            this.logsByProject[this.activeProjectSlug] = {};
          }
          this.logsByProject[this.activeProjectSlug][this.logsDrawer.serviceId] = [];
          this.logsHighlightTimestamp = "";
          this.showToast("Cleared displayed log buffer for " + this.logsDrawer.serviceName + ".", "cyan");
        },

        /**
         * Copy visible filtered Logs drawer contents to clipboard safely.
         */
        async copyLogs() {
          const visible = this.filteredLogLines;
          const text = visible.map((entry) => entry.text).join("\n");
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
              await navigator.clipboard.writeText(text);
            }
          } catch (_err) {
            // Clipboard may be blocked in headless Chromium; still confirm UI feedback.
          }
          this.logsCopied = true;
          this.showToast("Copied " + visible.length + " log line(s).", "emerald");
        },

        /**
         * Close the Logs slide-over drawer.
         */
        closeLogs() {
          this._stopLogStream();
          this.logsHighlightTimestamp = "";
          this.logsDrawer.open = false;
        },

        /**
         * Open the xterm.js Shell drawer and mount LocalProdTerminal after DOM flush.
         * @param {object} svc
         */
        openShell(svc) {
          const target = svc || this.activeServices.find((item) => item.role === "app") || this.activeServices[0];
          if (!target) {
            return;
          }
          this.shellDrawer = {
            open: true,
            serviceId: target.id,
            serviceName: target.name,
          };
          this.$nextTick(() => {
            this._mountTerminal();
          });
        },

        /**
         * Mount LocalProdTerminal inside the Shell drawer host element.
         * Uses mock PTY in ?mock=1 mode and an authenticated single-use WS ticket in live mode.
         */
        async _mountTerminal() {
          const hostEl = document.getElementById("lp-xterm-container");
          if (!hostEl || !window.LocalProdTerminal) {
            return;
          }
          const mountSeq = (this._shellMountSeq || 0) + 1;
          this._shellMountSeq = mountSeq;

          const slug = this.activeProjectSlug || "localprod";
          const serviceId = this.shellDrawer.serviceId || "app";

          if (this.mockMode) {
            window.LocalProdTerminal.mount(hostEl, slug, serviceId, {
              isDark: this.darkMode,
              mockMode: true,
            });
            return;
          }

          try {
            const issued = await window.LocalProdApi.requestWsTicket("shell");
            if (!this.shellDrawer.open || this._shellMountSeq !== mountSeq) {
              return;
            }
            const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
            const websocketUrl =
              wsProto +
              "//" +
              window.location.host +
              "/ws/shell/" +
              encodeURIComponent(slug) +
              "/" +
              encodeURIComponent(serviceId) +
              "?ticket=" +
              encodeURIComponent(issued.ticket);
            window.LocalProdTerminal.mount(hostEl, slug, serviceId, {
              isDark: this.darkMode,
              mockMode: false,
              websocketUrl: websocketUrl,
            });
          } catch (err) {
            if (!this.shellDrawer.open || this._shellMountSeq !== mountSeq) {
              return;
            }
            const errMsg = err instanceof Error ? err.message : String(err);
            window.LocalProdTerminal.mount(hostEl, slug, serviceId, {
              isDark: this.darkMode,
              mockMode: false,
              errorMessage: "Failed to authenticate container shell: " + errMsg,
            });
            this.showToast(errMsg, "rose");
          }
        },

        /**
         * Fit the mounted xterm.js terminal to the drawer viewport.
         */
        fitShell() {
          if (window.LocalProdTerminal && typeof window.LocalProdTerminal.fit === "function") {
            window.LocalProdTerminal.fit();
            this.showToast("Terminal resized to fit drawer viewport.", "cyan");
          }
        },

        /**
         * Re-mount the xterm.js terminal cleanly.
         */
        reconnectShell() {
          this._mountTerminal();
          this.showToast("Reconnected shell session for " + this.shellDrawer.serviceId + ".", "cyan");
        },

        /**
         * Close the Shell drawer and dispose active xterm.js instance.
         */
        closeShell() {
          this._shellMountSeq = (this._shellMountSeq || 0) + 1;
          this.shellDrawer.open = false;
          if (window.LocalProdTerminal && typeof window.LocalProdTerminal.dispose === "function") {
            window.LocalProdTerminal.dispose();
          }
        },

        /**
         * Open the strictly read-only View Generated Caddyfile modal.
         */
        async openCaddyfileModal() {
          this.caddyCopied = false;
          this.caddyfileModalOpen = true;
          const slug = this.activeProjectSlug;
          if (
            slug &&
            window.LocalProdApi &&
            typeof window.LocalProdApi.getCaddyfile === "function"
          ) {
            try {
              const res = await window.LocalProdApi.getCaddyfile(slug);
              if (res && typeof res.caddyfile === "string" && res.caddyfile) {
                this.caddyfilePreview[slug] = res.caddyfile;
              }
            } catch (_err) {
              // Preserve existing preview text if live endpoint is unreachable.
            }
          }
        },

        /**
         * Copy generated read-only Caddyfile preview text.
         */
        async copyCaddyfile() {
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
              await navigator.clipboard.writeText(this.activeCaddyfileText);
            }
          } catch (_err) {
            // Ignore clipboard errors in restricted contexts.
          }
          this.caddyCopied = true;
          this.showToast("Copied generated Caddyfile preview.", "emerald");
        },

        /**
         * Close the read-only Caddyfile modal.
         */
        closeCaddyfileModal() {
          this.caddyfileModalOpen = false;
        },

        /**
         * Close transient popovers, drawers, and modals on Escape.
         */
        handleEscape() {
          this.projectSwitcherOpen = false;
          this.switchPrompt = null;
          this.sigkillPrompt = null;
          this.resetDbPrompt = null;
          this.workerInspectDrawer = null;
          this.caddyfileModalOpen = false;
          this.redactionModalOpen = false;
          if (this.logsDrawer.open) {
            this.closeLogs();
          }
          if (this.shellDrawer.open) {
            this.closeShell();
          }
        },

        // ---- View 2: Smoke & Security Audit, OS Trust Helpers & LAN QR ----

        /**
         * Normalize raw smoke check category for badge display.
         * @param {string} category
         * @returns {string}
         */
        smokeCategoryLabel(category) {
          return normalizeSmokeCategory(category);
        },

        /**
         * Run expanded Stage 1 security audit and SIGTERM/SIGKILL shutdown probe.
         */
        async runSecurityAudit() {
          if (!this.activeProjectSlug) {
            return;
          }
          this.smokeAuditRunning = true;
          try {
            const res = await window.LocalProdApi.runSecurityAudit(this.activeProjectSlug);
            if (res.smoke_checks) {
              this.smokeChecks = res.smoke_checks;
            }
            if (res.shutdown_summary) {
              this.shutdownDrainSummary = res.shutdown_summary;
              this.shutdownDrainProbed = true;
            }
            if (this.mockMode) {
              this.activeTab = "smoke";
              this.showToast(
                "Security audit & SIGTERM/SIGKILL drain probe completed (mock).",
                "amber"
              );
              return;
            }

            let probeRan = false;
            if (!this.isAttachMode && this.stackRunning) {
              const probe = await window.LocalProdApi.runShutdownProbe(
                this.activeProjectSlug,
                { signal: "SIGTERM" }
              );
              probeRan = true;
              if (probe) {
                this.shutdownDrainProbed = true;
                this.shutdownDrainSummary = {
                  grace_period_s:
                    typeof probe.grace_period_s === "number"
                      ? probe.grace_period_s
                      : this.shutdownDrainSummary.grace_period_s,
                  sigterm: {
                    completed_inflight: Number(probe.completed_200 || 0),
                    dropped_requests: Number(probe.dropped_or_error || 0),
                    drain_ms: Math.round(Number(probe.duration_ms || 0)),
                    exit_code: 0,
                  },
                  sigkill: null,
                };
                const probeCheck = {
                  id: "shutdown-probe",
                  category: "Shutdown Probe",
                  title:
                    "SIGTERM graceful drain completes in-flight requests within " +
                    String(probe.grace_period_s || 10) +
                    "s",
                  status: probe.drained_cleanly ? "pass" : "warn",
                  detail: probe.summary || "",
                  duration_ms: Number(probe.duration_ms || 0),
                };
                const existingIdx = this.smokeChecks.findIndex(
                  (item) => item.id === "shutdown-probe"
                );
                if (existingIdx >= 0) {
                  this.smokeChecks.splice(existingIdx, 1, probeCheck);
                } else {
                  this.smokeChecks.push(probeCheck);
                }
              }
            }

            this.activeTab = "smoke";
            const summary = this.smokeSummary;
            const toastTone =
              summary.fail > 0 ? "rose" : summary.warn > 0 ? "amber" : "emerald";
            this.showToast(
              probeRan
                ? "Security audit & SIGTERM drain probe completed (" +
                    summary.pass +
                    " pass, " +
                    summary.warn +
                    " warn, " +
                    summary.fail +
                    " fail)."
                : "Security audit completed (" +
                    summary.pass +
                    " pass, " +
                    summary.warn +
                    " warn, " +
                    summary.fail +
                    " fail).",
              toastTone
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          } finally {
            this.smokeAuditRunning = false;
          }
        },

        /**
         * Expand and scroll to the OS Trust & Hosts Helpers card on View 2.
         */
        openOsTrustHelpers() {
          this.activeTab = "smoke";
          this.smokeTrustOpen = true;
          this.$nextTick(() => {
            const el = document.getElementById("os-trust-helpers-card");
            if (el && typeof el.scrollIntoView === "function") {
              el.scrollIntoView({ behavior: "smooth", block: "nearest" });
            }
          });
        },

        /**
         * Select an OS Trust & Hosts helper snippet tab.
         * @param {string} tabId
         */
        setTrustTab(tabId) {
          this.smokeTrustTab = tabId;
          this.smokeCopiedKey = "";
        },

        /**
         * Copy an OS trust, curl, or framework snippet to clipboard with offline-safe fallback.
         * @param {string} text
         * @param {string} key
         */
        async copyTrustSnippet(text, key) {
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
              await navigator.clipboard.writeText(String(text || ""));
            }
          } catch (_err) {
            // Clipboard API may be unavailable in headless contexts.
          }
          this.smokeCopiedKey = key || "snippet";
          this.showToast("Copied snippet to clipboard.", "emerald");
        },

        /**
         * Toggle LAN Access from the View 2 Mobile / LAN QR card via the proxy service.
         */
        async toggleSmokeLanAccess() {
          const proxy = this.activeProxyService;
          if (!proxy) {
            this.showToast("No Proxy & SSL service available for this project.", "amber");
            return;
          }
          await this.toggleLanAccess(proxy);
        },

        /**
         * Refresh live SSL OS trust helpers, Linux Attach loopback probe, and segno QR SVG.
         * @param {string} slug
         */
        async refreshSslState(slug) {
          if (this.mockMode || !slug || !window.LocalProdApi) {
            return;
          }
          try {
            const results = await Promise.all([
              window.LocalProdApi.getSslHelpers(slug),
              window.LocalProdApi.getLanQr(slug),
            ]);
            const helperRes = results[0];
            const qrRes = results[1];
            if (helperRes && helperRes.helpers) {
              this.liveSslHelpers = helperRes.helpers;
              this.liveAttachLoopback = helperRes.attach_loopback || null;
              if (typeof helperRes.lan_ip === "string" && helperRes.lan_ip) {
                this.smokeLanIp = helperRes.lan_ip;
              }
            }
            if (qrRes) {
              if (typeof qrRes.lan_ip === "string" && qrRes.lan_ip) {
                this.smokeLanIp = qrRes.lan_ip;
              }
              if (typeof qrRes.qr_svg === "string" && qrRes.qr_svg) {
                this.liveQrSvg = qrRes.qr_svg;
              }
            }
          } catch (_err) {
            // Keep offline defaults if SSL endpoints are unavailable.
          }
        },

        /**
         * Trigger local CA root.crt download (live Caddy PKI export or offline mock stub).
         */
        downloadMockRootCert() {
          if (
            !this.mockMode &&
            this.activeProjectSlug &&
            window.LocalProdApi &&
            typeof window.LocalProdApi.getRootCaUrl === "function"
          ) {
            const anchor = document.createElement("a");
            anchor.href = window.LocalProdApi.getRootCaUrl(this.activeProjectSlug);
            anchor.download = "localprod-root.crt";
            document.body.appendChild(anchor);
            anchor.click();
            document.body.removeChild(anchor);
            this.showToast("Downloading localprod-root.crt from Caddy PKI...", "cyan");
            return;
          }
          const stub =
            "# LocalProd Offline Preview — Root CA Placeholder\n" +
            "# In live Docker mode, this route extracts root.crt from\n" +
            "# the shared global named volume: localprod_caddy_pki.\n" +
            "# Project domain: " + (this.activeProject ? this.activeProject.domain : "app.internal") + "\n";
          try {
            const blob = new Blob([stub], { type: "text/plain;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            const anchor = document.createElement("a");
            anchor.href = url;
            anchor.download = "localprod-root.crt";
            document.body.appendChild(anchor);
            anchor.click();
            document.body.removeChild(anchor);
            URL.revokeObjectURL(url);
          } catch (_err) {
            // Ignore download errors in restricted environments.
          }
          this.showToast(
            "Prepared localprod-root.crt preview stub (offline mock mode).",
            "cyan"
          );
        },

        // ---- View 3: Flow Recorder, .har Import, Step Builder & Secret-Scrubbing Modal ----

        /**
         * Select a flow by ID in the Flow Recorder view.
         * @param {string} flowId
         */
        selectFlow(flowId) {
          this.selectedFlowId = flowId;
          this.resetStepForm();
        },

        /**
         * Reset the Add/Edit Step builder form cleanly.
         */
        resetStepForm() {
          this.editingStepId = null;
          this.stepFormError = "";
          this.stepForm = {
            method: "GET",
            path: "",
            status_expected: 200,
            body_contains: "",
            wait_after_ms: 500,
            upload_fixture: "",
            csrf_templated: false,
          };
        },

        /**
         * Populate the step builder form to edit an existing step in the active flow.
         * @param {object} step
         */
        editFlowStep(step) {
          if (!step) {
            return;
          }
          this.editingStepId = step.id;
          this.stepFormError = "";
          this.stepForm = {
            method: step.method || "GET",
            path: step.path || "/",
            status_expected: Number(step.status_expected || 200),
            body_contains: step.body_contains || "",
            wait_after_ms: Number(step.wait_after_ms || 0),
            upload_fixture: step.upload_fixture || "",
            csrf_templated: Boolean(step.csrf_templated),
          };
        },

        /**
         * Validate and add or update a step inside the active flow.
         */
        addOrUpdateStep() {
          const flow = this.activeFlow;
          if (!flow) {
            this.stepFormError = "Select or import a flow first.";
            return;
          }
          const rawPath = String(this.stepForm.path || "").trim();
          if (!rawPath || !rawPath.startsWith("/")) {
            this.stepFormError = "Request path must start with '/' (e.g. /checkout/ or /api/orders).";
            return;
          }
          const statusExpected = Number.parseInt(String(this.stepForm.status_expected), 10);
          if (!Number.isFinite(statusExpected) || statusExpected < 100 || statusExpected > 599) {
            this.stepFormError = "Expected status must be between 100 and 599.";
            return;
          }
          const waitMs = Math.max(0, Number.parseInt(String(this.stepForm.wait_after_ms || 0), 10) || 0);
          const bodyContains = String(this.stepForm.body_contains || "").trim() || null;
          const uploadFixture = String(this.stepForm.upload_fixture || "").trim() || null;
          const csrfTemplated = Boolean(this.stepForm.csrf_templated);

          if (this.editingStepId) {
            const idx = flow.steps.findIndex((item) => item.id === this.editingStepId);
            if (idx >= 0) {
              flow.steps[idx] = {
                id: this.editingStepId,
                method: this.stepForm.method || "GET",
                path: rawPath,
                status_expected: statusExpected,
                body_contains: bodyContains,
                wait_after_ms: waitMs,
                upload_fixture: uploadFixture,
                csrf_templated: csrfTemplated,
              };
            }
            this.showToast("Updated step " + this.stepForm.method + " " + rawPath + ".", "cyan");
          } else {
            const newId = "step-" + Date.now() + "-" + (flow.steps.length + 1);
            flow.steps.push({
              id: newId,
              method: this.stepForm.method || "GET",
              path: rawPath,
              status_expected: statusExpected,
              body_contains: bodyContains,
              wait_after_ms: waitMs,
              upload_fixture: uploadFixture,
              csrf_templated: csrfTemplated,
            });
            this.showToast("Added step " + this.stepForm.method + " " + rawPath + ".", "emerald");
          }
          this.resetStepForm();
        },

        /**
         * Move a flow step up (-1) or down (+1).
         * @param {string} stepId
         * @param {number} direction
         */
        moveFlowStep(stepId, direction) {
          const flow = this.activeFlow;
          if (!flow) {
            return;
          }
          const idx = flow.steps.findIndex((item) => item.id === stepId);
          const targetIdx = idx + direction;
          if (idx < 0 || targetIdx < 0 || targetIdx >= flow.steps.length) {
            return;
          }
          const copy = flow.steps.slice();
          const moved = copy.splice(idx, 1)[0];
          copy.splice(targetIdx, 0, moved);
          flow.steps = copy;
        },

        /**
         * Delete a step from the active flow.
         * @param {string} stepId
         */
        deleteFlowStep(stepId) {
          const flow = this.activeFlow;
          if (!flow) {
            return;
          }
          flow.steps = flow.steps.filter((item) => item.id !== stepId);
          if (this.editingStepId === stepId) {
            this.resetStepForm();
          }
          this.showToast("Removed step from flow '" + flow.name + "'.", "amber");
        },

        /**
         * Attach a synthetic upload fixture (2MB JPEG, 5MB PDF, 50MB oversized) to the step form.
         * @param {string} fixtureId
         */
        attachSyntheticUpload(fixtureId) {
          this.stepForm.upload_fixture = fixtureId;
          if (this.stepForm.method === "GET") {
            this.stepForm.method = "POST";
          }
          if (!this.stepForm.path) {
            this.stepForm.path = "/upload/";
          }
          if (String(fixtureId).includes("50MB")) {
            this.stepForm.status_expected = 413;
          }
          this.showToast(
            "Attached synthetic payload: " + fixtureId +
              (String(fixtureId).includes("50MB")
                ? " (expects 413 from Caddy request_body { max_size ... })."
                : "."),
            String(fixtureId).includes("50MB") ? "amber" : "cyan"
          );
        },

        /**
         * Persist the active flow via apiClient with mock/404 fallback.
         */
        async saveActiveFlow() {
          const flow = this.activeFlow;
          if (!flow || !this.activeProjectSlug) {
            return;
          }
          try {
            const res = await window.LocalProdApi.saveFlow(this.activeProjectSlug, flow);
            if (res.flows) {
              this.flows = res.flows;
            }
            this.showToast(
              "Saved flow '" + flow.name + "' (" + flow.steps.length + " scrubbed steps).",
              "emerald"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Scrub a parsed HAR JSON object strictly in memory before any flow touches state or disk.
         * @param {object} harData
         * @param {string} label
         * @returns {{flow: object, review: object}}
         */
        _scrubHarObject(harData, label) {
          const entries = (harData && harData.log && Array.isArray(harData.log.entries))
            ? harData.log.entries
            : [];
          if (entries.length === 0) {
            throw new Error("Invalid .har file: log.entries[] is empty or missing.");
          }

          const counts = {
            authorization: 0,
            cookies: 0,
            csrf_tokens: 0,
            passwords: 0,
            env_secrets: 0,
          };
          const examples = [];
          const steps = [];
          const envSecretKeys = (this.activeProject && Array.isArray(this.activeProject.env_vars))
            ? this.activeProject.env_vars.filter((ev) => ev.is_secret).map((ev) => ev.key)
            : [];

          entries.forEach((entry, idx) => {
            const req = (entry && entry.request) || {};
            const res = (entry && entry.response) || {};
            const rawUrl = String(req.url || "/");
            let parsedPath = "/";
            try {
              const u = new URL(rawUrl, HTTP_PROTO + "localhost");
              parsedPath = (u.pathname || "/") + (u.search || "");
            } catch (_urlErr) {
              parsedPath = rawPathFallback(rawUrl);
            }

            // Skip static asset noise during flow import
            if (STATIC_EXT_REGEX.test(parsedPath)) {
              return;
            }

            let csrfTemplated = false;

            const scrubHeaders = (headers, direction) => {
              (Array.isArray(headers) ? headers : []).forEach((hdr) => {
                const name = String((hdr && hdr.name) || "");
                const lower = name.toLowerCase();
                if (lower === "authorization" || lower === "proxy-authorization") {
                  counts.authorization += 1;
                  if (examples.length < 6) {
                    examples.push({
                      field: direction + " header: " + name,
                      before: name + ": Bearer ••••••••",
                      after: name + ": [REDACTED]",
                    });
                  }
                } else if (lower === "cookie" || lower === "set-cookie") {
                  counts.cookies += 1;
                  if (examples.length < 6) {
                    examples.push({
                      field: direction + " header: " + name,
                      before: name + ": sessionid=••••••••",
                      after: name + ": [REDACTED]",
                    });
                  }
                } else if (lower.includes("csrf")) {
                  counts.csrf_tokens += 1;
                  csrfTemplated = true;
                  if (examples.length < 6) {
                    examples.push({
                      field: direction + " header: " + name,
                      before: name + ": <captured-token>",
                      after: name + ": {{csrf_token}}",
                    });
                  }
                } else if (lower === "x-api-key" || envSecretKeys.some((k) => lower.includes(k.toLowerCase()))) {
                  counts.env_secrets += 1;
                  if (examples.length < 6) {
                    examples.push({
                      field: direction + " header: " + name,
                      before: name + ": <env-secret>",
                      after: name + ": [REDACTED]",
                    });
                  }
                }
              });
            };

            scrubHeaders(req.headers, "Request");
            scrubHeaders(res.headers, "Response");

            const postData = req.postData || null;
            if (postData && Array.isArray(postData.params)) {
              postData.params.forEach((param) => {
                const pname = String((param && param.name) || "");
                if (CSRF_FIELD_REGEX.test(pname)) {
                  counts.csrf_tokens += 1;
                  csrfTemplated = true;
                  if (examples.length < 6) {
                    examples.push({
                      field: "Form field: " + pname,
                      before: pname + "=<captured-token>",
                      after: pname + "={{csrf_token}}",
                    });
                  }
                } else if (SENSITIVE_FIELD_REGEX.test(pname)) {
                  counts.passwords += 1;
                  if (examples.length < 6) {
                    examples.push({
                      field: "Form field: " + pname,
                      before: pname + "=••••••••",
                      after: pname + "=[REDACTED]",
                    });
                  }
                }
              });
            } else if (postData && typeof postData.text === "string" && postData.text.trim()) {
              try {
                const jsonBody = JSON.parse(postData.text);
                if (jsonBody && typeof jsonBody === "object") {
                  Object.keys(jsonBody).forEach((key) => {
                    if (CSRF_FIELD_REGEX.test(key)) {
                      counts.csrf_tokens += 1;
                      csrfTemplated = true;
                      if (examples.length < 6) {
                        examples.push({
                          field: "JSON field: " + key,
                          before: "\"" + key + "\": \"<captured-token>\"",
                          after: "\"" + key + "\": \"{{csrf_token}}\"",
                        });
                      }
                    } else if (SENSITIVE_FIELD_REGEX.test(key)) {
                      if (key.toLowerCase().includes("secret") || key.toLowerCase().includes("api")) {
                        counts.env_secrets += 1;
                      } else {
                        counts.passwords += 1;
                      }
                      if (examples.length < 6) {
                        examples.push({
                          field: "JSON field: " + key,
                          before: "\"" + key + "\": \"••••••••\"",
                          after: "\"" + key + "\": \"[REDACTED]\"",
                        });
                      }
                    }
                  });
                }
              } catch (_jsonErr) {
                if (SENSITIVE_FIELD_REGEX.test(postData.text)) {
                  counts.passwords += 1;
                }
              }
            }

            const method = String(req.method || "GET").toUpperCase();
            const safeMethod = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(method)
              ? method
              : "GET";
            const status = Number(res.status || 200);
            const safeStatus = status >= 100 && status <= 599 ? status : 200;
            const bodySample = res.content && typeof res.content.text === "string"
              ? res.content.text.trim().slice(0, 32)
              : "";

            steps.push({
              id: "har-step-" + Date.now() + "-" + (idx + 1),
              method: safeMethod,
              path: parsedPath,
              status_expected: safeStatus,
              body_contains: bodySample || null,
              wait_after_ms: Math.max(0, Math.round(Number(entry.time || 250))),
              upload_fixture: parsedPath.includes("upload") ? "2MB JPEG synthetic" : null,
              csrf_templated: csrfTemplated,
            });
          });

          if (steps.length === 0) {
            throw new Error("All entries in this .har were filtered out as static noise.");
          }

          const flowName = label || "Imported HAR Flow";
          const flow = {
            id: "flow-har-" + Date.now(),
            name: flowName,
            source: "har",
            steps: steps,
            redaction_summary: {
              authorization: counts.authorization,
              cookies: counts.cookies,
              csrf_tokens: counts.csrf_tokens,
              passwords: counts.passwords,
              env_secrets: counts.env_secrets,
            },
          };
          const review = {
            flowName: flowName,
            source: "har",
            counts: counts,
            examples: examples,
          };
          return { flow: flow, review: review };

          function rawPathFallback(val) {
            return val.startsWith("/") ? val : "/" + val;
          }
        },

        /**
         * Ingest a parsed .har object, scrub secrets in memory, register flow, and open review modal.
         * @param {object} harData
         * @param {string} name
         */
        async _ingestHarObject(harData, name) {
          this.harImportError = "";
          try {
            const result = this._scrubHarObject(harData, name);
            const res = await window.LocalProdApi.importHarPreview(
              this.activeProjectSlug || "wagtail-blog",
              result.flow
            );
            if (res.flows) {
              this.flows = res.flows;
            } else {
              this.flows.unshift(result.flow);
            }
            this.selectedFlowId = result.flow.id;
            this.redactionReview = result.review;
            this.redactionModalOpen = true;
            this.showToast(
              "Imported " + result.flow.steps.length + " scrubbed step(s) from .har — review redactions.",
              "emerald"
            );
          } catch (err) {
            this.harImportError = err instanceof Error ? err.message : String(err);
            this.showToast(this.harImportError, "rose");
          }
        },

        /**
         * Handle drag-and-drop onto the .har dropzone.
         * @param {DragEvent} event
         */
        async handleHarDrop(event) {
          this.harDragOver = false;
          const file = event && event.dataTransfer && event.dataTransfer.files
            ? event.dataTransfer.files[0]
            : null;
          if (!file) {
            return;
          }
          await this._readAndImportHarFile(file);
        },

        /**
         * Handle file selection via the hidden/styled .har file input.
         * @param {Event} event
         */
        async handleHarFileInput(event) {
          const input = event && event.target ? event.target : null;
          const file = input && input.files ? input.files[0] : null;
          if (!file) {
            return;
          }
          await this._readAndImportHarFile(file);
          if (input) {
            input.value = "";
          }
        },

        /**
         * Read a local .har/.json File entirely in memory and invoke the scrubber.
         * @param {File} file
         */
        async _readAndImportHarFile(file) {
          try {
            const rawText = await file.text();
            const parsed = JSON.parse(rawText);
            const cleanName = String(file.name || "imported.har").replace(/\.(har|json)$/i, "");
            await this._ingestHarObject(parsed, cleanName + " (.har)");
          } catch (err) {
            this.harImportError = "Could not parse .har JSON: " + (err instanceof Error ? err.message : String(err));
            this.showToast(this.harImportError, "rose");
          }
        },

        /**
         * Load the built-in offline sample .har file in 1 click to demo scrubbing and modal review.
         */
        async loadSampleHar() {
          const domain = this.activeProject ? this.activeProject.domain : "blog.internal";
          await this._ingestHarObject(buildSampleHarObject(domain), "Sample Login + Upload (.har)");
        },

        /**
         * Open the Secret-Scrubbing Review Modal for the active flow (or provided review payload).
         * @param {object} [overrideReview]
         */
        openRedactionReview(overrideReview) {
          if (overrideReview) {
            this.redactionReview = overrideReview;
            this.redactionModalOpen = true;
            return;
          }
          const flow = this.activeFlow;
          const summary = (flow && flow.redaction_summary) || {};
          this.redactionReview = {
            flowName: flow ? flow.name : "Active Flow",
            source: flow ? flow.source : "recorded",
            counts: {
              authorization: Number(summary.authorization || 0),
              cookies: Number(summary.cookies || summary.cookie || 0),
              csrf_tokens: Number(summary.csrf_tokens || summary.csrf_templated || 0),
              passwords: Number(summary.passwords || 0),
              env_secrets: Number(summary.env_secrets || summary.secret_values || 0),
            },
            examples: [
              {
                field: "Request header: Authorization",
                before: "Authorization: Bearer ••••••••",
                after: "Authorization: [REDACTED]",
              },
              {
                field: "Request header: Cookie",
                before: "Cookie: sessionid=••••••••",
                after: "Cookie: [REDACTED]",
              },
              {
                field: "Form field: csrfmiddlewaretoken",
                before: "csrfmiddlewaretoken=<captured-token>",
                after: "csrfmiddlewaretoken={{csrf_token}}",
              },
              {
                field: "Form field: password",
                before: "password=••••••••",
                after: "password=[REDACTED]",
              },
            ],
          };
          this.redactionModalOpen = true;
        },

        /**
         * Close the Secret-Scrubbing Review Modal.
         */
        closeRedactionModal() {
          this.redactionModalOpen = false;
        },

        // ---- View 8: Demo Apps Launcher ----

        /**
         * Launch a demo app preview via apiClient and switch project cleanly if registered.
         * @param {object} demo
         */
        async launchDemo(demo) {
          if (!demo || !demo.id) {
            return;
          }
          this.launchingDemoId = demo.id;
          try {
            const res = await window.LocalProdApi.launchDemoApp(demo.id);
            if (res && res.project && res.project.slug) {
              const existingIdx = this.projects.findIndex((p) => p.slug === res.project.slug);
              if (existingIdx >= 0) {
                this.projects.splice(existingIdx, 1, res.project);
              } else {
                this.projects.push(res.project);
              }
            }
            if (res && res.switched_slug && this.projects.some((p) => p.slug === res.switched_slug)) {
              await this.executeProjectSwitch(res.switched_slug, false, !this.mockMode);
              this.showToast(
                "Launched " + demo.name + " (" + demo.domain + " :" + demo.port + ").",
                "emerald"
              );
            } else {
              this.showToast(
                "Prepared " + demo.name + " preview (" + demo.domain + " :" + demo.port + ").",
                "cyan"
              );
            }
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          } finally {
            this.launchingDemoId = "";
          }
        },

        // ---- View 4: Load & Breakpoint, Chart.js & Sample Failure Inspector ----

        /**
         * Total planned virtual users across configured traffic mix personas.
         * @returns {number}
         */
        get totalPlannedVus() {
          if (!this.loadConfig || !Array.isArray(this.loadConfig.personas)) {
            return 0;
          }
          return this.loadConfig.personas.reduce(
            (sum, p) => sum + Math.max(0, Number(p.virtual_users || 0)),
            0
          );
        },

        /**
         * Mount Chart.js v4 latency and resource charts into View 4 canvases.
         */
        _mountLoadCharts() {
          if (this.activeTab !== "load" || !window.LocalProdCharts) {
            return;
          }
          const series = (this.loadSnapshot && this.loadSnapshot.series) || [];
          const latCanvas = document.getElementById("chart-load-latency");
          const resCanvas = document.getElementById("chart-load-resources");
          window.LocalProdCharts.showRpsOverlay = Boolean(this.loadShowRpsOverlay);
          if (latCanvas) {
            window.LocalProdCharts.mountLatencyChart(latCanvas, series, this.darkMode);
          }
          if (resCanvas) {
            window.LocalProdCharts.mountResourceChart(resCanvas, series, this.darkMode);
          }
        },

        /**
         * Toggle RPS dashed overlay curve on the Latency & Throughput chart.
         */
        toggleRpsOverlay() {
          this.loadShowRpsOverlay = !this.loadShowRpsOverlay;
          if (window.LocalProdCharts && typeof window.LocalProdCharts.setRpsOverlay === "function") {
            window.LocalProdCharts.setRpsOverlay(this.loadShowRpsOverlay);
          }
        },

        /**
         * Switch load test mode between Traffic Mix and Find My Limit Breakpoint.
         * @param {"mix"|"breakpoint"} mode
         */
        setLoadMode(mode) {
          if (!this.loadConfig) {
            return;
          }
          this.loadConfig.mode = mode === "breakpoint" ? "breakpoint" : "mix";
          this.showToast(
            this.loadConfig.mode === "breakpoint"
              ? "Mode set to \"Find My Limit\" Breakpoint step-up."
              : "Mode set to Traffic Mix persona replay.",
            "cyan"
          );
        },

        /**
         * Resolve human-readable flow name for a persona row.
         * @param {string} flowId
         * @returns {string}
         */
        flowNameById(flowId) {
          const found = (this.flows || []).find((f) => f.id === flowId);
          return found ? found.name : flowId || "—";
        },

        /**
         * Append a new virtual-user persona row to loadConfig.personas.
         */
        addPersona() {
          if (!this.loadConfig) {
            return;
          }
          if (!Array.isArray(this.loadConfig.personas)) {
            this.loadConfig.personas = [];
          }
          const name = String(this.personaDraft.name || "").trim();
          const flowId = this.personaDraft.flow_id || (this.flows[0] ? this.flows[0].id : "");
          if (!name) {
            this.showToast("Enter a persona name before adding.", "rose");
            return;
          }
          if (!flowId) {
            this.showToast("Select a recorded flow for the persona.", "rose");
            return;
          }
          const vus = Math.max(1, Math.min(5000, Number.parseInt(String(this.personaDraft.virtual_users || 10), 10) || 10));
          const think = Math.max(0, Number.parseFloat(String(this.personaDraft.think_time_s || 1.0)) || 0);
          this.loadConfig.personas.push({
            id: "persona-" + Date.now(),
            name: name,
            flow_id: flowId,
            virtual_users: vus,
            think_time_s: Math.round(think * 10) / 10,
          });
          this.personaDraft = {
            name: "",
            flow_id: flowId,
            virtual_users: 10,
            think_time_s: 1.0,
          };
          this.showToast("Added persona '" + name + "' (" + vus + " VUs).", "emerald");
        },

        /**
         * Remove a persona row by id from loadConfig.personas.
         * @param {string} personaId
         */
        removePersona(personaId) {
          if (!this.loadConfig || !Array.isArray(this.loadConfig.personas)) {
            return;
          }
          this.loadConfig.personas = this.loadConfig.personas.filter((p) => p.id !== personaId);
          this.showToast("Removed persona from traffic mix.", "amber");
        },

        /**
         * Stop and clear the live mock load ticker interval immediately.
         */
        _stopMockLoadTicker() {
          if (this._loadInterval !== null) {
            window.clearInterval(this._loadInterval);
            this._loadInterval = null;
          }
        },

        /**
         * Stop and clear the live backend load status polling interval.
         */
        _stopLiveLoadPoller() {
          if (this._liveLoadPoller !== null) {
            window.clearInterval(this._liveLoadPoller);
            this._liveLoadPoller = null;
          }
          this._liveLoadPollInFlight = false;
        },

        /**
         * Poll GET /api/projects/{slug}/load/status every 1000ms in live mode and sync Chart.js.
         */
        _startLiveLoadPoller() {
          this._stopLiveLoadPoller();
          const slug = this.activeProjectSlug;
          if (!slug || this.mockMode) {
            return;
          }

          const pollOnce = async () => {
            if (!this.isLoadRunning || this._liveLoadPollInFlight) {
              return;
            }
            this._liveLoadPollInFlight = true;
            try {
              const res = await window.LocalProdApi.getLoadStatus(slug);
              if (res && res.load_snapshot) {
                this.loadSnapshot = res.load_snapshot;
                if (this.activeTab === "load" && window.LocalProdCharts) {
                  const series = Array.isArray(this.loadSnapshot.series)
                    ? this.loadSnapshot.series
                    : [];
                  if (window.LocalProdCharts.latencyChart || window.LocalProdCharts.resourceChart) {
                    window.LocalProdCharts.update(series, this.darkMode);
                  } else {
                    this._mountLoadCharts();
                  }
                }
                const st = this.loadSnapshot.state;
                if (st === "completed" || st === "aborted") {
                  this._stopLiveLoadPoller();
                  this.isLoadRunning = false;
                  this.refreshHistory();
                  this.showToast(
                    st === "completed"
                      ? "Stage 2 Load Test completed."
                      : "Load test aborted.",
                    st === "completed" ? "emerald" : "rose"
                  );
                }
              }
            } catch (_err) {
              // Keep polling transiently unless user aborts.
            } finally {
              this._liveLoadPollInFlight = false;
            }
          };

          this._liveLoadPoller = window.setInterval(pollOnce, 1000);
        },

        /**
         * Drive live deterministic mock chart points and failure samples during ?mock=1 runs.
         */
        _startMockLoadTicker() {
          this._stopMockLoadTicker();
          this._loadTickCount = 0;

          if (!this.loadSnapshot) {
            return;
          }
          if (!Array.isArray(this.loadSnapshot.series)) {
            this.loadSnapshot.series = [];
          }
          if (!Array.isArray(this.loadSnapshot.failures)) {
            this.loadSnapshot.failures = [];
          }

          const pushTick = () => {
            if (!this.isLoadRunning || !this.loadSnapshot) {
              this._stopMockLoadTicker();
              return;
            }
            this._loadTickCount += 1;
            const n = this._loadTickCount;
            const planned = Math.max(10, this.totalPlannedVus || 45);
            const activeVus = this.loadConfig && this.loadConfig.mode === "breakpoint"
              ? planned + n * Math.max(1, Number(this.loadConfig.step_users || 10))
              : Math.min(planned, Math.round(planned * (0.55 + 0.08 * n)));
            const sec = 40 + n * 5;
            const label = "00:" + (sec < 10 ? "0" + sec : String(sec));
            const p50 = Math.round(44 + n * 3.5 + (n % 2 === 0 ? 4 : -2));
            const p95 = Math.round(280 + n * 38);
            const p99 = Math.round(p95 * 1.65);
            const rps = Math.round((118 + n * 9.5) * 10) / 10;
            const cpu = Math.round((28 + n * 2.1) * 10) / 10;
            const ram = Math.round(1340 + n * 48);
            const errRate = Math.round((1.1 + n * 0.25) * 10) / 10;

            this.loadSnapshot.series.push({
              t: label,
              p50: p50,
              p95: p95,
              p99: p99,
              rps: rps,
              cpu: cpu,
              ram: ram,
            });
            if (this.loadSnapshot.series.length > 14) {
              this.loadSnapshot.series.shift();
            }

            this.loadSnapshot.rps = rps;
            this.loadSnapshot.p50_ms = p50;
            this.loadSnapshot.p95_ms = p95;
            this.loadSnapshot.p99_ms = p99;
            this.loadSnapshot.error_rate_pct = errRate;
            this.loadSnapshot.active_vus = activeVus;
            this.loadSnapshot.cpu_pct = cpu;
            this.loadSnapshot.ram_mb = ram;
            this.loadSnapshot.worker_starvation =
              (p50 > 0 && p95 / p50 >= 5) || (errRate > 1.0 && cpu < 40 && ram < 1638);
            const ramCapMb =
              this.activeProject &&
              this.activeProject.resources &&
              this.activeProject.resources.memory_mb
                ? Number(this.activeProject.resources.memory_mb)
                : 2048;
            const rssSlope = Math.round((14.2 + n * 1.4) * 10) / 10;
            const rssR2 = Math.min(0.99, Math.round((0.86 + n * 0.01) * 100) / 100);
            const remainingMb = Math.max(0, ramCapMb - ram);
            const etaOomS =
              rssSlope > 0.01 ? Math.round((remainingMb / (rssSlope / 60)) * 10) / 10 : null;
            this.loadSnapshot.rss_slope_mb_per_min = rssSlope;
            this.loadSnapshot.rss_r_squared = rssR2;
            this.loadSnapshot.rss_eta_oom_s = etaOomS;
            this.loadSnapshot.memory_leak_suspected = n >= 2 && rssSlope >= 5.0 && rssR2 >= 0.7;

            // Append a redacted failure sample on ticks 1 and 4 so users can inspect immediately.
            if (n === 1 || n === 4) {
              const code = n === 1 ? 502 : 504;
              this.loadSnapshot.failures.unshift({
                id: "fail-live-" + Date.now() + "-" + n,
                timestamp: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
                method: n === 1 ? "GET" : "POST",
                path: n === 1 ? "/search/?query=parity" : "/admin/images/multiple/add/",
                status_code: code,
                latency_ms: n === 1 ? p99 + 112 : 10004.2,
                error: code === 502 ? "Bad Gateway" : "Gateway Timeout",
                redacted_snippet:
                  "worker queue saturated (Authorization: [REDACTED], Cookie: [REDACTED], X-CSRFToken: {{csrf_token}})",
              });
              if (this.loadSnapshot.failures.length > 12) {
                this.loadSnapshot.failures.pop();
              }
            }

            if (this.activeTab === "load" && window.LocalProdCharts) {
              window.LocalProdCharts.update(this.loadSnapshot.series, this.darkMode);
            }

            if (n >= 12) {
              this._stopMockLoadTicker();
              this.isLoadRunning = false;
              this.loadSnapshot.state = "completed";
              this.showToast("Mock load test completed (" + label + ").", "emerald");
            }
          };

          // Emit an immediate first tick so live charts and failure samples update right away.
          pushTick();
          this._loadInterval = window.setInterval(pushTick, 1200);
        },

        /**
         * Toggle expand/collapse on a Sample Failure Inspector item.
         * @param {string} failId
         */
        toggleFailureSample(failId) {
          this.expandedFailureId = this.expandedFailureId === failId ? null : failId;
        },

        /**
         * Semantic badge classes for HTTP failure status codes.
         * @param {number} code
         * @returns {string}
         */
        failureStatusBadgeClass(code) {
          const num = Number(code || 0);
          if (num === 504 || num === 413) {
            return "border-[#F59E0B]/50 bg-[#F59E0B]/15 text-amber-800 dark:text-[#F59E0B]";
          }
          if (num >= 500) {
            return "border-[#F43F5E]/50 bg-[#F43F5E]/15 text-rose-800 dark:text-[#F43F5E]";
          }
          return "border-slate-300 bg-slate-100 text-slate-700 dark:border-[#1E293B] dark:bg-[#0B0F17] dark:text-slate-300";
        },

        // ---- View 5: Spark-Style Profiler (Python / Go pprof / Node.js V8) ----

        /**
         * Trigger a Python, Go (`pprof`), or Node.js V8 profile capture.
         * @param {"py-spy"|"memray"|"pprof-cpu"|"pprof-heap"|"node-cpu"|"node-heap"} [overrideTool]
         */
        async captureProfile(overrideTool) {
          if (!this.activeProjectSlug) {
            return;
          }
          const validTools = [
            "py-spy",
            "memray",
            "pprof-cpu",
            "pprof-heap",
            "node-cpu",
            "node-heap",
          ];
          const tool = validTools.includes(overrideTool)
            ? overrideTool
            : (validTools.includes(this.profilerTool) ? this.profilerTool : "py-spy");
          const duration = Math.max(5, Math.min(120, Number.parseInt(String(this.profilerDurationS || 20), 10) || 20));
          this.profilerTool = tool;
          this.profilerDurationS = duration;
          this.isProfiling = true;
          try {
            const res = await window.LocalProdApi.startProfile(
              this.activeProjectSlug,
              tool,
              duration
            );
            if (res.profile) {
              this.profile = res.profile;
            }
            if (!this.mockMode) {
              this.refreshHistory();
            }
            this.selectedFlameFrame = null;
            this.activeTab = "profiler";
            this.showToast(
              "Captured " + tool + " profile (" + duration + "s, " + (this.profile ? this.profile.total_samples : 0) + " samples).",
              (tool === "memray" || tool === "pprof-heap" || tool === "node-heap") ? "amber" : "cyan"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          } finally {
            this.isProfiling = false;
          }
        },

        /**
         * Build safe, CSP-compliant multi-level Spark flamegraph rows without innerHTML.
         * @returns {Array<Array<object>>}
         */
        get flamegraphRows() {
          const spots = (this.profile && Array.isArray(this.profile.hotspots))
            ? this.profile.hotspots
            : [];
          const totalSamples = (this.profile && this.profile.total_samples) || 1;
          const colors = [
            "bg-[#22D3EE]/80 hover:bg-[#22D3EE] text-slate-950 border-[#22D3EE]",
            "bg-[#10B981]/80 hover:bg-[#10B981] text-slate-950 border-[#10B981]",
            "bg-[#F59E0B]/85 hover:bg-[#F59E0B] text-slate-950 border-[#F59E0B]",
            "bg-[#F43F5E]/80 hover:bg-[#F43F5E] text-white border-[#F43F5E]",
            "bg-sky-400/80 hover:bg-sky-400 text-slate-950 border-sky-400",
          ];
          const toolName = this.profile ? this.profile.tool : "";
          let rootLabel = "root (gunicorn worker)";
          if (toolName === "memray") {
            rootLabel = "root (Python allocator)";
          } else if (toolName === "pprof-cpu") {
            rootLabel = "root (Go pprof CPU)";
          } else if (toolName === "pprof-heap") {
            rootLabel = "root (Go pprof heap)";
          } else if (toolName === "node-cpu") {
            rootLabel = "root (Node.js V8 CPU)";
          } else if (toolName === "node-heap") {
            rootLabel = "root (Node.js V8 heap)";
          }
          const rows = [
            [
              {
                id: "frame-root",
                function: rootLabel,
                module: "all captured stacks",
                self_pct: 0.0,
                total_pct: 100.0,
                samples: totalSamples,
                width_pct: 100,
                colorClass: "bg-slate-300 text-slate-900 border-slate-400 dark:bg-[#1E293B] dark:text-slate-100 dark:border-slate-600",
              },
            ],
          ];

          const sumTotal = spots.reduce((acc, s) => acc + Number(s.total_pct || 0), 0) || 100;
          const level1 = spots.map((spot, idx) => ({
            id: "frame-l1-" + idx,
            function: spot.function,
            module: spot.module,
            self_pct: Number(spot.self_pct || 0),
            total_pct: Number(spot.total_pct || 0),
            samples: Number(spot.samples || 0),
            width_pct: Math.max(8, Math.round((Number(spot.total_pct || 0) / sumTotal) * 1000) / 10),
            colorClass: colors[idx % colors.length],
          }));
          if (level1.length > 0) {
            rows.push(level1);
          }

          // Second flame depth representing exclusive self time inside top hotspots.
          const level2 = spots.slice(0, 4).map((spot, idx) => ({
            id: "frame-l2-" + idx,
            function: spot.function + " [self]",
            rawFunction: spot.function,
            module: spot.module,
            self_pct: Number(spot.self_pct || 0),
            total_pct: Number(spot.total_pct || 0),
            samples: Number(spot.samples || 0),
            width_pct: Math.max(10, Math.round((Number(spot.self_pct || 0) / sumTotal) * 1000) / 10),
            colorClass: colors[(idx + 2) % colors.length],
          }));
          if (level2.length > 0) {
            rows.push(level2);
          }
          return rows;
        },

        /**
         * Select/toggle a flamegraph frame to highlight/filter the matching hotspot row.
         * @param {object} frame
         */
        selectFlameFrame(frame) {
          if (!frame || frame.id === "frame-root") {
            this.selectedFlameFrame = null;
            return;
          }
          const target = frame.rawFunction || frame.function;
          this.selectedFlameFrame = this.selectedFlameFrame === target ? null : target;
        },

        /**
         * Clear active flamegraph frame filter.
         */
        clearFlameSelection() {
          this.selectedFlameFrame = null;
        },

        /**
         * Hotspot table rows filtered when a flamegraph frame is clicked.
         * @returns {object[]}
         */
        get visibleHotspots() {
          const spots = (this.profile && Array.isArray(this.profile.hotspots))
            ? this.profile.hotspots
            : [];
          if (!this.selectedFlameFrame) {
            return spots;
          }
          return spots.filter((s) => s.function === this.selectedFlameFrame);
        },

        /**
         * Maximum total_pct across hotspots for scaling table progress bars.
         * @returns {number}
         */
        get maxHotspotTotalPct() {
          const spots = (this.profile && Array.isArray(this.profile.hotspots))
            ? this.profile.hotspots
            : [];
          if (spots.length === 0) {
            return 100;
          }
          return Math.max(1, ...spots.map((s) => Number(s.total_pct || 0)));
        },

        // ---- View 6: Run History, Run A vs. Run B Diff & Exports ----

        /**
         * Selected Run A snapshot entry.
         * @returns {object|null}
         */
        get runA() {
          return (this.history || []).find((h) => h.id === this.runAId) || this.history[0] || null;
        },

        /**
         * Selected Run B snapshot entry.
         * @returns {object|null}
         */
        get runB() {
          return (this.history || []).find((h) => h.id === this.runBId) || this.history[1] || this.history[0] || null;
        },

        /**
         * Computed side-by-side comparison rows between Run A and Run B with semantic coloring.
         * @returns {Array<object>}
         */
        get runDiffRows() {
          const metricsA = (this.runA && this.runA.metrics) || {};
          const metricsB = (this.runB && this.runB.metrics) || {};
          const keys = Array.from(new Set(Object.keys(metricsA).concat(Object.keys(metricsB))));
          const lowerIsBetter = new Set(["p50_ms", "p95_ms", "p99_ms", "error_rate_pct", "failed", "warnings"]);
          const higherIsBetter = new Set(["rps", "passed"]);

          return keys.map((key) => {
            const rawA = Object.prototype.hasOwnProperty.call(metricsA, key) ? metricsA[key] : null;
            const rawB = Object.prototype.hasOwnProperty.call(metricsB, key) ? metricsB[key] : null;
            const valA = rawA === null ? "—" : String(rawA);
            const valB = rawB === null ? "—" : String(rawB);
            let deltaText = "—";
            let deltaClass = "text-slate-500 dark:text-slate-400";

            if (typeof rawA === "number" && typeof rawB === "number") {
              const diff = Math.round((rawB - rawA) * 100) / 100;
              if (diff === 0) {
                deltaText = "0";
                deltaClass = "text-slate-500 dark:text-slate-400";
              } else {
                const sign = diff > 0 ? "+" : "";
                deltaText = sign + String(diff);
                if (lowerIsBetter.has(key)) {
                  deltaClass = diff < 0
                    ? "text-emerald-700 dark:text-[#10B981]"
                    : "text-rose-700 dark:text-[#F43F5E]";
                } else if (higherIsBetter.has(key)) {
                  deltaClass = diff > 0
                    ? "text-emerald-700 dark:text-[#10B981]"
                    : "text-rose-700 dark:text-[#F43F5E]";
                } else {
                  deltaClass = "text-cyan-700 dark:text-[#22D3EE]";
                }
              }
            }

            return {
              key: key,
              label: key.replace(/_/g, " "),
              valA: valA,
              valB: valB,
              deltaText: deltaText,
              deltaClass: deltaClass,
            };
          });
        },

        /**
         * Refresh persisted Run History snapshots from the live backend.
         */
        async refreshHistory() {
          if (
            this.mockMode ||
            !this.activeProjectSlug ||
            !window.LocalProdApi ||
            typeof window.LocalProdApi.getHistory !== "function"
          ) {
            return;
          }
          try {
            const res = await window.LocalProdApi.getHistory(this.activeProjectSlug);
            if (res && Array.isArray(res.history)) {
              this.history = res.history;
              if (!this.runAId && this.history[0]) {
                this.runAId = this.history[0].id;
              }
              if (!this.runBId && this.history[1]) {
                this.runBId = this.history[1].id;
              }
            }
          } catch (_err) {
            // Preserve current history list on transient poll failure.
          }
        },

        /**
         * Export the active Run A vs. Run B diff offline as HTML, Markdown, or JSON Blob download.
         * @param {"html"|"markdown"|"json"} format
         */
        async exportRunReport(format) {
          const slug = this.activeProjectSlug || "project";
          const runId = this.runA ? this.runA.id : "snapshot";
          try {
            const report = await window.LocalProdApi.exportRunReport(slug, runId, format, {
              runA: this.runA,
              runB: this.runB,
              diffRows: this.runDiffRows,
            });
            const blob = new Blob([report.content], { type: report.mime_type || "text/plain" });
            const url = URL.createObjectURL(blob);
            const anchor = document.createElement("a");
            anchor.href = url;
            anchor.download = report.filename || ("localprod-report." + format);
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            window.setTimeout(() => URL.revokeObjectURL(url), 500);

            this.lastExportInfo =
              "Exported " + report.filename + " (" + String(report.format).toUpperCase() + ", offline Blob).";
            this.showToast(this.lastExportInfo, "emerald");
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Export a 1-click pre-scrubbed debug `.zip` support bundle without secrets or host paths.
         */
        async exportSupportBundle() {
          const slug = this.activeProjectSlug || "project";
          try {
            const bundle = await window.LocalProdApi.exportSupportBundle(slug);
            const url = URL.createObjectURL(bundle.blob);
            const anchor = document.createElement("a");
            anchor.href = url;
            anchor.download = bundle.filename || ("localprod-support-" + slug + ".zip");
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            window.setTimeout(() => URL.revokeObjectURL(url), 500);

            const redactionNote =
              bundle.redactions > 0 ? ", " + bundle.redactions + " redaction(s)" : "";
            this.lastExportInfo =
              "Exported pre-scrubbed support bundle " + bundle.filename + " (.zip" + redactionNote + ").";
            this.showToast(this.lastExportInfo, "emerald");
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        // ---- View 7: Settings, Resource Presets & Env Secret-Split ----

        /**
         * Synchronize transient Settings & Env drafts with the currently selected project.
         */
        syncSettingsFromProject() {
          const proj = this.activeProject;
          this.settingsDomainError = "";
          this.settingsAptInput = "";
          this.settingsAptError = "";
          this.envFormError = "";
          if (!proj) {
            this.settingsDomainDraft = "";
            this.settingsCustomUploadMb = 10;
            return;
          }
          this.settingsDomainDraft = proj.domain || "";
          this.settingsCustomUploadMb = Number(proj.max_upload_mb || 10);
          if (!this.profile) {
            const fw = String(proj.framework || "").trim().toLowerCase();
            if (fw === "go" || fw === "golang") {
              this.profilerTool = "pprof-cpu";
            } else if (fw === "node" || fw === "express" || fw === "nextjs") {
              this.profilerTool = "node-cpu";
            } else {
              this.profilerTool = "py-spy";
            }
          }
        },

        /**
         * Effective available RAM in MiB computed as min(host_ram_mb, docker_vm_ram_mb).
         * @returns {number}
         */
        get effectiveRamMb() {
          if (!this.prechecks) {
            return 0;
          }
          const host = Number(this.prechecks.host_ram_mb || 0);
          const vm = Number(this.prechecks.docker_vm_ram_mb || 0);
          if (host > 0 && vm > 0) {
            return Math.min(host, vm);
          }
          return vm || host;
        },

        /**
         * Name of the binding memory constraint (Host vs Docker VM).
         * @returns {string}
         */
        get headroomConstraintLabel() {
          if (!this.prechecks) {
            return "Unknown";
          }
          const host = Number(this.prechecks.host_ram_mb || 0);
          const vm = Number(this.prechecks.docker_vm_ram_mb || 0);
          if (vm > 0 && (host === 0 || vm <= host)) {
            return "Docker VM RAM";
          }
          return "Host RAM";
        },

        /**
         * Percentage of effective available RAM allocated to the active project.
         * @returns {number|null}
         */
        get headroomPct() {
          const proj = this.activeProject;
          if (!proj || proj.mode === "attach" || proj.resources.memory_mb === null) {
            return null;
          }
          const eff = this.effectiveRamMb;
          if (!eff || eff <= 0) {
            return null;
          }
          return Math.round((Number(proj.resources.memory_mb) / eff) * 1000) / 10;
        },

        /**
         * Severity level for VM-aware RAM headroom warnings.
         * @returns {"disabled"|"unlimited"|"ok"|"warn"|"critical"}
         */
        get headroomLevel() {
          if (this.isAttachMode) {
            return "disabled";
          }
          const pct = this.headroomPct;
          if (pct === null) {
            return "unlimited";
          }
          if (pct > 80) {
            return "critical";
          }
          if (pct > 70) {
            return "warn";
          }
          return "ok";
        },

        /**
         * Human-readable headroom status readout message.
         * @returns {string}
         */
        get headroomMessage() {
          const level = this.headroomLevel;
          if (level === "disabled") {
            return "Attach Mode — cgroup memory caps disabled (host process managed externally).";
          }
          if (level === "unlimited") {
            return "Unlimited — limit keys are conditionally omitted from generated docker-compose.yml.";
          }
          const pct = this.headroomPct;
          if (level === "critical") {
            return "Critical Headroom Alert: " + pct + "% (>80%) of available VM RAM — risk of OOM 137.";
          }
          if (level === "warn") {
            return "Headroom Warning: " + pct + "% (>70%) of available VM RAM — leave margin for DB/OS cache.";
          }
          return "Healthy Headroom: " + pct + "% of available " + this.headroomConstraintLabel + ".";
        },

        /**
         * Current CPU limit in vCPUs (0 when unlimited/attach).
         * @returns {number}
         */
        get cpuVcpuValue() {
          const proj = this.activeProject;
          if (!proj || proj.resources.cpus === null || proj.resources.cpus === undefined) {
            return 0;
          }
          return Math.round(Number(proj.resources.cpus) * 100) / 100;
        },

        /**
         * Current CPU limit in percent of 1 core (1.0 vCPU = 100%).
         * @returns {number}
         */
        get cpuPctValue() {
          return Math.round(this.cpuVcpuValue * 100);
        },

        /**
         * Maximum value for the RAM headroom slider so users can explore >80% warnings.
         * @returns {number}
         */
        get ramSliderMaxMb() {
          return Math.max(8192, this.effectiveRamMb || 8192);
        },

        /**
         * Persist a partial settings update via apiClient and sync UI state.
         * @param {object} patch
         * @param {string} [toastText]
         * @param {"cyan"|"emerald"|"amber"|"rose"} [tone]
         */
        async applyProjectSettings(patch, toastText, tone) {
          if (!this.activeProjectSlug) {
            return;
          }
          try {
            const res = await window.LocalProdApi.updateProjectSettings(
              this.activeProjectSlug,
              patch
            );
            const idx = this.projects.findIndex((p) => p.slug === this.activeProjectSlug);
            if (idx >= 0 && res.project) {
              this.projects[idx] = res.project;
            }
            if (res.services) {
              this.servicesByProject[this.activeProjectSlug] = res.services;
            }
            if (typeof res.caddyfile_preview === "string" && res.caddyfile_preview) {
              this.caddyfilePreview[this.activeProjectSlug] = res.caddyfile_preview;
            }
            if (toastText) {
              this.showToast(toastText, tone || "cyan");
            }
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Switch active project between Managed Mode and Attach Mode in Settings.
         * @param {"managed"|"attach"} mode
         */
        async setConnectionMode(mode) {
          if (!this.activeProject) {
            return;
          }
          const nextMode = mode === "attach" ? "attach" : "managed";
          if (this.activeProject.mode === nextMode) {
            return;
          }
          const patch = { mode: nextMode };
          if (nextMode === "managed" && !this.activeProject.path) {
            patch.path = "/workspace/" + this.activeProject.slug;
          }
          await this.applyProjectSettings(
            patch,
            nextMode === "attach"
              ? "Switched to Attach Mode — Docker build & cgroup limits disabled."
              : "Switched to Managed Mode — container build & cgroup limits enabled.",
            nextMode === "attach" ? "amber" : "cyan"
          );
        },

        /**
         * Mock helper for Folder Picker "Browse..." button in UI-only mode.
         */
        browseProjectFolder() {
          if (!this.activeProject) {
            return;
          }
          const mockPath = this.activeProject.path || "/workspace/" + this.activeProject.slug;
          this.applyProjectSettings(
            { path: mockPath },
            "Selected folder (mock picker): " + mockPath + " — native OS dialog wires in backend.",
            "cyan"
          );
        },

        /**
         * Validate fake domain input live and persist when valid.
         * @param {string} rawDomain
         */
        async updateFakeDomain(rawDomain) {
          const cleaned = String(rawDomain || "").trim().toLowerCase();
          this.settingsDomainDraft = cleaned;
          if (!cleaned || !DOMAIN_REGEX.test(cleaned)) {
            this.settingsDomainError =
              "Domain must match ^[a-z0-9-]+(\\.[a-z0-9-]+)*\\.(internal|test)$ (e.g. app.internal).";
            return;
          }
          this.settingsDomainError = "";
          await this.applyProjectSettings({ domain: cleaned });
        },

        /**
         * Persist app port, worker count, or command fields safely.
         * @param {string} field
         * @param {*} rawValue
         */
        async updateProjectField(field, rawValue) {
          if (!this.activeProject) {
            return;
          }
          let value = rawValue;
          if (field === "app_port") {
            const port = Number.parseInt(String(rawValue), 10);
            if (!Number.isFinite(port) || port < 1 || port > 65535) {
              this.showToast("Port must be between 1 and 65535.", "rose");
              return;
            }
            value = port;
          } else if (field === "workers") {
            const workers = Number.parseInt(String(rawValue), 10);
            if (!Number.isFinite(workers) || workers < 1 || workers > 128) {
              this.showToast("Workers must be between 1 and 128.", "rose");
              return;
            }
            value = workers;
          }
          const patch = {};
          patch[field] = value;
          await this.applyProjectSettings(patch);
        },

        /**
         * Toggle whether to build using the repository's custom Dockerfile.
         * @param {boolean} enabled
         */
        async setUseCustomDockerfile(enabled) {
          if (this.isAttachMode) {
            return;
          }
          const flag = Boolean(enabled);
          await this.applyProjectSettings(
            { use_custom_dockerfile: flag },
            flag
              ? "Using repository custom Dockerfile for builds."
              : "Using LocalProd generic Dockerfile.prod builder.",
            "cyan"
          );
        },

        /**
         * Live-validate the apt packages input field without mutating project state.
         * @param {string} raw
         */
        validateAptDraft(raw) {
          this.settingsAptInput = raw;
          const trimmed = String(raw || "").trim();
          if (!trimmed) {
            this.settingsAptError = "";
            return;
          }
          const tokens = trimmed.split(/[\s,]+/).filter(Boolean);
          const bad = tokens.find((tok) => !APT_PACKAGE_REGEX.test(tok));
          if (bad) {
            this.settingsAptError =
              "Rejected invalid apt package '" +
              bad +
              "'. Allowed pattern: ^[a-z0-9][a-z0-9+.-]*$";
          } else {
            this.settingsAptError = "";
          }
        },

        /**
         * Validate and add one or more space/comma-separated apt packages.
         */
        async addAptPackages() {
          if (!this.activeProject || this.isAttachMode) {
            return;
          }
          const trimmed = String(this.settingsAptInput || "").trim();
          if (!trimmed) {
            this.settingsAptError = "Enter a valid Debian package name (e.g. ffmpeg or libpq-dev).";
            return;
          }
          const tokens = trimmed.split(/[\s,]+/).filter(Boolean);
          const bad = tokens.find((tok) => !APT_PACKAGE_REGEX.test(tok));
          if (bad) {
            this.settingsAptError =
              "Rejected invalid apt package '" +
              bad +
              "'. Allowed pattern: ^[a-z0-9][a-z0-9+.-]*$";
            return;
          }
          const merged = Array.from(new Set([...(this.activeProject.apt_packages || []), ...tokens]));
          this.settingsAptError = "";
          this.settingsAptInput = "";
          await this.applyProjectSettings(
            { apt_packages: merged },
            "Added apt package(s): " + tokens.join(", "),
            "emerald"
          );
        },

        /**
         * Remove a validated apt package chip from the active project.
         * @param {string} pkg
         */
        async removeAptPackage(pkg) {
          if (!this.activeProject || this.isAttachMode) {
            return;
          }
          const next = (this.activeProject.apt_packages || []).filter((item) => item !== pkg);
          await this.applyProjectSettings(
            { apt_packages: next },
            "Removed apt package: " + pkg,
            "amber"
          );
        },

        /**
         * Update Caddy Max Upload Size (renders block-form request_body { max_size <N>MB }).
         * @param {number|string} rawMb
         */
        async setMaxUploadMb(rawMb) {
          const mb = Number.parseInt(String(rawMb), 10);
          if (!Number.isFinite(mb) || mb < 1 || mb > 4096) {
            this.showToast("Max Upload Size must be between 1 MB and 4096 MB.", "rose");
            return;
          }
          this.settingsCustomUploadMb = mb;
          await this.applyProjectSettings(
            { max_upload_mb: mb },
            "Max Upload Size set to " + mb + "MB (Caddy block syntax updated).",
            "cyan"
          );
        },

        /**
         * Apply a VPS resource preset (or switch to Custom).
         * @param {"tiny"|"small"|"medium"|"unlimited"|"custom"} presetId
         */
        async selectResourcePreset(presetId) {
          if (!this.activeProject || this.isAttachMode) {
            return;
          }
          if (presetId === "custom") {
            const current = this.activeProject.resources || {};
            const nextResources = {
              preset: "custom",
              cpus: current.cpus !== null && current.cpus !== undefined ? current.cpus : 1.0,
              memory_mb:
                current.memory_mb !== null && current.memory_mb !== undefined
                  ? current.memory_mb
                  : 2048,
              swap_lock: current.preset === "unlimited" ? true : Boolean(current.swap_lock),
              pids_limit: current.pids_limit || 256,
            };
            await this.applyProjectSettings(
              { resources: nextResources },
              "Custom resource limits active — tune CPU & RAM below.",
              "cyan"
            );
            return;
          }

          const preset = RESOURCE_PRESETS[presetId];
          if (!preset) {
            return;
          }
          await this.applyProjectSettings(
            {
              resources: {
                preset: preset.preset,
                cpus: preset.cpus,
                memory_mb: preset.memory_mb,
                swap_lock: preset.swap_lock,
                pids_limit: preset.pids_limit,
              },
            },
            preset.preset === "unlimited"
              ? "Preset set to Unlimited — limit keys omitted from Compose YAML."
              : "Preset set to " + preset.label + " (" + preset.cpus + " vCPU / " + preset.memory_mb + " MB).",
            preset.preset === "unlimited" ? "amber" : "cyan"
          );
        },

        /**
         * Update CPU cap from a vCPU value (1.0 vCPU = 100%).
         * @param {number|string} rawVcpu
         */
        async setCpuVcpu(rawVcpu) {
          if (!this.activeProject || this.isAttachMode) {
            return;
          }
          const parsed = Number.parseFloat(String(rawVcpu));
          if (!Number.isFinite(parsed) || parsed < 0.1) {
            return;
          }
          const clamped = Math.min(16, Math.round(parsed * 100) / 100);
          const current = this.activeProject.resources || {};
          await this.applyProjectSettings({
            resources: {
              preset: "custom",
              cpus: clamped,
              memory_mb:
                current.memory_mb !== null && current.memory_mb !== undefined
                  ? current.memory_mb
                  : 2048,
              swap_lock: Boolean(current.swap_lock),
              pids_limit: current.pids_limit || 256,
            },
          });
        },

        /**
         * Update CPU cap from a percentage value (100% = 1.0 vCPU).
         * @param {number|string} rawPct
         */
        async setCpuPct(rawPct) {
          const pct = Number.parseFloat(String(rawPct));
          if (!Number.isFinite(pct) || pct < 10) {
            return;
          }
          const clampedPct = Math.min(1600, Math.round(pct));
          await this.setCpuVcpu(clampedPct / 100);
        },

        /**
         * Update RAM limit in MiB and switch preset to custom.
         * @param {number|string} rawMb
         */
        async setMemoryMb(rawMb) {
          if (!this.activeProject || this.isAttachMode) {
            return;
          }
          const parsed = Number.parseInt(String(rawMb), 10);
          if (!Number.isFinite(parsed) || parsed < 128) {
            return;
          }
          const clamped = Math.min(65536, parsed);
          const current = this.activeProject.resources || {};
          await this.applyProjectSettings({
            resources: {
              preset: "custom",
              cpus:
                current.cpus !== null && current.cpus !== undefined
                  ? current.cpus
                  : 1.0,
              memory_mb: clamped,
              swap_lock: current.preset === "unlimited" ? true : Boolean(current.swap_lock),
              pids_limit: current.pids_limit || 256,
            },
          });
        },

        /**
         * Toggle Swap-Lock parity (service-root mem_limit == memswap_limit).
         */
        async toggleSwapLock() {
          if (!this.activeProject || this.isAttachMode) {
            return;
          }
          const current = this.activeProject.resources || {};
          if (current.memory_mb === null) {
            return;
          }
          const nextFlag = !current.swap_lock;
          await this.applyProjectSettings(
            {
              resources: Object.assign({}, current, { swap_lock: nextFlag }),
            },
            nextFlag
              ? "Swap-Lock enabled: mem_limit + memswap_limit emitted identically."
              : "Swap-Lock disabled: container may spill into VM swap.",
            nextFlag ? "emerald" : "amber"
          );
        },

        /**
         * Return whether a given secret env var key is currently revealed in memory.
         * @param {string} key
         * @returns {boolean}
         */
        isSecretRevealed(key) {
          const map = this.revealedSecretsByProject[this.activeProjectSlug] || {};
          return Boolean(map[key]);
        },

        /**
         * Return the displayed value for an env var row (masked by default for secrets).
         * @param {object} env
         * @returns {string}
         */
        displayEnvValue(env) {
          if (!env) {
            return "";
          }
          if (!env.is_secret) {
            return env.value || "";
          }
          const map = this.revealedSecretsByProject[this.activeProjectSlug] || {};
          if (Object.prototype.hasOwnProperty.call(map, env.key)) {
            return map[env.key];
          }
          return env.masked_value || "••••••••••••";
        },

        /**
         * Toggle Reveal/Hide on a secret env var (never exposing real secrets by default).
         * @param {object} env
         */
        async toggleRevealSecret(env) {
          if (!env || !env.is_secret || !this.activeProjectSlug) {
            return;
          }
          if (!this.revealedSecretsByProject[this.activeProjectSlug]) {
            this.revealedSecretsByProject[this.activeProjectSlug] = {};
          }
          const map = this.revealedSecretsByProject[this.activeProjectSlug];
          if (Object.prototype.hasOwnProperty.call(map, env.key)) {
            delete map[env.key];
            return;
          }
          const transient = this.transientSecretCacheByProject[this.activeProjectSlug] || {};
          if (Object.prototype.hasOwnProperty.call(transient, env.key)) {
            map[env.key] = transient[env.key] + " (mock in-memory)";
            return;
          }
          try {
            const res = await window.LocalProdApi.revealEnvSecret(this.activeProjectSlug, env.key);
            map[env.key] = res.value;
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Add a new environment variable from the Settings form.
         */
        async addEnvVar() {
          if (!this.activeProject || !this.activeProjectSlug) {
            return;
          }
          const key = String(this.envForm.key || "").trim().toUpperCase();
          const value = String(this.envForm.value || "");
          const isSecret = Boolean(this.envForm.is_secret);

          if (!key || !ENV_KEY_REGEX.test(key)) {
            this.envFormError = "Key must match ^[A-Z_][A-Z0-9_]*$ (e.g. API_KEY).";
            return;
          }
          if (this.activeProject.env_vars.some((item) => item.key === key)) {
            this.envFormError = "Variable '" + key + "' already exists.";
            return;
          }
          this.envFormError = "";

          try {
            const res = await window.LocalProdApi.addEnvVar(this.activeProjectSlug, {
              key: key,
              value: value,
              is_secret: isSecret,
            });
            if (res.env_vars) {
              this.activeProject.env_vars = res.env_vars;
            }
            if (isSecret) {
              if (!this.transientSecretCacheByProject[this.activeProjectSlug]) {
                this.transientSecretCacheByProject[this.activeProjectSlug] = {};
              }
              this.transientSecretCacheByProject[this.activeProjectSlug][key] =
                value || "[empty]";
            }
            this.envForm = { key: "", value: "", is_secret: false };
            this.showToast(
              isSecret
                ? "Added masked secret '" + key + "' -> .env.secrets (0600)."
                : "Added '" + key + "' -> .localprod/project.yaml.",
              isSecret ? "amber" : "emerald"
            );
          } catch (err) {
            this.envFormError = err instanceof Error ? err.message : String(err);
          }
        },

        /**
         * Toggle Secret classification on an existing environment variable row.
         * @param {object} env
         */
        async toggleEnvRowSecret(env) {
          if (!env || !this.activeProject || !this.activeProjectSlug) {
            return;
          }
          const nextSecret = !env.is_secret;
          if (!this.transientSecretCacheByProject[this.activeProjectSlug]) {
            this.transientSecretCacheByProject[this.activeProjectSlug] = {};
          }
          const transient = this.transientSecretCacheByProject[this.activeProjectSlug];
          if (nextSecret) {
            transient[env.key] = env.value || transient[env.key] || "";
            if (this.revealedSecretsByProject[this.activeProjectSlug]) {
              delete this.revealedSecretsByProject[this.activeProjectSlug][env.key];
            }
          }
          const restoreValue = nextSecret ? "" : (transient[env.key] || "");
          try {
            const res = await window.LocalProdApi.toggleEnvSecret(
              this.activeProjectSlug,
              env.key,
              nextSecret,
              restoreValue
            );
            if (res.env_vars) {
              this.activeProject.env_vars = res.env_vars;
            }
            this.showToast(
              nextSecret
                ? "Moved '" + env.key + "' to git-ignored .env.secrets (masked)."
                : "Moved '" + env.key + "' to .localprod/project.yaml.",
              nextSecret ? "amber" : "cyan"
            );
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Remove an environment variable row from the active project.
         * @param {string} key
         */
        async removeEnvVar(key) {
          if (!this.activeProject || !this.activeProjectSlug) {
            return;
          }
          try {
            const res = await window.LocalProdApi.removeEnvVar(this.activeProjectSlug, key);
            if (res.env_vars) {
              this.activeProject.env_vars = res.env_vars;
            }
            if (this.revealedSecretsByProject[this.activeProjectSlug]) {
              delete this.revealedSecretsByProject[this.activeProjectSlug][key];
            }
            if (this.transientSecretCacheByProject[this.activeProjectSlug]) {
              delete this.transientSecretCacheByProject[this.activeProjectSlug][key];
            }
            this.showToast("Removed environment variable '" + key + "'.", "amber");
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          }
        },

        /**
         * Display a transient Mission Control status toast.
         * @param {string} message
         * @param {"cyan"|"emerald"|"amber"|"rose"} [tone="cyan"]
         */
        showToast(message, tone) {
          this.toastMessage = message;
          this.toastTone = tone || "cyan";
          if (this._toastTimer) {
            window.clearTimeout(this._toastTimer);
          }
          this._toastTimer = window.setTimeout(() => {
            this.toastMessage = "";
            this._toastTimer = null;
          }, 3600);
        },
      };
    });
  });
})();
