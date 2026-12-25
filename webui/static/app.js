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
      title: "Python Spark-Style Profiler",
      body: "Capture 15-30s CPU flamegraphs with the non-privileged py-spy sidecar (works on untouched custom Dockerfiles) or inspect memory allocations via the opt-in memray Compose override.",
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
      title: "Built-In Multi-Framework Demo Apps",
      body: "Launch ready-made Wagtail/Django, Flask, FastAPI, Node.js, or Go parity targets with one click to test SSL, uploads, graceful SIGTERM draining, OOM 137 detection, and load limits.",
    },
  };

  const DOMAIN_REGEX = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.(internal|test)$/;
  const APT_PACKAGE_REGEX = /^[a-z0-9][a-z0-9+.-]*$/;
  const ENV_KEY_REGEX = /^[A-Z_][A-Z0-9_]*$/;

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

  document.addEventListener("alpine:init", function () {
    window.Alpine.data("localprodShell", function () {
      return {
        darkMode: true,
        sidebarCollapsed: false,
        activeTab: "control",
        navItems: NAV_ITEMS,
        mockMode: false,
        loading: true,
        errorMessage: "",

        projects: [],
        activeProjectSlug: "",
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
        tutorialsOpen: false,
        dismissedTutorials: {},

        logsDrawer: {
          open: false,
          serviceId: "",
          serviceName: "",
        },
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
        caddyCopied: false,
        logsCopied: false,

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
            this.isLoadRunning = Boolean(
              this.loadSnapshot && this.loadSnapshot.state === "running"
            );
            this.syncSettingsFromProject();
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
         * Count of smoke checks with pass, warn, or fail status.
         */
        get smokeSummary() {
          const counts = { pass: 0, warn: 0, fail: 0 };
          this.smokeChecks.forEach((item) => {
            if (item.status === "pass") {
              counts.pass += 1;
            } else if (item.status === "warn") {
              counts.warn += 1;
            } else if (item.status === "fail") {
              counts.fail += 1;
            }
          });
          return counts;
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
          this.activeTab = tabId;
          this.projectSwitcherOpen = false;
        },

        /**
         * Toggle contextual tutorials and un-dismiss the current view tutorial when opening.
         */
        toggleTutorials() {
          if (this.showTutorialBanner) {
            this.tutorialsOpen = false;
          } else {
            this.dismissedTutorials[this.activeTab] = false;
            this.tutorialsOpen = true;
          }
        },

        /**
         * Dismiss the tutorial callout for the active view only.
         */
        dismissCurrentTutorial() {
          this.dismissedTutorials[this.activeTab] = true;
          this.tutorialsOpen = false;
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
         * Perform project switch through apiClient and update local state.
         * @param {string} targetSlug
         * @param {boolean} stopCurrent
         */
        async executeProjectSwitch(targetSlug, stopCurrent) {
          try {
            const result = await window.LocalProdApi.switchProject(targetSlug, stopCurrent);
            this.activeProjectSlug = result.active_project_slug;
            if (result.services) {
              this.servicesByProject = result.services;
            }
            const switched = this.activeProject;
            this.syncSettingsFromProject();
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
         * Trigger Python spark-style CPU profiler and open Profiler view.
         */
        async runProfile() {
          if (!this.activeProjectSlug) {
            return;
          }
          this.isProfiling = true;
          try {
            const res = await window.LocalProdApi.startProfile(
              this.activeProjectSlug,
              "py-spy"
            );
            if (res.profile) {
              this.profile = res.profile;
            }
            this.activeTab = "profiler";
            this.showToast("Captured py-spy CPU profile snapshot.", "cyan");
          } catch (err) {
            this.showToast(err instanceof Error ? err.message : String(err), "rose");
          } finally {
            this.isProfiling = false;
          }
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
              const res = await window.LocalProdApi.abortLoadTest(this.activeProjectSlug);
              this.loadSnapshot = res.load_snapshot || this.loadSnapshot;
              this.isLoadRunning = false;
              this.showToast("Load test aborted immediately.", "rose");
            } else {
              const res = await window.LocalProdApi.startLoadTest(
                this.activeProjectSlug,
                this.loadConfig
              );
              this.loadSnapshot = res.load_snapshot || this.loadSnapshot;
              this.isLoadRunning = true;
              this.activeTab = "load";
              this.showToast("Stage 2 Load Test running — click Abort to halt anytime.", "amber");
            }
          } catch (err) {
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
         * Return styling classes for a single log line based on severity tokens.
         * @param {string} line
         * @returns {string}
         */
        logLineClass(line) {
          const text = String(line || "");
          if (text.includes("OOMKilled") || text.includes("137") || text.includes("[ERROR]") || text.includes("ERROR")) {
            return "text-rose-600 dark:text-[#F43F5E]";
          }
          if (text.includes("[WARN]") || text.includes("WARN") || text.includes("throttled")) {
            return "text-amber-700 dark:text-[#F59E0B]";
          }
          if (text.includes("[INFO]") || text.includes("INFO") || text.includes("ready")) {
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
         * Open the mock active Celery/RQ task inspector for the background worker.
         * @param {object} svc
         */
        openWorkerInspect(svc) {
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
         * Open the right-hand slide-over Logs drawer for a service row.
         * @param {object} svc
         */
        openLogs(svc) {
          if (!svc) {
            return;
          }
          this.logsCopied = false;
          this.logsDrawer = {
            open: true,
            serviceId: svc.id,
            serviceName: svc.name,
          };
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
          this.logsDrawer = {
            open: true,
            serviceId: target.id,
            serviceName: target.name,
          };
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
          this.showToast("Cleared displayed log buffer for " + this.logsDrawer.serviceName + ".", "cyan");
        },

        /**
         * Copy visible Logs drawer contents to clipboard safely.
         */
        async copyLogs() {
          const text = this.activeLogLines.join("\n");
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
              await navigator.clipboard.writeText(text);
            }
          } catch (_err) {
            // Clipboard may be blocked in headless Chromium; still confirm UI feedback.
          }
          this.logsCopied = true;
          this.showToast("Copied " + this.activeLogLines.length + " log line(s).", "emerald");
        },

        /**
         * Close the Logs slide-over drawer.
         */
        closeLogs() {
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
         */
        _mountTerminal() {
          const hostEl = document.getElementById("lp-xterm-container");
          if (!hostEl || !window.LocalProdTerminal) {
            return;
          }
          window.LocalProdTerminal.mount(
            hostEl,
            this.activeProjectSlug || "localprod",
            this.shellDrawer.serviceId || "app",
            {
              isDark: this.darkMode,
              mockMode: this.mockMode,
            }
          );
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
          this.shellDrawer.open = false;
          if (window.LocalProdTerminal && typeof window.LocalProdTerminal.dispose === "function") {
            window.LocalProdTerminal.dispose();
          }
        },

        /**
         * Open the strictly read-only View Generated Caddyfile modal.
         */
        openCaddyfileModal() {
          this.caddyCopied = false;
          this.caddyfileModalOpen = true;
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
          this.logsDrawer.open = false;
          if (this.shellDrawer.open) {
            this.closeShell();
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
