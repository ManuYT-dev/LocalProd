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
         * Close transient popovers on Escape.
         */
        handleEscape() {
          this.projectSwitcherOpen = false;
          this.switchPrompt = null;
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
