/* Decoupled xterm.js + FitAddon controller for LocalProd Shell drawer. */
(function () {
  "use strict";

  const DARK_THEME = {
    background: "#0B0F17",
    foreground: "#E2E8F0",
    cursor: "#22D3EE",
    cursorAccent: "#0B0F17",
    selectionBackground: "rgba(34, 211, 238, 0.25)",
    black: "#0F172A",
    red: "#F43F5E",
    green: "#10B981",
    yellow: "#F59E0B",
    blue: "#38BDF8",
    magenta: "#C084FC",
    cyan: "#22D3EE",
    white: "#E2E8F0",
    brightBlack: "#475569",
    brightRed: "#FB7185",
    brightGreen: "#34D399",
    brightYellow: "#FBBF24",
    brightBlue: "#7DD3FC",
    brightMagenta: "#D8B4FE",
    brightCyan: "#67E8F9",
    brightWhite: "#F8FAFC",
  };

  const LIGHT_THEME = {
    background: "#F8FAFC",
    foreground: "#0F172A",
    cursor: "#0891B2",
    cursorAccent: "#F8FAFC",
    selectionBackground: "rgba(8, 145, 178, 0.20)",
    black: "#0F172A",
    red: "#E11D48",
    green: "#059669",
    yellow: "#D97706",
    blue: "#0284C7",
    magenta: "#9333EA",
    cyan: "#0891B2",
    white: "#475569",
    brightBlack: "#64748B",
    brightRed: "#F43F5E",
    brightGreen: "#10B981",
    brightYellow: "#F59E0B",
    brightBlue: "#0EA5E9",
    brightMagenta: "#A855F7",
    brightCyan: "#06B6D4",
    brightWhite: "#0F172A",
  };

  class LocalProdTerminalController {
    constructor() {
      this.terminal = null;
      this.fitAddon = null;
      this.containerEl = null;
      this.resizeObserver = null;
      this.windowResizeHandler = null;
      this.dataDisposable = null;
      this.resizeDisposable = null;
      this.socket = null;
      this.projectSlug = "";
      this.serviceName = "app";
      this.lineBuffer = "";
      this.isDark = true;
      this.isMock = true;
    }

    /**
     * Resolve xterm FitAddon constructor across UMD global shapes.
     * @returns {Function|null}
     */
    _resolveFitAddonCtor() {
      if (window.FitAddon && typeof window.FitAddon.FitAddon === "function") {
        return window.FitAddon.FitAddon;
      }
      if (typeof window.FitAddon === "function") {
        return window.FitAddon;
      }
      return null;
    }

    /**
     * Build the interactive mock shell prompt string.
     * @returns {string}
     */
    _promptText() {
      const user = this.serviceName === "db" ? "postgres" : this.serviceName || "app";
      const host = this.projectSlug || "localprod";
      return "\x1b[32m" + user + "@" + host + "\x1b[0m:\x1b[36m/app\x1b[0m$ ";
    }

    /**
     * Write the prompt to the terminal.
     */
    _writePrompt() {
      if (!this.terminal) {
        return;
      }
      this.terminal.write(this._promptText());
    }

    /**
     * Return theme palette matching current Light/Dark mode.
     * @param {boolean} isDark
     * @returns {object}
     */
    _themeForMode(isDark) {
      return isDark ? DARK_THEME : LIGHT_THEME;
    }

    /**
     * Mount xterm.js + FitAddon into containerEl for the selected project/service.
     * Supports optional options.websocketUrl for Commit 13 live PTY wiring.
     * @param {HTMLElement} containerEl
     * @param {string} projectSlug
     * @param {string} serviceName
     * @param {object} [options]
     * @param {boolean} [options.isDark=true]
     * @param {boolean} [options.mockMode=true]
     * @param {string} [options.websocketUrl]
     * @returns {boolean}
     */
    mount(containerEl, projectSlug, serviceName, options) {
      this.dispose();

      if (!containerEl) {
        return false;
      }
      if (typeof window.Terminal !== "function") {
        containerEl.textContent = "xterm.js vendor asset failed to load.";
        return false;
      }

      const opts = options || {};
      this.containerEl = containerEl;
      this.projectSlug = projectSlug || "localprod";
      this.serviceName = serviceName || "app";
      this.isDark = typeof opts.isDark === "boolean" ? opts.isDark : true;
      this.isMock = typeof opts.mockMode === "boolean" ? opts.mockMode : true;
      this.lineBuffer = "";

      this.containerEl.innerHTML = "";

      this.terminal = new window.Terminal({
        cursorBlink: true,
        cursorStyle: "block",
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
        fontSize: 12,
        lineHeight: 1.3,
        scrollback: 1000,
        convertEol: true,
        theme: this._themeForMode(this.isDark),
      });

      const FitAddonCtor = this._resolveFitAddonCtor();
      if (FitAddonCtor) {
        this.fitAddon = new FitAddonCtor();
        this.terminal.loadAddon(this.fitAddon);
      }

      this.terminal.open(this.containerEl);
      this.fit();

      this.windowResizeHandler = () => {
        this.fit();
      };
      window.addEventListener("resize", this.windowResizeHandler);

      if (typeof window.ResizeObserver === "function") {
        this.resizeObserver = new window.ResizeObserver(() => {
          this.fit();
        });
        this.resizeObserver.observe(this.containerEl);
      }

      if (opts.websocketUrl && !this.isMock) {
        this._connectWebSocket(opts.websocketUrl);
      } else if (!this.isMock && opts.errorMessage) {
        this.terminal.writeln("\x1b[31m" + String(opts.errorMessage) + "\x1b[0m");
      } else {
        this._initMockShell();
      }

      this.terminal.focus();
      return true;
    }

    /**
     * Bind interactive mock shell banner and command handler (?mock=1 preview).
     */
    _initMockShell() {
      if (!this.terminal) {
        return;
      }
      this.terminal.writeln(
        "\x1b[36mLocalProd Interactive Shell\x1b[0m \x1b[90m(mock PTY — live Docker exec lands in Commit 13)\x1b[0m"
      );
      this.terminal.writeln(
        "Connected to \x1b[1m" + this.serviceName + "\x1b[0m in project \x1b[1m" + this.projectSlug + "\x1b[0m. Type \x1b[33mhelp\x1b[0m for commands."
      );
      this.terminal.writeln("");
      this._writePrompt();

      this.dataDisposable = this.terminal.onData((data) => {
        this._handleMockInput(data);
      });
    }

    /**
     * Process raw terminal keystrokes for the offline mock container shell.
     * @param {string} data
     */
    _handleMockInput(data) {
      if (!this.terminal) {
        return;
      }

      for (let i = 0; i < data.length; i += 1) {
        const ch = data[i];
        const code = data.charCodeAt(i);

        // Ignore ANSI escape sequences (arrows, etc.) in mock line editor.
        if (ch === "\x1b") {
          break;
        }

        // Enter (CR / LF)
        if (ch === "\r" || ch === "\n") {
          const command = this.lineBuffer.trim();
          this.lineBuffer = "";
          this.terminal.writeln("");
          this._runMockCommand(command);
          if (this.terminal) {
            this._writePrompt();
          }
          continue;
        }

        // Backspace / DEL
        if (code === 127 || code === 8) {
          if (this.lineBuffer.length > 0) {
            this.lineBuffer = this.lineBuffer.slice(0, -1);
            this.terminal.write("\b \b");
          }
          continue;
        }

        // Ctrl+C
        if (code === 3) {
          this.lineBuffer = "";
          this.terminal.writeln("^C");
          this._writePrompt();
          continue;
        }

        // Ctrl+L
        if (code === 12) {
          this.terminal.clear();
          this._writePrompt();
          this.terminal.write(this.lineBuffer);
          continue;
        }

        // Printable ASCII / UTF-8 text
        if (code >= 32) {
          this.lineBuffer += ch;
          this.terminal.write(ch);
        }
      }
    }

    /**
     * Execute a deterministic simulated command inside the mock shell.
     * @param {string} rawCommand
     */
    _runMockCommand(rawCommand) {
      if (!this.terminal || !rawCommand) {
        return;
      }
      const cmd = rawCommand.split(/\s+/)[0];

      if (cmd === "help") {
        this.terminal.writeln("Available mock commands:");
        this.terminal.writeln("  help     Show this command list");
        this.terminal.writeln("  ls       List files in /app");
        this.terminal.writeln("  env      Show non-secret environment variables");
        this.terminal.writeln("  ps       Show running container processes");
        this.terminal.writeln("  whoami   Print active container user");
        this.terminal.writeln("  pwd      Print working directory");
        this.terminal.writeln("  uname    Print container kernel summary");
        this.terminal.writeln("  clear    Clear terminal buffer");
        return;
      }

      if (cmd === "ls") {
        this.terminal.writeln(
          "\x1b[34m.localprod/\x1b[0m  \x1b[34mstatic/\x1b[0m  \x1b[34mmedia/\x1b[0m  Dockerfile.prod  manage.py  pyproject.toml  uv.lock"
        );
        return;
      }

      if (cmd === "env") {
        this.terminal.writeln("LOCALPROD_PROJECT=" + this.projectSlug);
        this.terminal.writeln("LOCALPROD_SERVICE=" + this.serviceName);
        this.terminal.writeln("DJANGO_SETTINGS_MODULE=blog.settings.production");
        this.terminal.writeln("PYTHONUNBUFFERED=1");
        this.terminal.writeln("SECRET_KEYS=[masked in .env.secrets]");
        return;
      }

      if (cmd === "ps") {
        this.terminal.writeln("PID   USER     TIME  COMMAND");
        this.terminal.writeln("  1   app      0:14  gunicorn blog.wsgi:application --bind 0.0.0.0:8000 --workers 2");
        this.terminal.writeln(" 18   app      0:08  gunicorn: worker [blog.wsgi:application]");
        this.terminal.writeln(" 19   app      0:06  gunicorn: worker [blog.wsgi:application]");
        return;
      }

      if (cmd === "whoami") {
        this.terminal.writeln(this.serviceName === "db" ? "postgres" : "app");
        return;
      }

      if (cmd === "pwd") {
        this.terminal.writeln("/app");
        return;
      }

      if (cmd === "uname") {
        this.terminal.writeln("Linux " + this.projectSlug + "-" + this.serviceName + " 6.6.0-localprod x86_64 GNU/Linux");
        return;
      }

      if (cmd === "clear") {
        this.terminal.clear();
        return;
      }

      if (cmd === "exit") {
        this.terminal.writeln("Mock session remains open — click Close to hide the Shell drawer.");
        return;
      }

      this.terminal.writeln(
        "\x1b[31msh: " + cmd + ": mock command not found.\x1b[0m Type 'help' for supported commands."
      );
    }

    /**
     * Send current xterm viewport dimensions to the container PTY backend.
     */
    _sendResize() {
      if (
        !this.terminal ||
        !this.socket ||
        this.socket.readyState !== window.WebSocket.OPEN
      ) {
        return;
      }
      const cols = Math.max(1, Math.min(500, Math.trunc(Number(this.terminal.cols) || 80)));
      const rows = Math.max(1, Math.min(500, Math.trunc(Number(this.terminal.rows) || 24)));
      try {
        this.socket.send(JSON.stringify({ type: "resize", cols: cols, rows: rows }));
      } catch (_err) {
        // Ignore transient send errors while socket is closing.
      }
    }

    /**
     * Connect an authenticated WebSocket PTY stream to xterm.js.
     * @param {string} websocketUrl
     */
    _connectWebSocket(websocketUrl) {
      if (!this.terminal) {
        return;
      }
      this.terminal.writeln("\x1b[36mConnecting to container PTY...\x1b[0m");
      try {
        const ws = new window.WebSocket(websocketUrl);
        ws.binaryType = "arraybuffer";
        this.socket = ws;

        ws.addEventListener("open", () => {
          if (this.socket !== ws || !this.terminal) {
            return;
          }
          this._sendResize();
        });

        ws.addEventListener("message", (event) => {
          if (this.socket !== ws || !this.terminal) {
            return;
          }
          if (typeof event.data === "string") {
            this.terminal.write(event.data);
          } else if (event.data instanceof ArrayBuffer) {
            this.terminal.write(new Uint8Array(event.data));
          }
        });

        ws.addEventListener("error", () => {
          if (this.socket !== ws || !this.terminal) {
            return;
          }
          this.terminal.writeln("\r\n\x1b[31m[PTY WebSocket error]\x1b[0m");
        });

        ws.addEventListener("close", (event) => {
          if (this.socket !== ws || !this.terminal) {
            return;
          }
          const detail = event && event.reason ? ": " + event.reason : "";
          this.terminal.writeln("\r\n\x1b[33m[PTY connection closed" + detail + "]\x1b[0m");
        });

        if (typeof this.terminal.onResize === "function") {
          this.resizeDisposable = this.terminal.onResize(() => {
            this._sendResize();
          });
        }

        this.dataDisposable = this.terminal.onData((data) => {
          if (this.socket === ws && ws.readyState === window.WebSocket.OPEN) {
            ws.send(data);
          }
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        this.terminal.writeln("\x1b[31mWebSocket PTY error: " + message + "\x1b[0m");
      }
    }

    /**
     * Fit xterm viewport dimensions to its parent container element.
     */
    fit() {
      if (!this.fitAddon || !this.terminal || !this.containerEl) {
        return;
      }
      if (this.containerEl.clientWidth === 0 || this.containerEl.clientHeight === 0) {
        return;
      }
      try {
        this.fitAddon.fit();
        this._sendResize();
      } catch (_err) {
        // Ignore transient resize measurements before layout settles.
      }
    }

    /**
     * Apply Mission Control Dark or Light theme live on the mounted terminal.
     * @param {boolean} isDark
     */
    setTheme(isDark) {
      this.isDark = Boolean(isDark);
      if (this.terminal && this.terminal.options) {
        this.terminal.options.theme = this._themeForMode(this.isDark);
      }
    }

    /**
     * Tear down terminal instance, resize listeners, and any active WebSocket.
     */
    dispose() {
      if (this.resizeDisposable && typeof this.resizeDisposable.dispose === "function") {
        this.resizeDisposable.dispose();
      }
      this.resizeDisposable = null;

      if (this.dataDisposable && typeof this.dataDisposable.dispose === "function") {
        this.dataDisposable.dispose();
      }
      this.dataDisposable = null;

      if (this.socket) {
        const activeSocket = this.socket;
        this.socket = null;
        try {
          activeSocket.close();
        } catch (_err) {
          // Ignore already-closed sockets.
        }
      }

      if (this.resizeObserver) {
        this.resizeObserver.disconnect();
        this.resizeObserver = null;
      }

      if (this.windowResizeHandler) {
        window.removeEventListener("resize", this.windowResizeHandler);
        this.windowResizeHandler = null;
      }

      if (this.terminal) {
        try {
          this.terminal.dispose();
        } catch (_err) {
          // Ignore dispose failures on detached elements.
        }
        this.terminal = null;
      }

      this.fitAddon = null;
      this.containerEl = null;
      this.lineBuffer = "";
    }
  }

  window.LocalProdTerminalController = LocalProdTerminalController;
  window.LocalProdTerminal = new LocalProdTerminalController();
})();
