/* Decoupled Chart.js v4 manager for LocalProd Mission Control load telemetry charts. */
(function () {
  "use strict";

  const DARK_PALETTE = {
    grid: "rgba(148, 163, 184, 0.14)",
    tick: "#94A3B8",
    legend: "#CBD5E1",
    tooltipBg: "#0F172A",
    tooltipBorder: "#1E293B",
    tooltipText: "#F1F5F9",
    cyan: "#22D3EE",
    emerald: "#10B981",
    amber: "#F59E0B",
    rose: "#F43F5E",
  };

  const LIGHT_PALETTE = {
    grid: "rgba(100, 116, 139, 0.18)",
    tick: "#475569",
    legend: "#334155",
    tooltipBg: "#FFFFFF",
    tooltipBorder: "#CBD5E1",
    tooltipText: "#0F172A",
    cyan: "#0891B2",
    emerald: "#059669",
    amber: "#D97706",
    rose: "#E11D48",
  };

  /**
   * Normalize series points into parallel arrays safely.
   * @param {Array<object>} series
   * @returns {{labels: string[], p50: number[], p95: number[], p99: number[], rps: number[], cpu: number[], ram: number[]}}
   */
  function extractSeries(series) {
    const items = Array.isArray(series) ? series : [];
    return {
      labels: items.map((pt) => String(pt.t || "")),
      p50: items.map((pt) => Number(pt.p50 || 0)),
      p95: items.map((pt) => Number(pt.p95 || 0)),
      p99: items.map((pt) => Number(pt.p99 || 0)),
      rps: items.map((pt) => Number(pt.rps || 0)),
      cpu: items.map((pt) => Number(pt.cpu || 0)),
      ram: items.map((pt) => Number(pt.ram || 0)),
    };
  }

  class LocalProdChartManager {
    constructor() {
      this.latencyChart = null;
      this.resourceChart = null;
      this.latencyCanvas = null;
      this.resourceCanvas = null;
      this.isDark = true;
      this.showRpsOverlay = true;
      this.lastSeries = [];
    }

    /**
     * Return active semantic palette for Dark or Light mode.
     * @param {boolean} isDark
     * @returns {object}
     */
    _palette(isDark) {
      return isDark ? DARK_PALETTE : LIGHT_PALETTE;
    }

    /**
     * Safely destroy a Chart.js instance if present.
     * @param {object|null} chart
     */
    _destroyChart(chart) {
      if (chart && typeof chart.destroy === "function") {
        try {
          chart.destroy();
        } catch (_err) {
          // Ignore teardown errors on already-detached canvas nodes.
        }
      }
    }

    /**
     * Resolve whether RAM trend warrants Rose alert coloring.
     * @param {number[]} ramValues
     * @param {object} palette
     * @returns {string}
     */
    _ramStrokeColor(ramValues, palette) {
      const latest = ramValues.length > 0 ? ramValues[ramValues.length - 1] : 0;
      return latest >= 1800 ? palette.rose : palette.amber;
    }

    /**
     * Mount or re-mount the Latency (p50/p95/p99) + optional RPS overlay chart.
     * @param {HTMLCanvasElement|null} canvasEl
     * @param {Array<object>} series
     * @param {boolean} [isDark=true]
     * @returns {boolean}
     */
    mountLatencyChart(canvasEl, series, isDark) {
      if (this.latencyChart) {
        this._destroyChart(this.latencyChart);
        this.latencyChart = null;
      }
      this.latencyCanvas = canvasEl || null;
      if (!canvasEl || typeof window.Chart !== "function") {
        return false;
      }

      if (typeof isDark === "boolean") {
        this.isDark = isDark;
      }
      this.lastSeries = Array.isArray(series) ? series : [];
      const data = extractSeries(this.lastSeries);
      const pal = this._palette(this.isDark);

      const ctx = canvasEl.getContext("2d");
      if (!ctx) {
        return false;
      }

      this.latencyChart = new window.Chart(ctx, {
        type: "line",
        data: {
          labels: data.labels,
          datasets: [
            {
              label: "p50 (ms)",
              data: data.p50,
              yAxisID: "yMs",
              borderColor: pal.emerald,
              backgroundColor: "rgba(16, 185, 129, 0.10)",
              borderWidth: 2,
              pointRadius: 2.5,
              pointHoverRadius: 4,
              tension: 0.25,
              fill: false,
            },
            {
              label: "p95 (ms)",
              data: data.p95,
              yAxisID: "yMs",
              borderColor: pal.amber,
              backgroundColor: "rgba(245, 158, 11, 0.10)",
              borderWidth: 2,
              pointRadius: 2.5,
              pointHoverRadius: 4,
              tension: 0.25,
              fill: false,
            },
            {
              label: "p99 (ms)",
              data: data.p99,
              yAxisID: "yMs",
              borderColor: pal.rose,
              backgroundColor: "rgba(244, 63, 94, 0.12)",
              borderWidth: 2,
              pointRadius: 2.5,
              pointHoverRadius: 4,
              tension: 0.25,
              fill: false,
            },
            {
              label: "RPS",
              data: data.rps,
              yAxisID: "yRps",
              borderColor: pal.cyan,
              backgroundColor: "rgba(34, 211, 238, 0.08)",
              borderWidth: 1.75,
              borderDash: [4, 3],
              pointRadius: 2,
              pointHoverRadius: 3.5,
              tension: 0.25,
              fill: false,
              hidden: !this.showRpsOverlay,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: 180 },
          interaction: { mode: "index", intersect: false },
          plugins: {
            legend: {
              position: "top",
              align: "end",
              labels: {
                color: pal.legend,
                boxWidth: 10,
                boxHeight: 10,
                usePointStyle: true,
                font: { size: 11, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
              },
            },
            tooltip: {
              backgroundColor: pal.tooltipBg,
              borderColor: pal.tooltipBorder,
              borderWidth: 1,
              titleColor: pal.tooltipText,
              bodyColor: pal.tooltipText,
            },
          },
          scales: {
            x: {
              grid: { color: pal.grid },
              ticks: {
                color: pal.tick,
                font: { size: 10, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                maxRotation: 0,
              },
            },
            yMs: {
              type: "linear",
              position: "left",
              beginAtZero: true,
              grid: { color: pal.grid },
              ticks: {
                color: pal.tick,
                font: { size: 10, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                callback: (val) => val + "ms",
              },
            },
            yRps: {
              type: "linear",
              position: "right",
              beginAtZero: true,
              display: this.showRpsOverlay,
              grid: { drawOnChartArea: false },
              ticks: {
                color: pal.cyan,
                font: { size: 10, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                callback: (val) => val + " rps",
              },
            },
          },
        },
      });
      return true;
    }

    /**
     * Mount or re-mount the Container Resource Telemetry chart (CPU % & RAM MB).
     * @param {HTMLCanvasElement|null} canvasEl
     * @param {Array<object>} series
     * @param {boolean} [isDark=true]
     * @returns {boolean}
     */
    mountResourceChart(canvasEl, series, isDark) {
      if (this.resourceChart) {
        this._destroyChart(this.resourceChart);
        this.resourceChart = null;
      }
      this.resourceCanvas = canvasEl || null;
      if (!canvasEl || typeof window.Chart !== "function") {
        return false;
      }

      if (typeof isDark === "boolean") {
        this.isDark = isDark;
      }
      this.lastSeries = Array.isArray(series) ? series : [];
      const data = extractSeries(this.lastSeries);
      const pal = this._palette(this.isDark);
      const ramColor = this._ramStrokeColor(data.ram, pal);

      const ctx = canvasEl.getContext("2d");
      if (!ctx) {
        return false;
      }

      this.resourceChart = new window.Chart(ctx, {
        type: "line",
        data: {
          labels: data.labels,
          datasets: [
            {
              label: "CPU (%)",
              data: data.cpu,
              yAxisID: "yCpu",
              borderColor: pal.cyan,
              backgroundColor: "rgba(34, 211, 238, 0.12)",
              borderWidth: 2,
              pointRadius: 2.5,
              pointHoverRadius: 4,
              tension: 0.25,
              fill: true,
            },
            {
              label: "RAM (MB)",
              data: data.ram,
              yAxisID: "yRam",
              borderColor: ramColor,
              backgroundColor: "rgba(245, 158, 11, 0.10)",
              borderWidth: 2,
              pointRadius: 2.5,
              pointHoverRadius: 4,
              tension: 0.25,
              fill: false,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: 180 },
          interaction: { mode: "index", intersect: false },
          plugins: {
            legend: {
              position: "top",
              align: "end",
              labels: {
                color: pal.legend,
                boxWidth: 10,
                boxHeight: 10,
                usePointStyle: true,
                font: { size: 11, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
              },
            },
            tooltip: {
              backgroundColor: pal.tooltipBg,
              borderColor: pal.tooltipBorder,
              borderWidth: 1,
              titleColor: pal.tooltipText,
              bodyColor: pal.tooltipText,
            },
          },
          scales: {
            x: {
              grid: { color: pal.grid },
              ticks: {
                color: pal.tick,
                font: { size: 10, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                maxRotation: 0,
              },
            },
            yCpu: {
              type: "linear",
              position: "left",
              beginAtZero: true,
              suggestedMax: 100,
              grid: { color: pal.grid },
              ticks: {
                color: pal.cyan,
                font: { size: 10, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                callback: (val) => val + "%",
              },
            },
            yRam: {
              type: "linear",
              position: "right",
              beginAtZero: true,
              grid: { drawOnChartArea: false },
              ticks: {
                color: ramColor,
                font: { size: 10, family: "ui-monospace, SFMono-Regular, Menlo, monospace" },
                callback: (val) => val + "MB",
              },
            },
          },
        },
      });
      return true;
    }

    /**
     * Toggle visibility of the optional RPS overlay dataset on the latency chart.
     * @param {boolean} enabled
     */
    setRpsOverlay(enabled) {
      this.showRpsOverlay = Boolean(enabled);
      if (!this.latencyChart) {
        return;
      }
      const rpsDataset = this.latencyChart.data.datasets[3];
      if (rpsDataset) {
        rpsDataset.hidden = !this.showRpsOverlay;
      }
      if (this.latencyChart.options.scales && this.latencyChart.options.scales.yRps) {
        this.latencyChart.options.scales.yRps.display = this.showRpsOverlay;
      }
      this.latencyChart.update("none");
    }

    /**
     * Push updated series points (and optional theme flag) into mounted charts.
     * @param {Array<object>} series
     * @param {boolean} [isDark]
     */
    update(series, isDark) {
      this.lastSeries = Array.isArray(series) ? series : [];
      const data = extractSeries(this.lastSeries);

      if (typeof isDark === "boolean" && isDark !== this.isDark) {
        this.setTheme(isDark);
      }
      const pal = this._palette(this.isDark);

      if (this.latencyChart) {
        this.latencyChart.data.labels = data.labels;
        this.latencyChart.data.datasets[0].data = data.p50;
        this.latencyChart.data.datasets[1].data = data.p95;
        this.latencyChart.data.datasets[2].data = data.p99;
        this.latencyChart.data.datasets[3].data = data.rps;
        this.latencyChart.data.datasets[3].hidden = !this.showRpsOverlay;
        this.latencyChart.update("none");
      }

      if (this.resourceChart) {
        const ramColor = this._ramStrokeColor(data.ram, pal);
        this.resourceChart.data.labels = data.labels;
        this.resourceChart.data.datasets[0].data = data.cpu;
        this.resourceChart.data.datasets[1].data = data.ram;
        this.resourceChart.data.datasets[1].borderColor = ramColor;
        if (this.resourceChart.options.scales && this.resourceChart.options.scales.yRam) {
          this.resourceChart.options.scales.yRam.ticks.color = ramColor;
        }
        this.resourceChart.update("none");
      }
    }

    /**
     * Synchronize Dark/Light palette colors across mounted Chart.js instances.
     * @param {boolean} isDark
     */
    setTheme(isDark) {
      this.isDark = Boolean(isDark);
      const pal = this._palette(this.isDark);

      if (this.latencyChart) {
        const ds = this.latencyChart.data.datasets;
        ds[0].borderColor = pal.emerald;
        ds[1].borderColor = pal.amber;
        ds[2].borderColor = pal.rose;
        ds[3].borderColor = pal.cyan;

        const opts = this.latencyChart.options;
        opts.plugins.legend.labels.color = pal.legend;
        opts.plugins.tooltip.backgroundColor = pal.tooltipBg;
        opts.plugins.tooltip.borderColor = pal.tooltipBorder;
        opts.plugins.tooltip.titleColor = pal.tooltipText;
        opts.plugins.tooltip.bodyColor = pal.tooltipText;
        opts.scales.x.grid.color = pal.grid;
        opts.scales.x.ticks.color = pal.tick;
        opts.scales.yMs.grid.color = pal.grid;
        opts.scales.yMs.ticks.color = pal.tick;
        opts.scales.yRps.ticks.color = pal.cyan;
        this.latencyChart.update("none");
      }

      if (this.resourceChart) {
        const data = extractSeries(this.lastSeries);
        const ramColor = this._ramStrokeColor(data.ram, pal);
        const ds = this.resourceChart.data.datasets;
        ds[0].borderColor = pal.cyan;
        ds[1].borderColor = ramColor;

        const opts = this.resourceChart.options;
        opts.plugins.legend.labels.color = pal.legend;
        opts.plugins.tooltip.backgroundColor = pal.tooltipBg;
        opts.plugins.tooltip.borderColor = pal.tooltipBorder;
        opts.plugins.tooltip.titleColor = pal.tooltipText;
        opts.plugins.tooltip.bodyColor = pal.tooltipText;
        opts.scales.x.grid.color = pal.grid;
        opts.scales.x.ticks.color = pal.tick;
        opts.scales.yCpu.grid.color = pal.grid;
        opts.scales.yCpu.ticks.color = pal.cyan;
        opts.scales.yRam.ticks.color = ramColor;
        this.resourceChart.update("none");
      }
    }

    /**
     * Destroy all mounted Chart.js instances and release canvas references.
     */
    dispose() {
      this._destroyChart(this.latencyChart);
      this._destroyChart(this.resourceChart);
      this.latencyChart = null;
      this.resourceChart = null;
      this.latencyCanvas = null;
      this.resourceCanvas = null;
    }
  }

  window.LocalProdChartManager = LocalProdChartManager;
  window.LocalProdCharts = new LocalProdChartManager();
})();
