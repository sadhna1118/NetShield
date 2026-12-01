/* NetShield Interactive SOC Frontend (Strict CSP Compliant, Zero innerHTML on untrusted data) */

(function () {
  "use strict";

  const SEVERITY_COLORS = {
    Critical: "#ef4444",
    High: "#f97316",
    Medium: "#eab308",
    Low: "#3b82f6",
    Informational: "#64748b",
  };

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showToast(message, isError) {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = isError ? "toast toast-error" : "toast";
    toast.textContent = message;
    container.appendChild(toast);
    window.setTimeout(() => {
      toast.remove();
    }, 4200);
  }

  /* --------------------------------------------------------------
   * Interactive HTML5 Canvas Charts (With Hover Tooltip in Canvas)
   * -------------------------------------------------------------- */
  function drawSeverityDonut(canvas, counts, hoverLabel) {
    if (!canvas || !canvas.getContext) return [];
    const ctx = canvas.getContext("2d");
    const width = canvas.width;
    const height = canvas.height;
    ctx.clearRect(0, 0, width, height);

    const order = ["Critical", "High", "Medium", "Low", "Informational"];
    const entries = order.map((k) => ({
      label: k,
      value: Number((counts && counts[k]) || 0),
      color: SEVERITY_COLORS[k],
    }));

    const total = entries.reduce((acc, item) => acc + item.value, 0);
    const cx = width / 2;
    const cy = height / 2;
    const outerRadius = Math.min(width, height) * 0.39;
    const innerRadius = outerRadius * 0.58;

    if (total === 0) {
      ctx.beginPath();
      ctx.arc(cx, cy, outerRadius, 0, Math.PI * 2);
      ctx.strokeStyle = "#1e2f4f";
      ctx.lineWidth = outerRadius - innerRadius;
      ctx.stroke();

      ctx.fillStyle = "#94a3b8";
      ctx.font = "600 13px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No Findings Yet", cx, cy);
      return [];
    }

    const slices = [];
    let startAngle = -Math.PI / 2;
    entries.forEach((entry) => {
      if (entry.value <= 0) return;
      const sliceAngle = (entry.value / total) * Math.PI * 2;
      const endAngle = startAngle + sliceAngle;
      const isHovered = hoverLabel === entry.label;
      const rOuter = isHovered ? outerRadius + 5 : outerRadius;

      ctx.beginPath();
      ctx.arc(cx, cy, rOuter, startAngle, endAngle);
      ctx.arc(cx, cy, innerRadius, endAngle, startAngle, true);
      ctx.closePath();
      ctx.fillStyle = entry.color;
      ctx.fill();

      slices.push({
        label: entry.label,
        value: entry.value,
        startAngle,
        endAngle,
        cx,
        cy,
        innerRadius,
        outerRadius: rOuter,
      });
      startAngle = endAngle;
    });

    const hoveredSlice = slices.find((s) => s.label === hoverLabel);
    ctx.fillStyle = "#f8fafc";
    ctx.font = "700 22px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(String(hoveredSlice ? hoveredSlice.value : total), cx, cy - 8);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "600 11px Segoe UI, sans-serif";
    ctx.fillText(hoveredSlice ? hoveredSlice.label : "Total Findings", cx, cy + 12);

    return slices;
  }

  function drawTopPortsChart(canvas, topPorts, hoverIndex) {
    if (!canvas || !canvas.getContext) return [];
    const ctx = canvas.getContext("2d");
    const width = canvas.width;
    const height = canvas.height;
    ctx.clearRect(0, 0, width, height);

    if (!Array.isArray(topPorts) || topPorts.length === 0) {
      ctx.fillStyle = "#94a3b8";
      ctx.font = "600 13px Segoe UI, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("Run a Port or VAPT Scan to visualize open ports", width / 2, height / 2);
      return [];
    }

    const items = topPorts.slice(0, 6);
    const maxVal = Math.max(...items.map((i) => Number(i.count || 0)), 1);
    const barHeight = 24;
    const gap = 12;
    const leftPad = 155;
    const rightPad = 42;
    const chartWidth = Math.max(width - leftPad - rightPad, 60);
    const bars = [];

    items.forEach((item, idx) => {
      const y = 16 + idx * (barHeight + gap);
      const val = Number(item.count || 0);
      const barW = Math.max((val / maxVal) * chartWidth, 8);
      const isHovered = hoverIndex === idx;

      ctx.fillStyle = isHovered ? "#ffffff" : "#cbd5e1";
      ctx.font = "500 12px Consolas, monospace";
      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.fillText(String(item.label || "").slice(0, 21), leftPad - 10, y + barHeight / 2);

      ctx.fillStyle = "#132038";
      ctx.fillRect(leftPad, y, chartWidth, barHeight);

      ctx.fillStyle = isHovered ? "#38bdf8" : "#06b6d4";
      ctx.fillRect(leftPad, y, barW, barHeight);

      ctx.fillStyle = "#f8fafc";
      ctx.font = "700 12px Segoe UI, sans-serif";
      ctx.textAlign = "left";
      ctx.fillText(String(val), leftPad + barW + 8, y + barHeight / 2);

      bars.push({ x: leftPad, y, w: chartWidth, h: barHeight, item, idx });
    });

    return bars;
  }

  function initDashboardCharts() {
    const sevCanvas = document.getElementById("severityChart");
    const portsCanvas = document.getElementById("portsChart");
    if (!sevCanvas && !portsCanvas) return;

    const scanId = (sevCanvas || portsCanvas).getAttribute("data-scan-id") || "";
    const query = scanId ? `?scan_id=${encodeURIComponent(scanId)}` : "";

    fetch(`/api/metrics${query}`, { credentials: "same-origin" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!data) return;

        let slices = drawSeverityDonut(sevCanvas, data.severity_counts, null);
        let bars = drawTopPortsChart(portsCanvas, data.top_ports, -1);

        if (sevCanvas) {
          sevCanvas.addEventListener("mousemove", function (evt) {
            const rect = sevCanvas.getBoundingClientRect();
            const scaleX = sevCanvas.width / rect.width;
            const scaleY = sevCanvas.height / rect.height;
            const mx = (evt.clientX - rect.left) * scaleX;
            const my = (evt.clientY - rect.top) * scaleY;

            let hitLabel = null;
            for (const s of slices) {
              const dx = mx - s.cx;
              const dy = my - s.cy;
              const dist = Math.hypot(dx, dy);
              if (dist >= s.innerRadius && dist <= s.outerRadius) {
                let ang = Math.atan2(dy, dx);
                if (ang < -Math.PI / 2) ang += Math.PI * 2;
                if (ang >= s.startAngle && ang <= s.endAngle) {
                  hitLabel = s.label;
                  break;
                }
              }
            }
            slices = drawSeverityDonut(sevCanvas, data.severity_counts, hitLabel);
          });

          sevCanvas.addEventListener("mouseleave", function () {
            slices = drawSeverityDonut(sevCanvas, data.severity_counts, null);
          });
        }

        if (portsCanvas) {
          portsCanvas.addEventListener("mousemove", function (evt) {
            const rect = portsCanvas.getBoundingClientRect();
            const scaleX = portsCanvas.width / rect.width;
            const scaleY = portsCanvas.height / rect.height;
            const mx = (evt.clientX - rect.left) * scaleX;
            const my = (evt.clientY - rect.top) * scaleY;

            let hitIdx = -1;
            for (const b of bars) {
              if (mx >= b.x && mx <= b.x + b.w && my >= b.y && my <= b.y + b.h) {
                hitIdx = b.idx;
                break;
              }
            }
            bars = drawTopPortsChart(portsCanvas, data.top_ports, hitIdx);
          });

          portsCanvas.addEventListener("mouseleave", function () {
            bars = drawTopPortsChart(portsCanvas, data.top_ports, -1);
          });
        }
      })
      .catch(() => {
        drawSeverityDonut(sevCanvas, {}, null);
        drawTopPortsChart(portsCanvas, [], -1);
      });
  }

  /* --------------------------------------------------------------
   * Interactive Scan Form (Preset Chips + Live AJAX Progress)
   * -------------------------------------------------------------- */
  function initPresetChips() {
    document.querySelectorAll("[data-fill-target]").forEach((btn) => {
      btn.addEventListener("click", function () {
        const input = document.getElementById("target");
        if (input) {
          input.value = btn.getAttribute("data-fill-target") || "";
          input.focus();
        }
      });
    });

    document.querySelectorAll("[data-fill-ports]").forEach((btn) => {
      btn.addEventListener("click", function () {
        const input = document.getElementById("ports");
        if (input) {
          input.value = btn.getAttribute("data-fill-ports") || "";
          input.focus();
        }
      });
    });
  }

  function initInteractiveScanForms() {
    document.querySelectorAll("form.scan-launch-form").forEach((form) => {
      form.addEventListener("submit", function (evt) {
        evt.preventDefault();

        const btn = form.querySelector('button[type="submit"]');
        const errorBox = form.querySelector(".scan-inline-error");
        const progressPanel = form.querySelector(".scan-progress-panel");
        const progressFill = form.querySelector(".progress-fill");
        const progressText = form.querySelector(".progress-status-text");
        const stages = form.querySelectorAll(".stage-pill");

        if (errorBox) {
          errorBox.classList.add("hidden");
          errorBox.textContent = "";
        }

        const targetVal = (form.querySelector('[name="target"]') || {}).value || "";
        const portsVal = (form.querySelector('[name="ports"]') || {}).value || "common";
        const scanTypeVal = (form.querySelector('[name="scan_type"]') || {}).value || "full_vapt";
        const authChecked = Boolean((form.querySelector('[name="authorization_confirmed"]') || {}).checked);
        const nvdChecked = Boolean((form.querySelector('[name="enable_nvd"]') || {}).checked);

        if (!authChecked) {
          if (errorBox) {
            errorBox.textContent = "Authorization checkbox must be confirmed before running a scan.";
            errorBox.classList.remove("hidden");
          }
          showToast("Confirm target authorization first.", true);
          return;
        }

        if (btn) {
          btn.disabled = true;
          btn.textContent = "Scanning...";
        }

        let stageIdx = 0;
        if (progressPanel) progressPanel.classList.remove("hidden");
        const setStageWidth = (idx) => {
          if (!progressFill) return;
          progressFill.classList.remove("step-1", "step-2", "step-3", "step-4", "step-5");
          progressFill.classList.add(`step-${Math.min(idx + 1, 5)}`);
        };
        setStageWidth(0);

        const stageTimer = window.setInterval(() => {
          stages.forEach((el, idx) => {
            el.classList.toggle("done", idx < stageIdx);
            el.classList.toggle("active", idx === stageIdx);
          });
          setStageWidth(stageIdx);
          if (stageIdx < stages.length - 1) stageIdx += 1;
        }, 420);

        fetch("/api/scan", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify({
            target: targetVal,
            ports: portsVal,
            scan_type: scanTypeVal,
            authorization_confirmed: authChecked,
            enable_nvd: nvdChecked,
          }),
        })
          .then(async (res) => {
            const payload = await res.json().catch(() => ({}));
            return { ok: res.ok, payload };
          })
          .then(({ ok, payload }) => {
            window.clearInterval(stageTimer);
            if (!ok || payload.status !== "ok") {
              const errMsg = payload.error || "Scan rejected or failed safely.";
              if (progressPanel) progressPanel.classList.add("hidden");
              if (errorBox) {
                errorBox.textContent = errMsg;
                errorBox.classList.remove("hidden");
              }
              showToast(errMsg, true);
              if (btn) {
                btn.disabled = false;
                btn.textContent = "Run Authorized Scan";
              }
              return;
            }

            stages.forEach((el) => {
              el.classList.remove("active");
              el.classList.add("done");
            });
            if (progressFill) {
              progressFill.classList.remove("step-1", "step-2", "step-3", "step-4");
              progressFill.classList.add("step-5");
            }
            if (progressText) {
              progressText.textContent = `Scan #${payload.scan.id} complete! Loading findings...`;
            }
            showToast(`Scan #${payload.scan.id} completed on ${payload.scan.normalized_target}.`, false);

            const redirectUrl = new URL(window.location.href);
            redirectUrl.searchParams.set("scan_id", String(payload.scan.id));
            window.setTimeout(() => {
              window.location.assign(redirectUrl.toString());
            }, 350);
          })
          .catch(() => {
            window.clearInterval(stageTimer);
            if (progressPanel) progressPanel.classList.add("hidden");
            if (btn) {
              btn.disabled = false;
              btn.textContent = "Run Authorized Scan";
            }
            showToast("Network error while communicating with NetShield.", true);
          });
      });
    });
  }

  /* --------------------------------------------------------------
   * Live Table Search, Pill Filters & Scan Switcher
   * -------------------------------------------------------------- */
  function initTableFilters() {
    document.querySelectorAll("[data-table-search]").forEach((input) => {
      const tableId = input.getAttribute("data-table-search");
      const table = tableId ? document.getElementById(tableId) : null;
      if (!table) return;

      const applyFilters = () => {
        const query = (input.value || "").trim().toLowerCase();
        const activePill = document.querySelector(`[data-state-filter-group="${tableId}"].active`);
        const requiredState = activePill ? activePill.getAttribute("data-state-value") : "ALL";

        table.querySelectorAll("tbody tr.filterable-row").forEach((row) => {
          const text = (row.textContent || "").toLowerCase();
          const rowState = row.getAttribute("data-row-state") || "";
          const matchesQuery = !query || text.includes(query);
          const matchesState = requiredState === "ALL" || rowState === requiredState;
          const visible = matchesQuery && matchesState;
          row.classList.toggle("hidden", !visible);

          const detailId = row.getAttribute("data-detail-row");
          if (!visible && detailId) {
            const detailRow = document.getElementById(detailId);
            if (detailRow) detailRow.classList.add("hidden");
          }
        });
      };

      input.addEventListener("input", applyFilters);

      document.querySelectorAll(`[data-state-filter-group="${tableId}"]`).forEach((pill) => {
        pill.addEventListener("click", function () {
          document.querySelectorAll(`[data-state-filter-group="${tableId}"]`).forEach((p) =>
            p.classList.remove("active")
          );
          pill.classList.add("active");
          applyFilters();
        });
      });
    });

    const switcher = document.getElementById("scanSwitcher");
    if (switcher) {
      switcher.addEventListener("change", function () {
        const nextUrl = new URL(window.location.href);
        if (switcher.value) {
          nextUrl.searchParams.set("scan_id", switcher.value);
        } else {
          nextUrl.searchParams.delete("scan_id");
        }
        window.location.assign(nextUrl.toString());
      });
    }
  }

  /* --------------------------------------------------------------
   * Remediation Drawer / Modal, Copy Buttons & Delete Confirmation
   * -------------------------------------------------------------- */
  function initModalsAndRemediation() {
    document.querySelectorAll(".toggle-remediation-btn").forEach((btn) => {
      btn.addEventListener("click", function () {
        const targetId = btn.getAttribute("data-target");
        const box = targetId ? document.getElementById(targetId) : null;
        if (!box) return;
        box.classList.toggle("hidden");
        btn.textContent = box.classList.contains("hidden")
          ? "View Remediation"
          : "Hide Remediation";
      });
    });

    document.querySelectorAll("[data-copy-text]").forEach((btn) => {
      btn.addEventListener("click", function () {
        const text = btn.getAttribute("data-copy-text") || "";
        if (!text || !navigator.clipboard) {
          showToast("Clipboard unavailable.", true);
          return;
        }
        navigator.clipboard.writeText(text).then(
          () => showToast("Copied remediation steps to clipboard.", false),
          () => showToast("Could not copy text.", true)
        );
      });
    });

    const confirmModal = document.getElementById("confirmDeleteModal");
    const confirmCancel = document.getElementById("confirmDeleteCancel");
    const confirmSubmit = document.getElementById("confirmDeleteSubmit");
    const confirmLabel = document.getElementById("confirmDeleteLabel");
    let pendingForm = null;

    document.querySelectorAll("form.delete-scan-form").forEach((form) => {
      form.addEventListener("submit", function (evt) {
        if (!confirmModal) return;
        evt.preventDefault();
        pendingForm = form;
        const scanLabel = form.getAttribute("data-scan-label") || "this scan";
        if (confirmLabel) {
          confirmLabel.textContent = `Are you sure you want to permanently delete ${scanLabel}?`;
        }
        confirmModal.classList.remove("hidden");
      });
    });

    if (confirmCancel && confirmModal) {
      confirmCancel.addEventListener("click", function () {
        pendingForm = null;
        confirmModal.classList.add("hidden");
      });
    }

    if (confirmSubmit && confirmModal) {
      confirmSubmit.addEventListener("click", function () {
        confirmModal.classList.add("hidden");
        if (pendingForm) {
          const toSubmit = pendingForm;
          pendingForm = null;
          toSubmit.submit();
        }
      });
    }

    document.addEventListener("keydown", function (evt) {
      if (evt.key === "Escape" && confirmModal && !confirmModal.classList.contains("hidden")) {
        pendingForm = null;
        confirmModal.classList.add("hidden");
      }
    });
  }

  function initMobileSidebar() {
    const toggleBtn = document.getElementById("sidebarToggle");
    const sidebar = document.getElementById("appSidebar");
    if (!toggleBtn || !sidebar) return;

    toggleBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initDashboardCharts();
    initPresetChips();
    initInteractiveScanForms();
    initTableFilters();
    initModalsAndRemediation();
    initMobileSidebar();
  });
})();
