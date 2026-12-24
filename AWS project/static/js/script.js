/* ==========================================================================
   StyleLane Inventory Management Cloud Application
   Shared Frontend Utilities & API Helpers
   ========================================================================== */

const StyleLane = (() => {
  const escMap = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };

  function esc(val) {
    return String(val ?? "").replace(/[&<>"']/g, (ch) => escMap[ch]);
  }

  function fmtCurrency(num) {
    const n = Number(num || 0);
    return new Intl.NumberFormat("en-US", {
      style: "currency",
      currency: "USD",
      maximumFractionDigits: n % 1 === 0 ? 0 : 2,
    }).format(n);
  }

  function fmtNumber(num) {
    return new Intl.NumberFormat("en-US").format(Number(num || 0));
  }

  function fmtDateTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      return d.toLocaleString("en-US", {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return String(iso);
    }
  }

  function toast(message, type = "info", durationMs = 4200) {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateX(14px)";
      el.style.transition = "all 0.2s ease";
      setTimeout(() => el.remove(), 220);
    }, durationMs);
  }

  async function api(url, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    };
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
    }
    let res;
    try {
      res = await fetch(url, opts);
    } catch {
      const err = new Error("Network error. Verify the Flask server is running.");
      toast(err.message, "error");
      throw err;
    }
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.add("open");
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.classList.remove("open");
  }

  function stockBadge(status) {
    if (status === "out_of_stock") {
      return '<span class="badge badge-danger">Out of Stock</span>';
    }
    if (status === "low_stock") {
      return '<span class="badge badge-warn">Low Stock</span>';
    }
    return '<span class="badge badge-ok">In Stock</span>';
  }

  function shipmentBadge(status) {
    const map = {
      pending: ["badge-neutral", "Pending"],
      packed: ["badge-info", "Packed"],
      in_transit: ["badge-accent", "In Transit"],
      delivered: ["badge-ok", "Delivered"],
      cancelled: ["badge-danger", "Cancelled"],
    };
    const [cls, label] = map[status] || ["badge-neutral", status];
    return `<span class="badge ${cls}">${esc(label)}</span>`;
  }

  function priorityBadge(priority) {
    const map = {
      urgent: "badge-danger",
      express: "badge-warn",
      standard: "badge-neutral",
    };
    const cls = map[priority] || "badge-neutral";
    return `<span class="badge ${cls}">${esc(String(priority || "standard").toUpperCase())}</span>`;
  }

  function severityBadge(sev) {
    if (sev === "critical") return '<span class="badge badge-danger">Critical</span>';
    if (sev === "warning") return '<span class="badge badge-warn">Warning</span>';
    return '<span class="badge badge-info">Info</span>';
  }

  function snsBadge(status) {
    if (status === "published") return '<span class="badge badge-ok">SNS Published</span>';
    if (status === "failed") return '<span class="badge badge-danger">SNS Failed</span>';
    return '<span class="badge badge-neutral">SNS Simulated</span>';
  }

  function roleBadge(role) {
    const map = {
      admin: ["badge-dark", "Admin"],
      store_manager: ["badge-accent", "Store Manager"],
      warehouse_lead: ["badge-info", "Warehouse Lead"],
      associate: ["badge-neutral", "Associate"],
    };
    const [cls, label] = map[role] || ["badge-neutral", role];
    return `<span class="badge ${cls}">${esc(label)}</span>`;
  }

  function hasPerm(perm) {
    const perms = window.STYLELANE_CTX?.permissions || [];
    return perms.includes(perm);
  }

  function user() {
    return window.STYLELANE_CTX?.user || null;
  }

  async function refreshAlertBadge() {
    const badge = document.getElementById("sidebar-alert-badge");
    if (!badge) return;
    try {
      const data = await fetch("/api/dashboard/summary", { credentials: "same-origin" }).then((r) => r.json());
      const count = data?.kpis?.open_alerts || 0;
      badge.textContent = String(count);
      badge.style.display = count > 0 ? "inline-block" : "none";
    } catch {
      /* ignore silent badge refresh */
    }
  }

  async function logout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
      window.location.href = "/login";
    } catch (e) {
      toast(e.message, "error");
    }
  }

  function initShell() {
    const toggle = document.getElementById("menu-toggle");
    const sidebar = document.getElementById("sidebar");
    const overlay = document.getElementById("sidebar-overlay");
    if (toggle && sidebar && overlay) {
      toggle.addEventListener("click", () => {
        sidebar.classList.toggle("open");
        overlay.classList.toggle("open");
      });
      overlay.addEventListener("click", () => {
        sidebar.classList.remove("open");
        overlay.classList.remove("open");
      });
    }

    document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
      backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) backdrop.classList.remove("open");
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.querySelectorAll(".modal-backdrop.open").forEach((m) => m.classList.remove("open"));
      }
    });

    const logoutBtn = document.getElementById("btn-logout");
    if (logoutBtn) logoutBtn.addEventListener("click", logout);

    // Tab switching helper
    document.querySelectorAll(".tabs .tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        const container = btn.closest("[data-tabs-scope]") || document;
        container.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        container.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const panel = document.getElementById(target);
        if (panel) panel.classList.add("active");
      });
    });
  }

  document.addEventListener("DOMContentLoaded", initShell);

  return {
    esc,
    fmtCurrency,
    fmtNumber,
    fmtDateTime,
    toast,
    api,
    openModal,
    closeModal,
    stockBadge,
    shipmentBadge,
    priorityBadge,
    severityBadge,
    snsBadge,
    roleBadge,
    hasPerm,
    user,
    refreshAlertBadge,
    logout,
  };
})();
