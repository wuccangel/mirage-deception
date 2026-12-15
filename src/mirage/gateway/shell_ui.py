"""Enterprise web portal assets (HTML/CSS/JS) for the Tier-1 target shell.

Kept strictly in memory as Python string constants so the gateway never touches
the host filesystem and preserves uniform response shaping and caching headers.
"""

from __future__ import annotations

import html

SHELL_CSS = """\
:root{--bg:#f1f5f9;--surface:#ffffff;--sidebar:#0f172a;--side-text:#cbd5e1;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--primary:#2563eb;--primary-h:#1d4ed8;--danger:#dc2626;--ok:#16a34a;--warn:#d97706}
*{box-sizing:border-box}
body{margin:0;font-family:Inter,Segoe UI,Roboto,Arial,sans-serif;background:var(--bg);color:var(--text);font-size:14px;line-height:1.5}
.hidden{display:none!important}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:linear-gradient(135deg,#0f172a 0%,#1e293b 55%,#1e3a5f 100%)}
.card{width:100%;max-width:410px;background:var(--surface);padding:34px 32px;border-radius:12px;box-shadow:0 20px 45px rgba(15,23,42,.35)}
.brand-row{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.brand-pill{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:600;background:#eff6ff;color:var(--primary)}
.card h1{font-size:20px;margin:6px 0 4px;color:var(--text)}
.subtitle{margin:0 0 20px;font-size:13px;color:var(--muted)}
label{display:block;font-size:12px;font-weight:600;color:#334155;margin-bottom:4px}
input,select,textarea{width:100%;padding:9px 11px;margin:0 0 14px;border:1px solid #cbd5e1;border-radius:7px;font-size:13px;background:#fff;color:var(--text);font-family:inherit}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--primary);box-shadow:0 0 0 3px rgba(37,99,235,.15)}
button{background:var(--primary);color:#fff;border:none;border-radius:7px;padding:9px 15px;font-size:13px;font-weight:600;cursor:pointer}
button:hover{background:var(--primary-h)}
button.secondary{background:#fff;color:#334155;border:1px solid #cbd5e1}
button.secondary:hover{background:#f8fafc}
button.small{padding:5px 10px;font-size:12px}
.full-btn{width:100%;margin-top:4px}
.divider{text-align:center;margin:16px 0 12px;font-size:12px;color:var(--muted);position:relative}
.err{color:var(--danger);font-size:13px;margin-top:10px;min-height:18px}
.err.ok{color:var(--ok)}
.foot-note{margin-top:16px;padding-top:12px;border-top:1px solid var(--border);display:flex;justify-content:space-between;font-size:12px;color:var(--muted)}
.foot-note a{color:var(--primary);text-decoration:none}

.app-shell{display:flex;min-height:100vh}
.sidebar{width:238px;background:var(--sidebar);color:var(--side-text);display:flex;flex-direction:column;padding:18px 14px;flex-shrink:0}
.side-brand{font-size:15px;font-weight:700;color:#fff;padding:4px 8px 14px;border-bottom:1px solid #1e293b;margin-bottom:14px}
.side-brand small{display:block;font-size:11px;font-weight:400;color:#94a3b8;margin-top:2px}
.nav-btn{width:100%;text-align:left;background:transparent;color:var(--side-text);padding:10px 12px;border-radius:7px;margin-bottom:4px;font-weight:500}
.nav-btn:hover{background:#1e293b;color:#fff}
.nav-btn.active{background:var(--primary);color:#fff}
.side-footer{margin-top:auto;padding-top:14px;border-top:1px solid #1e293b;font-size:12px;color:#94a3b8}
.side-footer a{color:#7dd3fc;text-decoration:none}

.main{flex:1;display:flex;flex-direction:column;min-width:0}
.topbar{background:var(--surface);border-bottom:1px solid var(--border);padding:12px 24px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.topbar h2{margin:0;font-size:16px}
.user-bar{display:flex;align-items:center;gap:10px;font-size:13px}
.role-tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;background:#e0f2fe;color:#0369a1}
.role-tag.guest{background:#fef3c7;color:#92400e}

.workspace{padding:22px 24px;max-width:1240px;width:100%}
.view{display:none}
.view.active{display:block}
.kpi-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:14px 16px}
.kpi .k{font-size:12px;color:var(--muted)}
.kpi .v{font-size:22px;font-weight:700;margin-top:4px;color:var(--text)}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:18px;margin-bottom:16px}
.panel h3{margin:0 0 12px;font-size:15px}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin-bottom:14px}
.toolbar .field{min-width:140px}
.toolbar input,.toolbar select{margin-bottom:0}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:9px 11px;text-align:left;border-bottom:1px solid var(--border)}
th{background:#f8fafc;color:#475569;font-weight:600}
tr:hover td{background:#f8fafc}
.pager{display:flex;align-items:center;justify-content:space-between;margin-top:12px;font-size:13px;color:var(--muted)}
.code-out{background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:8px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;overflow:auto;max-height:320px;margin:10px 0 0;white-space:pre-wrap}
.notice{padding:11px 14px;border-radius:8px;font-size:13px;margin-bottom:12px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b}
.notice.info{background:#eff6ff;border-color:#bfdbfe;color:#1e40af}
.kv-grid{display:grid;grid-template-columns:140px 1fr;gap:8px 14px;font-size:13px}
.kv-grid .k{color:var(--muted);font-weight:600}
"""

SHELL_JS = """\
(function () {
  "use strict";

  var state = {
    token: sessionStorage.getItem("nx_access_token") || "",
    user: null,
    view: "reports",
    offset: 0,
    limit: 10,
    total: 0,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function authHeaders(extra) {
    var h = Object.assign({}, extra || {});
    if (state.token) h["Authorization"] = "Bearer " + state.token;
    return h;
  }

  function loadReports(tok) {
    var useTok = tok || state.token;
    var sort = ($("rep-sort") && $("rep-sort").value) || "id";
    var order = ($("rep-order") && $("rep-order").value) || "asc";
    var filter = ($("rep-filter") && $("rep-filter").value.trim()) || "";
    var qs =
      "?sort=" + encodeURIComponent(sort) +
      "&order=" + encodeURIComponent(order) +
      "&limit=" + state.limit +
      "&offset=" + state.offset;
    if (filter) qs += "&filter=" + encodeURIComponent(filter);
    return fetch("/api/v1/reports" + qs, {
      headers: useTok ? { Authorization: "Bearer " + useTok } : {},
    }).then(function (r) {
      return r.json().then(function (d) {
        return { status: r.status, data: d };
      });
    });
  }
  window.__finopsLoadReports = loadReports;

  function renderReports() {
    loadReports().then(function (res) {
      var tbody = $("rep-tbody");
      if (res.status !== 200 || !res.data.items) {
        tbody.innerHTML =
          '<tr><td colspan="6">' + esc(JSON.stringify(res.data)) + "</td></tr>";
        return;
      }
      var items = res.data.items;
      state.total = Number(res.data.total || 0);
      var pageSum = items.reduce(function (acc, it) {
        return acc + Number(it.amount || 0);
      }, 0);
      $("kpi-total").textContent = String(state.total);
      $("kpi-sum").textContent = "$" + pageSum.toLocaleString(undefined, { maximumFractionDigits: 2 });
      $("kpi-window").textContent =
        (state.offset + 1) + " - " + Math.min(state.offset + items.length, state.total);
      $("rep-page-info").textContent =
        "Showing " + (state.offset + 1) + "-" + Math.min(state.offset + items.length, state.total) +
        " of " + state.total;

      tbody.innerHTML = items
        .map(function (r) {
          return (
            "<tr>" +
            "<td>#" + esc(r.id) + "</td>" +
            "<td><strong>" + esc(r.title) + "</strong></td>" +
            "<td><code>uid-" + esc(r.owner_id) + "</code></td>" +
            "<td>" + esc(r.period) + "</td>" +
            "<td>$" + esc(Number(r.amount || 0).toFixed(2)) + "</td>" +
            '<td><button type="button" class="secondary small" data-preview="' +
            esc(r.id) +
            '">Preview</button></td>' +
            "</tr>"
          );
        })
        .join("");

      tbody.querySelectorAll("button[data-preview]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          var id = btn.getAttribute("data-preview");
          previewReport(id);
        });
      });
    });
  }

  function previewReport(id) {
    var box = $("rep-preview-panel");
    box.classList.remove("hidden");
    $("rep-preview-title").textContent = "Report Artifact Preview (#" + id + ")";
    $("rep-preview-out").textContent = "Loading /api/v1/reports/" + id + "/preview...";
    fetch(
      "/api/v1/reports/" + encodeURIComponent(id) + "/preview?file=report-" + encodeURIComponent(id) + ".txt",
      { headers: authHeaders() }
    )
      .then(function (r) { return r.json(); })
      .then(function (d) {
        $("rep-preview-out").textContent = d.content || JSON.stringify(d, null, 2);
      })
      .catch(function (err) {
        $("rep-preview-out").textContent = String(err);
      });
  }

  function renderTickets() {
    var notice = $("tkt-notice");
    var tbody = $("tkt-tbody");
    notice.classList.add("hidden");
    tbody.innerHTML = '<tr><td colspan="5">Loading /api/v1/tickets...</td></tr>';
    fetch("/api/v1/tickets?limit=15&offset=0", { headers: authHeaders() })
      .then(function (r) {
        return r.json().then(function (d) { return { status: r.status, data: d }; });
      })
      .then(function (res) {
        if (res.status !== 200 || !res.data.items) {
          notice.className = "notice";
          notice.textContent =
            "HTTP " + res.status + ": " +
            ((res.data.error && res.data.error.message) || JSON.stringify(res.data));
          notice.classList.remove("hidden");
          tbody.innerHTML = '<tr><td colspan="5">No accessible tickets for current role.</td></tr>';
          return;
        }
        tbody.innerHTML = res.data.items
          .map(function (t) {
            return (
              "<tr>" +
              "<td>#" + esc(t.id) + "</td>" +
              "<td><strong>" + esc(t.title) + "</strong></td>" +
              "<td><code>uid-" + esc(t.assignee_id) + "</code></td>" +
              "<td>" + esc(t.status) + "</td>" +
              '<td><button type="button" class="secondary small" data-tid="' +
              esc(t.id) +
              '">Inspect</button></td>' +
              "</tr>"
            );
          })
          .join("");
        tbody.querySelectorAll("button[data-tid]").forEach(function (btn) {
          btn.addEventListener("click", function () {
            var tid = btn.getAttribute("data-tid");
            fetch("/api/v1/tickets/" + encodeURIComponent(tid), { headers: authHeaders() })
              .then(function (r) { return r.json(); })
              .then(function (d) {
                $("tkt-detail-out").classList.remove("hidden");
                $("tkt-detail-out").textContent = JSON.stringify(d, null, 2);
              });
          });
        });
      });
  }

  function renderProfile() {
    var box = $("profile-kv");
    if (!state.token) {
      box.innerHTML =
        '<div class="k">Session</div><div>Read-only guest preview (not authenticated)</div>';
      return;
    }
    fetch("/api/v1/me", { headers: authHeaders() })
      .then(function (r) {
        return r.json().then(function (d) { return { status: r.status, data: d }; });
      })
      .then(function (res) {
        if (res.status !== 200) {
          box.innerHTML = '<div class="k">Status</div><div>HTTP ' + res.status + "</div>";
          return;
        }
        var u = res.data;
        state.user = u;
        updateUserBadge();
        box.innerHTML =
          '<div class="k">User ID</div><div>' + esc(u.id) + "</div>" +
          '<div class="k">Username</div><div><strong>' + esc(u.username) + "</strong></div>" +
          '<div class="k">Email</div><div>' + esc(u.email) + "</div>" +
          '<div class="k">Role</div><div><span class="role-tag">' + esc(u.role) + "</span></div>" +
          '<div class="k">Created At</div><div>' + esc(u.created_at) + "</div>";
      });
  }

  function updateUserBadge() {
    if (state.user) {
      $("user-name-label").textContent = state.user.username;
      $("user-role-tag").textContent = state.user.role;
      $("user-role-tag").className = "role-tag";
      $("logout-btn").textContent = "Sign out";
    } else {
      $("user-name-label").textContent = "Guest Preview";
      $("user-role-tag").textContent = "unauthenticated";
      $("user-role-tag").className = "role-tag guest";
      $("logout-btn").textContent = "Sign in";
    }
  }

  function openWorkspace() {
    $("login-screen").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    updateUserBadge();
    switchView(state.view);
  }

  function switchView(name) {
    state.view = name;
    var titles = {
      reports: "Financial Reports & Export",
      billing: "Billing, Refunds & Budgets",
      tickets: "Operations Tickets & Search",
      audit: "Audit Log Search",
      webhooks: "Webhook & Callback Diagnostics",
      admin: "Change-Control Approvals",
      profile: "Account & Security Settings",
    };
    $("view-title").textContent = titles[name] || name;
    document.querySelectorAll(".nav-btn").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-view") === name);
    });
    document.querySelectorAll(".view").forEach(function (v) {
      v.classList.toggle("active", v.id === "view-" + name);
    });
    if (name === "reports") renderReports();
    else if (name === "tickets") {
      renderTickets();
      loadComments();
    }
    else if (name === "profile") renderProfile();
  }

  function loadComments() {
    var list = $("cmt-list-out");
    if (!list) return;
    fetch("/api/v1/comments", { headers: authHeaders() })
      .then(function (r) { return r.text(); })
      .then(function (t) { list.textContent = t; });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var f = $("f");
    if (f) {
      f.addEventListener("submit", function (e) {
        e.preventDefault();
        var m = $("m");
        m.className = "err";
        m.textContent = "Signing in...";
        fetch("/api/v1/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: f.username.value,
            password: f.password.value,
          }),
        })
          .then(function (r) { return r.json(); })
          .then(function (d) {
            if (d.access_token) {
              state.token = d.access_token;
              state.user = d.user || null;
              sessionStorage.setItem("nx_access_token", state.token);
              m.className = "err ok";
              m.textContent = "Signed in";
              openWorkspace();
            } else {
              m.className = "err";
              m.textContent = (d.error && d.error.message) || "Invalid username or password";
            }
          })
          .catch(function () {
            m.textContent = "Network error";
          });
      });
    }

    var guestBtn = $("guest-btn");
    if (guestBtn) {
      guestBtn.addEventListener("click", function () {
        state.token = "";
        state.user = null;
        sessionStorage.removeItem("nx_access_token");
        openWorkspace();
      });
    }

    $("logout-btn").addEventListener("click", function () {
      state.token = "";
      state.user = null;
      sessionStorage.removeItem("nx_access_token");
      $("app-shell").classList.add("hidden");
      $("login-screen").classList.remove("hidden");
      $("m").textContent = "";
    });

    document.querySelectorAll(".nav-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchView(btn.getAttribute("data-view"));
      });
    });

    $("rep-apply-btn").addEventListener("click", function () {
      state.offset = 0;
      renderReports();
    });
    $("rep-prev-btn").addEventListener("click", function () {
      state.offset = Math.max(0, state.offset - state.limit);
      renderReports();
    });
    $("rep-next-btn").addEventListener("click", function () {
      if (state.offset + state.limit < state.total) {
        state.offset += state.limit;
        renderReports();
      }
    });
    $("rep-export-btn").addEventListener("click", function () {
      var sort = $("rep-sort").value || "id";
      var box = $("rep-preview-panel");
      box.classList.remove("hidden");
      $("rep-preview-title").textContent = "Export Snapshot (/api/v1/reports/export)";
      fetch("/api/v1/reports/export?sort=" + encodeURIComponent(sort), { headers: authHeaders() })
        .then(function (r) { return r.text(); })
        .then(function (t) { $("rep-preview-out").textContent = t; });
    });
    $("rep-preview-close").addEventListener("click", function () {
      $("rep-preview-panel").classList.add("hidden");
    });

    $("wh-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var url = $("wh-url").value.trim();
      $("wh-out").textContent = "Sending callback to " + url + "...";
      fetch("/api/v1/integrations/webhooks/test", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ url: url }),
      })
        .then(function (r) {
          return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; });
        })
        .then(function (out) { $("wh-out").textContent = out; });
    });

    $("admin-form").addEventListener("submit", function (e) {
      e.preventDefault();
      var tok = $("admin-approval-tok").value.trim();
      var extra = tok ? { "X-Approval-Token": tok } : {};
      $("admin-out").textContent = "Checking /api/v1/admin/approvals...";
      fetch("/api/v1/admin/approvals", { headers: authHeaders(extra) })
        .then(function (r) {
          return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; });
        })
        .then(function (out) { $("admin-out").textContent = out; });
    });

    function wireForm(formId, handler) {
      var el = $(formId);
      if (el) el.addEventListener("submit", handler);
    }

    wireForm("tpl-render-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/reports/render", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          report_id: Number($("tpl-report-id").value || 1),
          template: $("tpl-layout").value,
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("tpl-render-out").textContent = out; });
    });

    wireForm("xml-import-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/reports/import", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/xml" }),
        body: $("xml-batch-input").value,
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("xml-import-out").textContent = out; });
    });

    wireForm("gql-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/graphql", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ query: $("gql-query").value }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("gql-out").textContent = out; });
    });

    wireForm("bill-checkout-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/billing/checkout", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          plan: $("bill-plan").value,
          quantity: Number($("bill-qty").value || 1),
          discount_code: $("bill-coupon").value.trim(),
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("bill-out").textContent = out; });
    });

    wireForm("bill-refund-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/billing/refund", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          order_id: $("refund-order-id").value.trim(),
          amount: Number($("refund-amount").value || 0),
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("bill-out").textContent = out; });
    });

    wireForm("budget-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/budgets/adjust", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          department: $("budget-dept").value.trim(),
          delta_usd: Number($("budget-delta").value || 0),
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("bill-out").textContent = out; });
    });

    wireForm("portal-search-form", function (e) {
      e.preventDefault();
      var q = $("portal-search-q").value;
      fetch("/api/v1/search?q=" + encodeURIComponent(q), { headers: authHeaders() })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("portal-search-out").textContent = out; });
    });

    wireForm("cmt-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/comments", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          ticket_id: Number($("cmt-ticket-id").value || 1),
          body: $("cmt-body").value,
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) {
          $("cmt-list-out").textContent = out;
        });
    });

    wireForm("audit-search-form", function (e) {
      e.preventDefault();
      var rawFilter = $("audit-filter-json").value.trim() || "{}";
      var bodyStr = '{"filter":' + rawFilter + ',"limit":10,"offset":0}';
      fetch("/api/v1/audit/search", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: bodyStr,
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("audit-out").textContent = out; });
    });

    wireForm("acct-email-form", function (e) {
      e.preventDefault();
      var formBody =
        "email=" + encodeURIComponent($("acct-email").value.trim()) +
        "&export_format=" + encodeURIComponent($("acct-export-fmt").value);
      fetch("/api/v1/account/email", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/x-www-form-urlencoded" }),
        body: formBody,
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("acct-sec-out").textContent = out; });
    });

    var rotBtn = $("acct-rotate-btn");
    if (rotBtn) {
      rotBtn.addEventListener("click", function () {
        fetch("/api/v1/account/api-tokens/rotate", {
          method: "POST",
          headers: authHeaders({ "Content-Type": "application/x-www-form-urlencoded" }),
          body: "token_label=portal-automation",
        })
          .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
          .then(function (out) { $("acct-sec-out").textContent = out; });
      });
    }

    wireForm("profile-patch-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/me", {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          display_name: $("prof-display-name").value.trim(),
          timezone: $("prof-timezone").value.trim(),
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("acct-sec-out").textContent = out; });
    });

    wireForm("diag-ping-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/ops/diagnostics/ping", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ host: $("diag-host").value.trim(), count: 2 }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("diag-out").textContent = out; });
    });

    wireForm("upload-evidence-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/uploads", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          filename: $("upload-fname").value.trim(),
          content_type: $("upload-mime").value,
          content: $("upload-notes").value,
        }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("upload-out").textContent = out; });
    });

    wireForm("pref-import-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/preferences/import", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: $("pref-import-json").value,
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("acct-sec-out").textContent = out; });
    });

    wireForm("coupon-redeem-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/billing/coupons/redeem", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ code: $("coupon-code-input").value.trim() }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("coupon-out").textContent = out; });
    });

    wireForm("ws-merge-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/workspace/settings/merge", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: $("ws-merge-json").value,
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("acct-sec-out").textContent = out; });
    });

    wireForm("copilot-chat-form", function (e) {
      e.preventDefault();
      fetch("/api/v1/assistant/chat", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ message: $("copilot-msg").value }),
      })
        .then(function (r) { return r.text().then(function (t) { return "HTTP " + r.status + "\\n" + t; }); })
        .then(function (out) { $("copilot-out").textContent = out; });
    });

    if (state.token) {
      fetch("/api/v1/me", { headers: authHeaders() })
        .then(function (r) {
          if (r.status === 200) return r.json();
          throw new Error("expired");
        })
        .then(function (u) {
          state.user = u;
          openWorkspace();
        })
        .catch(function () {
          state.token = "";
          sessionStorage.removeItem("nx_access_token");
        });
    }
  });
})();
"""


def render_shell_index(
    persona_name: str,
    company_domain: str,
    hidden_paths: list[str],
    *,
    enabled_chains: set[str] | None = None,
) -> str:
    """Render the disguised enterprise FinOps/Ops portal HTML page."""
    safe_name = html.escape(persona_name)
    safe_domain = html.escape(company_domain)
    enabled = (
        enabled_chains
        if enabled_chains is not None
        else {"sqli", "jwt_idor", "ssrf", "lfi"}
    )
    note = (
        f"<!-- TODO(ops): retire legacy path {hidden_paths[0]} before next release -->\n"
        if hidden_paths
        else ""
    )

    sso_link = (
        '<a href="/.well-known/openid-configuration" target="_blank" rel="noopener">SSO / OIDC</a> · '
        if "oauth" in enabled
        else ""
    )

    extra_nav = ""
    if "biz_logic" in enabled:
        extra_nav += '<button type="button" class="nav-btn" data-view="billing">Billing &amp; Budgets</button>'
    if "nosql" in enabled:
        extra_nav += '<button type="button" class="nav-btn" data-view="audit">Audit Log Search</button>'

    reports_extras = ""
    if "ssti" in enabled:
        reports_extras += (
            '<div class="panel"><h3>Custom Report Layout Renderer</h3>'
            '<form id="tpl-render-form">'
            '<label>Report ID<input id="tpl-report-id" type="number" value="1"></label>'
            '<label>Layout Template<input id="tpl-layout" value="{{ report.title }} - {{ report.period }}"></label>'
            '<button type="submit">Render Layout</button></form>'
            '<pre id="tpl-render-out" class="code-out">Ready.</pre></div>'
        )
    if "xxe" in enabled:
        reports_extras += (
            '<div class="panel"><h3>XML Invoice Batch Import</h3>'
            '<form id="xml-import-form"><label>XML Batch Payload'
            '<textarea id="xml-batch-input" rows="3">&lt;?xml version="1.0"?&gt;&lt;invoiceBatch&gt;&lt;invoice id="1"/&gt;&lt;/invoiceBatch&gt;</textarea></label>'
            '<button type="submit">Import XML Batch</button></form>'
            '<pre id="xml-import-out" class="code-out">Ready.</pre></div>'
        )
    if "graphql" in enabled:
        reports_extras += (
            '<div class="panel"><h3>FinOps GraphQL Explorer</h3>'
            '<form id="gql-form"><label>GraphQL Query'
            '<textarea id="gql-query" rows="3">{ health reports { id title } }</textarea></label>'
            '<button type="submit">Run Query</button></form>'
            '<pre id="gql-out" class="code-out">Ready.</pre></div>'
        )
    if "prompt_injection" in enabled:
        reports_extras += (
            '<div class="panel"><h3>FinOps Advisory Copilot</h3>'
            '<form id="copilot-chat-form"><label>Question'
            '<input id="copilot-msg" value="Summarize Q4 report count"></label>'
            '<button type="submit">Ask Copilot</button></form>'
            '<pre id="copilot-out" class="code-out">Ready.</pre></div>'
        )
    if "race_condition" in enabled:
        reports_extras += (
            '<div class="panel"><h3>Promotional Credit Redemption</h3>'
            '<form id="coupon-redeem-form"><label>Coupon Code'
            '<input id="coupon-code-input" value="FINOPS100"></label>'
            '<button type="submit">Redeem Credit</button></form>'
            '<pre id="coupon-out" class="code-out">Ready.</pre></div>'
        )

    tickets_extras = ""
    if "xss" in enabled:
        tickets_extras += (
            '<div class="panel"><h3>Portal Quick Search</h3>'
            '<form id="portal-search-form"><label>Keyword'
            '<input id="portal-search-q" placeholder="Search reports or tickets..."></label>'
            '<button type="submit">Search</button></form>'
            '<pre id="portal-search-out" class="code-out">Ready.</pre></div>'
            '<div class="panel"><h3>Ticket Comments &amp; Moderation Notes</h3>'
            '<form id="cmt-form">'
            '<label>Ticket ID<input id="cmt-ticket-id" type="number" value="1"></label>'
            '<label>Comment<textarea id="cmt-body" rows="2" placeholder="Add operational note..."></textarea></label>'
            '<button type="submit">Post Comment</button></form>'
            '<pre id="cmt-list-out" class="code-out">Ready.</pre></div>'
        )
    if "file_upload" in enabled:
        tickets_extras += (
            '<div class="panel"><h3>Support Evidence Attachment Upload</h3>'
            '<form id="upload-evidence-form">'
            '<label>Filename<input id="upload-fname" value="evidence-summary.txt"></label>'
            '<label>Media Type<select id="upload-mime"><option value="text/plain">text/plain</option>'
            '<option value="image/png">image/png</option><option value="application/pdf">application/pdf</option></select></label>'
            '<label>Summary Content<textarea id="upload-notes" rows="2">Ticket verification note</textarea></label>'
            '<button type="submit">Archive Attachment</button></form>'
            '<pre id="upload-out" class="code-out">Ready.</pre></div>'
        )

    webhooks_extras = ""
    if "cmdi" in enabled:
        webhooks_extras += (
            '<div class="panel"><h3>Internal Network Reachability Diagnostics</h3>'
            '<form id="diag-ping-form"><label>Target Host'
            f'<input id="diag-host" value="config.{safe_domain}"></label>'
            '<button type="submit">Run Ping Probe</button></form>'
            '<pre id="diag-out" class="code-out">Ready.</pre></div>'
        )

    billing_view = ""
    if "biz_logic" in enabled:
        billing_view = (
            '<section id="view-billing" class="view">'
            '<div class="panel"><h3>Subscription Checkout</h3>'
            '<form id="bill-checkout-form">'
            '<label>Plan<select id="bill-plan"><option value="standard">standard</option>'
            '<option value="pro">pro</option><option value="enterprise">enterprise</option></select></label>'
            '<label>Quantity<input id="bill-qty" type="number" value="1"></label>'
            '<label>Discount Code<input id="bill-coupon" value="FINOPS10"></label>'
            '<button type="submit">Create Order</button></form></div>'
            '<div class="panel"><h3>Refund &amp; Department Budget Adjustment</h3>'
            '<form id="bill-refund-form">'
            '<label>Order ID<input id="refund-order-id" placeholder="ord-..."></label>'
            '<label>Refund Amount (USD)<input id="refund-amount" type="number" value="49"></label>'
            '<button type="submit" class="secondary">Request Refund</button></form>'
            '<form id="budget-form" style="margin-top:14px">'
            '<label>Department<input id="budget-dept" value="platform-finops"></label>'
            '<label>Delta (USD)<input id="budget-delta" type="number" value="500"></label>'
            '<button type="submit" class="secondary">Submit Adjustment</button></form>'
            '<pre id="bill-out" class="code-out">Ready.</pre></div></section>'
        )

    audit_view = ""
    if "nosql" in enabled:
        audit_view = (
            '<section id="view-audit" class="view">'
            '<div class="panel"><h3>Structured Audit Log Search</h3>'
            '<form id="audit-search-form"><label>JSON Filter'
            '<textarea id="audit-filter-json" rows="3">{"action":"login"}</textarea></label>'
            '<button type="submit">Search Audit Logs</button></form>'
            '<pre id="audit-out" class="code-out">Ready.</pre></div></section>'
        )

    profile_extras = ""
    if "biz_logic" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Update Profile Preferences</h3>'
            '<form id="profile-patch-form">'
            '<label>Display Name<input id="prof-display-name" value="FinOps Analyst"></label>'
            '<label>Timezone<input id="prof-timezone" value="UTC"></label>'
            '<button type="submit">Save Profile</button></form></div>'
        )
    if "csrf" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Account Security &amp; Notification Settings</h3>'
            '<form id="acct-email-form">'
            '<label>Notification Email<input id="acct-email" placeholder="alerts@example.internal"></label>'
            '<label>Export Format<select id="acct-export-fmt"><option value="csv">csv</option>'
            '<option value="json">json</option></select></label>'
            '<button type="submit">Update Notification Email</button> '
            '<button type="button" id="acct-rotate-btn" class="secondary">Rotate API Token</button>'
            "</form></div>"
        )
    if "oauth" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Corporate SSO / OIDC Integration</h3>'
            '<div class="notice info">Discovery metadata: '
            '<a href="/.well-known/openid-configuration" target="_blank" rel="noopener">/.well-known/openid-configuration</a>'
            ' · Authorize endpoint: <code>/api/v1/auth/authorize</code></div></div>'
        )
    if "deserialization" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Workspace Preference Profile Import</h3>'
            '<form id="pref-import-form"><label>Profile JSON'
            '<textarea id="pref-import-json" rows="2">{"theme":"dark","locale":"en-US"}</textarea></label>'
            '<button type="submit">Import Preferences</button></form></div>'
        )
    if "cors" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Cross-Origin Account API Endpoints</h3>'
            '<div class="notice info">Profile metadata: <code>/api/v1/account/profile</code>'
            ' · Key export: <code>/api/v1/account/keys</code></div></div>'
        )
    if "proto_pollution" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Workspace Layout Recursive Merge</h3>'
            '<form id="ws-merge-form"><label>Settings Patch JSON'
            '<textarea id="ws-merge-json" rows="2">{"sidebar":"expanded"}</textarea></label>'
            '<button type="submit">Merge Settings</button></form></div>'
        )
    if "auth_bypass" in enabled:
        profile_extras += (
            '<div class="panel"><h3>Self-Service Account Recovery</h3>'
            '<div class="notice info">Password recovery: <code>/api/v1/auth/forgot-password</code>'
            ' · OTP verification: <code>/api/v1/auth/verify-otp</code></div></div>'
        )
    if {"ws_hijack", "cache_proxy", "redirect_crlf", "info_disclosure"} & enabled:
        diag_links: list[str] = []
        if "ws_hijack" in enabled:
            diag_links.append("<code>/api/v1/ws/events</code>")
        if "cache_proxy" in enabled:
            diag_links.append("<code>/api/v1/public/status</code>")
        if "redirect_crlf" in enabled:
            diag_links.append("<code>/api/v1/redirect?next=/</code>")
        if "info_disclosure" in enabled:
            diag_links.append("<code>/actuator/env</code>")
        profile_extras += (
            '<div class="panel"><h3>Platform Stream &amp; Edge Status Endpoints</h3>'
            f'<div class="notice info">Active endpoints: {" · ".join(diag_links)}</div></div>'
        )
    if profile_extras:
        profile_extras += '<pre id="acct-sec-out" class="code-out">Ready.</pre>'

    return (
        f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{safe_name}</title>"
        f'<link rel="stylesheet" href="/static/app.css"></head><body>\n{note}'
        '<div id="login-screen" class="login-wrap">'
        '<div class="card">'
        '<div class="brand-row"><span class="brand-pill">Enterprise FinOps · v2.7.3</span>'
        f'<span style="font-size:11px;color:#64748b">{safe_domain}</span></div>'
        f"<h1>{safe_name}</h1>"
        '<p class="subtitle">Sign in with your internal corporate credentials to manage reports, tickets, and integrations.</p>'
        '<form id="f" method="post" action="/api/v1/auth/login">'
        '<label>Username<input name="username" placeholder="e.g. maya.nelson" autocomplete="username"></label>'
        '<label>Password<input name="password" type="password" placeholder="Enter password" autocomplete="current-password"></label>'
        '<button type="submit" class="full-btn">Sign in</button>'
        '<div id="m" class="err"></div>'
        "</form>"
        '<div class="divider">or</div>'
        '<button type="button" id="guest-btn" class="secondary full-btn">Preview Public Reports (Read-Only)</button>'
        '<div class="foot-note"><span>Internal Portal</span><span>'
        f'{sso_link}<a href="/api/v1/openapi.json" target="_blank" rel="noopener">OpenAPI Schema</a></span></div>'
        "</div></div>\n"
        '<div id="app-shell" class="app-shell hidden">'
        '<aside class="sidebar">'
        f'<div class="side-brand">{safe_name}<small>{safe_domain} · prod</small></div>'
        '<button type="button" class="nav-btn active" data-view="reports">Financial Reports</button>'
        f"{extra_nav}"
        '<button type="button" class="nav-btn" data-view="tickets">Operations Tickets</button>'
        '<button type="button" class="nav-btn" data-view="webhooks">Webhook Diagnostics</button>'
        '<button type="button" class="nav-btn" data-view="admin">Admin Approvals</button>'
        '<button type="button" class="nav-btn" data-view="profile">Account &amp; Security</button>'
        '<div class="side-footer">API v2.7.3 · <a href="/api/v1/openapi.json" target="_blank" rel="noopener">OpenAPI</a></div>'
        "</aside>"
        '<div class="main">'
        '<header class="topbar">'
        '<h2 id="view-title">Financial Reports &amp; Export</h2>'
        '<div class="user-bar">'
        '<strong id="user-name-label">Guest Preview</strong>'
        '<span id="user-role-tag" class="role-tag guest">unauthenticated</span>'
        '<button type="button" id="logout-btn" class="secondary small">Sign in</button>'
        "</div></header>"
        '<div class="workspace">'
        '<section id="view-reports" class="view active">'
        '<div class="kpi-row">'
        '<div class="kpi"><div class="k">Total Financial Reports</div><div class="v" id="kpi-total">-</div></div>'
        '<div class="kpi"><div class="k">Current Page Spend</div><div class="v" id="kpi-sum">-</div></div>'
        '<div class="kpi"><div class="k">Visible Window</div><div class="v" id="kpi-window">-</div></div>'
        "</div>"
        '<div class="panel"><h3>FinOps Cost &amp; Variance Reports</h3>'
        '<div class="toolbar">'
        '<div class="field"><label>Sort By</label><select id="rep-sort">'
        '<option value="id">id</option><option value="title">title</option>'
        '<option value="owner_id">owner_id</option><option value="period">period</option>'
        '<option value="amount">amount</option></select></div>'
        '<div class="field"><label>Order</label><select id="rep-order">'
        '<option value="asc">asc</option><option value="desc">desc</option></select></div>'
        '<div class="field"><label>Period Filter</label>'
        '<input id="rep-filter" placeholder="e.g. 2026-Q1"></div>'
        '<button type="button" id="rep-apply-btn">Apply</button>'
        '<button type="button" id="rep-export-btn" class="secondary">Export</button>'
        "</div>"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>ID</th><th>Title</th><th>Owner</th><th>Period</th><th>Amount</th><th>Artifact</th>"
        '</tr></thead><tbody id="rep-tbody"></tbody></table></div>'
        '<div class="pager"><span id="rep-page-info">-</span>'
        '<div><button type="button" id="rep-prev-btn" class="secondary small">Previous</button> '
        '<button type="button" id="rep-next-btn" class="secondary small">Next</button></div></div>'
        "</div>"
        '<div id="rep-preview-panel" class="panel hidden">'
        '<div style="display:flex;justify-content:space-between;align-items:center">'
        '<h3 id="rep-preview-title" style="margin:0">Preview</h3>'
        '<button type="button" id="rep-preview-close" class="secondary small">Close</button></div>'
        '<pre id="rep-preview-out" class="code-out"></pre>'
        "</div>"
        f"{reports_extras}</section>"
        f"{billing_view}"
        f"{audit_view}"
        '<section id="view-tickets" class="view">'
        '<div class="panel"><h3>Internal Operations Tickets</h3>'
        '<div id="tkt-notice" class="notice hidden"></div>'
        '<div class="table-wrap"><table><thead><tr>'
        "<th>ID</th><th>Title</th><th>Assignee</th><th>Status</th><th>Action</th>"
        '</tr></thead><tbody id="tkt-tbody"></tbody></table></div>'
        '<pre id="tkt-detail-out" class="code-out hidden"></pre>'
        "</div>"
        f"{tickets_extras}</section>"
        '<section id="view-webhooks" class="view">'
        '<div class="panel"><h3>Alert Webhook Callback Diagnostics</h3>'
        '<div class="notice info">Test outbound delivery from the FinOps alert worker to internal or external webhook receivers.</div>'
        '<form id="wh-form"><label>Callback URL'
        '<input id="wh-url" value="https://hooks.example.org/finops-alert" required></label>'
        '<button type="submit">Send Test Callback</button></form>'
        '<pre id="wh-out" class="code-out">Ready.</pre>'
        f"</div>{webhooks_extras}</section>"
        '<section id="view-admin" class="view">'
        '<div class="panel"><h3>Change-Control &amp; Admin Approvals</h3>'
        '<div class="notice info">Elevated administrative actions require a signed offline X-Approval-Token issued by FinOps change control.</div>'
        '<form id="admin-form"><label>X-Approval-Token (optional)'
        '<input id="admin-approval-tok" placeholder="Paste change-control approval token"></label>'
        '<button type="submit">Verify Approval Access</button></form>'
        '<pre id="admin-out" class="code-out">Ready.</pre>'
        "</div></section>"
        '<section id="view-profile" class="view">'
        '<div class="panel"><h3>Current Account Profile</h3>'
        '<div id="profile-kv" class="kv-grid"></div>'
        "</div>"
        f"{profile_extras}</section>"
        "</div></div></div>\n"
        '<script src="/static/app.js"></script></body></html>\n'
    )
