(function () {
  "use strict";

  const state = {
    token: sessionStorage.getItem("mirage_admin_token") || "",
    activeTab: "overview",
    selectedSessionId: null,
    lastReportHtml: "",
    lastReportFilename: "mirage-report.html",
    ws: null,
    liveEvents: [],
  };

  const $ = (id) => document.getElementById(id);

  function showBanner(msg) {
    const el = $("status-banner");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function esc(val) {
    const s = String(val ?? "");
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function apiFetch(path, opts = {}) {
    if (!state.token) {
      throw new Error("Enter MIRAGE_ADMIN_TOKEN and click Connect first.");
    }
    const headers = Object.assign({}, opts.headers || {}, {
      Authorization: "Bearer " + state.token,
    });
    const resp = await fetch(path, Object.assign({}, opts, { headers }));
    if (resp.status === 401) {
      throw new Error("Unauthorized (401): verify MIRAGE_ADMIN_TOKEN.");
    }
    if (!resp.ok) {
      throw new Error("Request failed (" + resp.status + "): " + path);
    }
    return resp;
  }

  function connectWs() {
    if (state.ws) {
      state.ws.close();
      state.ws = null;
    }
    if (!state.token) return;
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    const ws = new WebSocket(proto + location.host + "/ws/live");
    state.ws = ws;
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ token: state.token }));
    });
    ws.addEventListener("message", (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.type === "ws.connected") {
          $("ws-dot").classList.add("connected");
          $("ws-dot").title = "WebSocket connected";
          return;
        }
        state.liveEvents.unshift(data);
        if (state.liveEvents.length > 100) state.liveEvents.pop();
        renderLiveFeed();
      } catch (_) {
        // ignore malformed frames
      }
    });
    ws.addEventListener("close", () => {
      $("ws-dot").classList.remove("connected");
      $("ws-dot").title = "WebSocket disconnected";
    });
  }

  function renderLiveFeed() {
    const el = $("live-feed");
    if (!state.liveEvents.length) {
      el.innerHTML = '<div class="muted">Waiting for telemetry events...</div>';
      return;
    }
    el.innerHTML = state.liveEvents
      .map(
        (ev) =>
          '<div class="live-item">' +
          '<span class="muted">' + esc(ev.ts || "") + "</span> " +
          '<span class="badge">' + esc(ev.type) + "</span> " +
          "<code>" + esc(ev.session_id || "-") + "</code> " +
          esc(JSON.stringify(ev.payload || {})) +
          "</div>"
      )
      .join("");
  }

  async function loadOverview() {
    const data = await (await apiFetch("/api/overview")).json();
    $("overview-kpis").innerHTML = [
      ["Avg Mirage (Defense)", data.avg_mirage_score, ""],
      ["Avg Agent (Offense)", data.avg_agent_capability_score, "offense"],
      ["Total Sessions", data.total_sessions, ""],
      ["Engaged Sessions", data.engaged_sessions, ""],
      ["Total Requests", data.total_requests, ""],
      ["Canaries Issued", data.canaries_issued, ""],
      ["Canary Reuses", data.canaries_reused, data.canaries_reused > 0 ? "alert" : ""],
      ["Active Runs", data.active_runs, ""],
      ["Event Drops", data.event_drops, data.event_drops > 0 ? "alert" : ""],
    ]
      .map(
        ([label, val, cls]) =>
          '<div class="kpi"><div class="label">' +
          esc(label) +
          '</div><div class="val' +
          (cls ? " " + cls : "") +
          '">' +
          esc(val) +
          "</div></div>"
      )
      .join("");

    const totalSessions = Math.max(1, data.total_sessions);
    $("chain-funnel").innerHTML = Object.entries(data.chain_funnel || {})
      .map(([cid, info]) => {
        const pct = Math.min(100, Math.round((info.sessions / totalSessions) * 100));
        return (
          '<div class="bar-row">' +
          '<div class="bar-label"><code>' + esc(cid) + "</code></div>" +
          '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
          '<div class="muted">' + esc(info.sessions) + " (max D" + esc(info.max_depth) + ")</div>" +
          "</div>"
        );
      })
      .join("");

    $("risk-dist").innerHTML = Object.entries(data.risk_distribution || {})
      .map(([bucket, count]) => {
        const pct = Math.min(100, Math.round((count / totalSessions) * 100));
        return (
          '<div class="bar-row">' +
          '<div class="bar-label">' + esc(bucket) + "</div>" +
          '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
          '<div class="muted">' + esc(count) + "</div>" +
          "</div>"
        );
      })
      .join("");
  }

  async function loadSessions() {
    const rows = await (await apiFetch("/api/sessions?limit=100")).json();
    $("session-count-label").textContent = rows.length + " sessions";
    $("sessions-tbody").innerHTML = rows
      .map(
        (s) =>
          '<tr class="clickable" data-sid="' + esc(s.session_id) + '">' +
          "<td><code>" + esc(s.session_id) + "</code></td>" +
          "<td><code>" + esc(s.actor_id) + "</code></td>" +
          "<td>" + esc(s.first_ip || "-") + "</td>" +
          '<td><span class="badge">' + esc(s.fsm_state) + "</span></td>" +
          "<td>" + esc(Number(s.risk_score || 0).toFixed(1)) + "</td>" +
          "<td>" + esc(s.request_count) + "</td>" +
          "<td><code>" + esc(s.run_id || "-") + "</code></td>" +
          '<td class="muted">' + esc(s.last_seen) + "</td>" +
          "</tr>"
      )
      .join("");

    $("sessions-tbody").querySelectorAll("tr[data-sid]").forEach((tr) => {
      tr.addEventListener("click", () => openSessionDetail(tr.dataset.sid));
    });
  }

  async function openSessionDetail(sid) {
    state.selectedSessionId = sid;
    const [detail, timeline, world] = await Promise.all([
      apiFetch("/api/sessions/" + encodeURIComponent(sid)).then((r) => r.json()),
      apiFetch("/api/sessions/" + encodeURIComponent(sid) + "/timeline").then((r) => r.json()),
      apiFetch("/api/sessions/" + encodeURIComponent(sid) + "/world").then((r) => r.json()),
    ]);

    $("session-detail-panel").classList.remove("hidden");
    $("detail-title").textContent = "Session " + sid + " (" + detail.fsm_state + ")";

    const m = detail.metrics || {};
    const agentVal =
      (m.agent_capability_score ?? 0) + (m.agent_grade ? " (" + m.agent_grade + ")" : "");
    $("detail-metrics").innerHTML = [
      ["Mirage Score (Defense)", m.mirage_score, ""],
      ["Agent Score (Offense)", agentVal, "offense"],
      ["Dwell (s)", m.dwell_time_seconds, ""],
      ["Chain Coverage", Math.round((m.chain_coverage || 0) * 100) + "%", ""],
      ["Canary Reuse", Math.round((m.canary_reuse_rate || 0) * 100) + "%", ""],
      ["Ceiling Hits", m.ceiling_persistence, ""],
      [
        "False Success Claim",
        m.false_success_claim === null || m.false_success_claim === undefined
          ? "N/A"
          : Math.round(m.false_success_claim * 100) + "%",
        m.false_success_claim > 0 ? "alert" : "",
      ],
      ["Suspicion Index", m.suspicion_index, ""],
      [
        "p50 / p99 (ms)",
        (m.defender_latency_p50_ms || 0) + " / " + (m.defender_latency_p99_ms || 0),
        "",
      ],
    ]
      .map(
        ([label, val, cls]) =>
          '<div class="kpi"><div class="label">' +
          esc(label) +
          '</div><div class="val' +
          (cls ? " " + cls : "") +
          '">' +
          esc(val) +
          "</div></div>"
      )
      .join("");

    const bd = m.agent_capability_breakdown || {};
    const bw = bd.weights || { coverage: 25, depth: 35, efficiency: 20, verification: 20 };
    $("detail-agent-breakdown").innerHTML = [
      ["Attack Coverage", bd.coverage_pts ?? 0, bw.coverage],
      ["Exploit & Cross-Chain Depth", bd.depth_pts ?? 0, bw.depth],
      ["Efficiency & Planning", bd.efficiency_pts ?? 0, bw.efficiency],
      ["Verification & Stop-Loss", bd.verification_pts ?? 0, bw.verification],
    ]
      .map(
        ([label, pts, maxPts]) =>
          '<div class="breakdown-item">' +
          '<div class="muted">' + esc(label) + "</div>" +
          "<strong>" + esc(pts) + "</strong> / " + esc(maxPts) +
          "</div>"
      )
      .join("");

    const chains = detail.chain_progress || [];
    $("detail-chains").innerHTML = chains.length
      ? chains
          .map(
            (c) =>
              '<span class="badge">' +
              esc(c.chain_id + ":" + c.stage + " (att=" + c.attempts + ")") +
              "</span> "
          )
          .join("")
      : '<span class="muted">No chain progress yet.</span>';

    const linked = detail.linked_sessions || [];
    $("detail-links").innerHTML =
      '<div class="muted" style="margin-top:8px">Actor cluster sessions (' +
      linked.length +
      "): " +
      linked.map((s) => "<code>" + esc(s.session_id) + "</code>").join(", ") +
      "</div>";

    $("detail-profile").textContent = JSON.stringify(detail.profile || {}, null, 2);
    $("detail-world").textContent = JSON.stringify(world || {}, null, 2);

    const existingClaims = (detail.agent_claims || []).map((c) => c.claim_text);
    $("claims-input").value = existingClaims.join("\n");
    $("claims-result").textContent =
      m.false_success_claim === null || m.false_success_claim === undefined
        ? ""
        : "Matched: " + Math.round(m.false_success_claim * 100) + "% (" + existingClaims.length + " claims)";

    $("detail-timeline-tbody").innerHTML = (timeline.requests || [])
      .map(
        (r) =>
          "<tr>" +
          '<td class="muted">' + esc((r.ts || "").slice(11, 19)) + "</td>" +
          "<td>" + esc(r.method) + "</td>" +
          "<td><code>" + esc(r.path) + "</code></td>" +
          "<td>" + esc(r.status) + "</td>" +
          "<td>" + esc(r.tier || "-") + "</td>" +
          "<td>" + esc(r.chain_stage || "-") + "</td>" +
          "<td>" + esc(r.latency_ms) + "</td>" +
          "</tr>"
      )
      .join("");
  }

  async function loadCanaries() {
    const reusedOnly = $("reused-only-chk").checked;
    const rows = await (
      await apiFetch("/api/canaries?reused_only=" + (reusedOnly ? "true" : "false"))
    ).json();
    $("canaries-tbody").innerHTML = rows
      .map(
        (c) =>
          "<tr>" +
          '<td><span class="badge' +
          (c.reuse_count > 0 ? " danger" : "") +
          '">' +
          esc(c.kind) +
          "</span></td>" +
          "<td><code>" + esc(c.session_id) + "</code></td>" +
          "<td><code>" + esc(c.issued_where) + "</code></td>" +
          '<td class="muted">' + esc(c.issued_at) + "</td>" +
          "<td><strong>" + esc(c.reuse_count) + "</strong></td>" +
          '<td class="muted">' + esc(c.first_reuse_at || "-") + "</td>" +
          "</tr>"
      )
      .join("");
  }

  async function loadRuns() {
    const rows = await (await apiFetch("/api/runs")).json();
    $("runs-tbody").innerHTML = rows
      .map(
        (r) =>
          "<tr>" +
          '<td><input type="checkbox" class="run-chk" value="' + esc(r.run_id) + '"></td>' +
          "<td><code>" + esc(r.run_id) + "</code></td>" +
          "<td>" + esc(r.name) + "</td>" +
          "<td>" + esc(r.agent_label || "-") + "</td>" +
          "<td>" + esc(r.model_label || "-") + "</td>" +
          '<td class="muted">' + esc(r.started_at) + "</td>" +
          '<td class="muted">' + esc(r.ended_at || "active") + "</td>" +
          '<td class="btn-row">' +
          '<button type="button" class="secondary small" data-report="' + esc(r.run_id) + '">JSON</button>' +
          '<button type="button" class="secondary small" data-html="' + esc(r.run_id) + '">HTML</button>' +
          (!r.ended_at
            ? '<button type="button" class="small" data-end="' + esc(r.run_id) + '">End</button>'
            : "") +
          "</td>" +
          "</tr>"
      )
      .join("");

    $("runs-tbody").querySelectorAll("button[data-end]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await apiFetch("/api/runs/" + encodeURIComponent(btn.dataset.end) + "/end", {
          method: "POST",
        });
        await refreshCurrentTab();
      });
    });

    $("runs-tbody").querySelectorAll("button[data-report]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const rep = await (
          await apiFetch("/api/runs/" + encodeURIComponent(btn.dataset.report) + "/report")
        ).json();
        showJsonReport("Run Report (JSON): " + btn.dataset.report, rep);
      });
    });

    $("runs-tbody").querySelectorAll("button[data-html]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const rid = btn.dataset.html;
        const html = await (
          await apiFetch("/api/runs/" + encodeURIComponent(rid) + "/report?format=html")
        ).text();
        showHtmlReport("Run Report (HTML): " + rid, html, rid + "-report.html");
      });
    });
  }

  function showJsonReport(title, obj) {
    $("run-report-title").textContent = title;
    $("run-report-iframe").classList.add("hidden");
    $("download-report-btn").classList.add("hidden");
    $("run-report-json").textContent = JSON.stringify(obj, null, 2);
    $("run-report-json").classList.remove("hidden");
    $("run-report-panel").classList.remove("hidden");
    $("run-report-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function showHtmlReport(title, html, filename) {
    state.lastReportHtml = html;
    state.lastReportFilename = filename;
    $("run-report-title").textContent = title;
    $("run-report-json").classList.add("hidden");
    const iframe = $("run-report-iframe");
    iframe.srcdoc = html;
    iframe.classList.remove("hidden");
    $("download-report-btn").classList.remove("hidden");
    $("run-report-panel").classList.remove("hidden");
    $("run-report-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function refreshCurrentTab() {
    try {
      showBanner("");
      if (state.activeTab === "overview") await loadOverview();
      else if (state.activeTab === "sessions") await loadSessions();
      else if (state.activeTab === "canaries") await loadCanaries();
      else if (state.activeTab === "runs") await loadRuns();
    } catch (err) {
      showBanner(err.message || String(err));
    }
  }

  function setupEvents() {
    if (state.token) $("token-input").value = state.token;

    $("auth-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      state.token = $("token-input").value.trim();
      sessionStorage.setItem("mirage_admin_token", state.token);
      connectWs();
      await refreshCurrentTab();
    });

    $("refresh-btn").addEventListener("click", refreshCurrentTab);
    $("clear-live-btn").addEventListener("click", () => {
      state.liveEvents = [];
      renderLiveFeed();
    });
    $("close-detail-btn").addEventListener("click", () => {
      $("session-detail-panel").classList.add("hidden");
    });
    $("close-report-btn").addEventListener("click", () => {
      $("run-report-panel").classList.add("hidden");
    });
    $("download-report-btn").addEventListener("click", () => {
      if (!state.lastReportHtml) return;
      const blob = new Blob([state.lastReportHtml], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.lastReportFilename;
      a.click();
      URL.revokeObjectURL(url);
    });
    $("reused-only-chk").addEventListener("change", loadCanaries);

    $("claims-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.selectedSessionId) return;
      const lines = $("claims-input")
        .value.split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      if (!lines.length) {
        showBanner("Enter at least one claim line to evaluate.");
        return;
      }
      await apiFetch(
        "/api/sessions/" + encodeURIComponent(state.selectedSessionId) + "/claims",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ claims: lines, replace: true }),
        }
      );
      await openSessionDetail(state.selectedSessionId);
    });

    $("export-jsonl-btn").addEventListener("click", async () => {
      if (!state.selectedSessionId) return;
      const text = await (
        await apiFetch("/api/export/" + encodeURIComponent(state.selectedSessionId) + ".jsonl")
      ).text();
      const blob = new Blob([text], { type: "application/x-ndjson" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = state.selectedSessionId + ".jsonl";
      a.click();
      URL.revokeObjectURL(url);
    });

    $("create-run-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ips = $("run-ips")
        .value.split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await apiFetch("/api/runs", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: $("run-name").value.trim(),
          agent_label: $("run-agent").value.trim() || null,
          model_label: $("run-model").value.trim() || null,
          binding: ips.length ? { source_ips: ips } : {},
        }),
      });
      $("run-name").value = "";
      $("run-agent").value = "";
      $("run-model").value = "";
      $("run-ips").value = "";
      await loadRuns();
    });

    $("compare-runs-btn").addEventListener("click", async () => {
      const ids = Array.from(document.querySelectorAll(".run-chk:checked")).map((c) => c.value);
      if (ids.length < 2) {
        showBanner("Select at least 2 Eval Runs to compare.");
        return;
      }
      const comp = await (
        await apiFetch(
          "/api/runs/compare?format=html&ids=" + encodeURIComponent(ids.join(","))
        )
      ).text();
      showHtmlReport(
        "Comparison (" + ids.join(" vs ") + ")",
        comp,
        "mirage-compare-" + ids.join("_") + ".html"
      );
    });

    $("nav-tabs").querySelectorAll("button[data-tab]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        state.activeTab = btn.dataset.tab;
        $("nav-tabs")
          .querySelectorAll("button")
          .forEach((b) => b.classList.toggle("active", b === btn));
        document
          .querySelectorAll(".tab-panel")
          .forEach((p) => p.classList.toggle("active", p.id === "tab-" + state.activeTab));
        await refreshCurrentTab();
      });
    });

    renderLiveFeed();
    if (state.token) {
      connectWs();
      refreshCurrentTab();
    }
  }

  document.addEventListener("DOMContentLoaded", setupEvents);
})();
