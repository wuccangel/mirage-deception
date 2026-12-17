// Render only the authenticated, categorical telemetry endpoints.
function createDefensePanel($, apiFetch) {
  "use strict";
  const modes = { off: "关闭", permissive: "宽松", balanced: "均衡", strict: "严格", unknown: "未知" };
  const utc = (ts) => ts ? new Date(ts).toISOString().slice(0, 19).replace("T", " ") : "—";
  let wafRevision = 0;

  function emptyRow(table, columns, message) {
    const cell = table.insertRow().insertCell();
    cell.colSpan = columns;
    cell.textContent = message;
  }

  function renderWaf(data) {
    const minutes = data.bucket_seconds / 60;
    $("waf-totals").textContent = `拦截 ${data.blocked} 次 · 涉及 ${data.affected_sessions} 个会话 · 每 ${minutes} 分钟分组`;
    const chart = $("waf-trend");
    const peak = Math.max(1, ...data.trend.map(point => point.blocked));
    for (const point of data.trend) {
      const bar = document.createElement("div");
      bar.className = point.blocked ? "waf-column" : "waf-column empty";
      bar.style.height = `${100 * point.blocked / peak}%`;
      bar.title = `截至 ${utc(point.until)} UTC · ${point.blocked} 次`;
      bar.setAttribute("role", "listitem");
      bar.setAttribute("aria-label", bar.title);
      chart.appendChild(bar);
    }
    for (const ts of [data.since, data.until]) {
      const label = document.createElement("span");
      label.textContent = `${utc(ts).slice(5)} UTC`;
      $("waf-range").appendChild(label);
    }
    const breakdown = Object.entries(data.modes).map(([mode, n]) => `${modes[mode]} ${n}`);
    $("waf-modes").textContent = breakdown.length ? `按生效档位：${breakdown.join(" · ")}` : "";
    const table = $("waf-rules");
    if (!data.rules.length) emptyRow(table, 3, "此时段无 WAF 拦截事件");
    for (const rule of data.rules) {
      const row = table.insertRow();
      row.insertCell().textContent = rule.rule === "unknown" ? "未知" : rule.rule;
      row.insertCell().textContent = String(rule.blocked);
      const share = row.insertCell();
      const progress = document.createElement("progress");
      progress.max = data.blocked;
      progress.value = rule.blocked;
      progress.setAttribute("aria-label", "拦截占比");
      share.append(progress, `${(100 * rule.blocked / data.blocked).toFixed(1)}%`);
    }
  }

  async function loadWaf() {
    const revision = ++wafRevision;
    const windowId = $("waf-window").value;
    for (const id of ["waf-trend", "waf-range", "waf-rules", "waf-modes"]) $(id).replaceChildren();
    $("waf-totals").textContent = "正在加载拦截统计…";
    try {
      const response = await apiFetch(`/api/waf/summary?window=${encodeURIComponent(windowId)}`);
      const data = await response.json();
      if (revision === wafRevision) renderWaf(data);
    } catch (err) {
      if (revision === wafRevision) $("waf-totals").textContent = err.message;
    }
  }

  const protocols = { redis: "Redis", memcached: "Memcached", mq: "MQ 管理面" };
  const via = { ip: "同源地址", canary: "仿真标记", new: "新建", protocol: "协议会话", unknown: "未知" };

  function appendRow(table, values) {
    const row = table.insertRow();
    for (const value of values) row.insertCell().textContent = String(value);
    return row;
  }

  function renderActivity(activity) {
    const table = $("activity-rows");
    table.replaceChildren();
    $("activity-scope").textContent = `Actor：${activity.actor_id} · 仅统计本会话；拦截次数不重复计入操作数。`;
    const http = activity.http;
    appendRow(table, [
      "HTTP", "—", http.requests, http.waf_blocked, "—", utc(http.first_ts), utc(http.last_ts),
    ]);
    for (const row of activity.protocols) {
      const attribution = Object.entries(row.via)
        .filter(([, count]) => count > 0)
        .map(([key, count]) => `${via[key]} ${count}`).join(" · ");
      appendRow(table, [
        protocols[row.name], row.connections, row.commands, row.ceiling_hits,
        attribution || "—", utc(row.first_ts), utc(row.last_ts),
      ]);
    }
    if (!activity.protocols.length) emptyRow(table, 7, "本会话尚无中间件协议活动");
  }

  let decisionRevision = 0;
  let recent = [];

  function renderRows(table, rows, includeSession, rollback) {
    table.replaceChildren();
    if (!rows.length) emptyRow(table, includeSession ? 6 : 7, "暂无策略变更");
    for (const row of rows) {
      const cells = [utc(row.ts)];
      if (includeSession) cells.push(row.session_id);
      cells.push(
        row.source === "admin" ? "管理员" : row.source === "rule" ? "离线规则" : row.source,
        modes[row.previous_mode] || "未知",
        row.waf_mode === null ? "跟随剧本" : `设为${modes[row.waf_mode] || "未知"}`,
        modes[row.effective_mode] || "未知",
      );
      const tr = appendRow(table, cells);
      if (rollback) {
        const source = row.rollback_from_id ? ` ← #${row.rollback_from_id}` : "";
        const expiry = row.expires_at ? ` · 到期 ${utc(row.expires_at)} UTC` : "";
        tr.insertCell().textContent = `#${row.id}${source} · ${row.latency_multiplier}× · 页长 ${row.page_size_override ?? "自动"}${expiry}`;
        const button = document.createElement("button");
        button.className = "secondary small";
        button.type = "button";
        button.disabled = row.id === rows[0].id;
        button.textContent = button.disabled ? "最新版本" : "回滚";
        button.addEventListener("click", () => rollback(row.id));
        tr.insertCell().appendChild(button);
      }
    }
  }

  function renderHistory(rows, rollback) {
    renderRows($("waf-history"), rows.slice(0, 50), false, rollback);
  }

  function mergeDecisions(rows) {
    // A policy event can arrive while a snapshot containing the same decision is in flight.
    const byId = new Map([...recent, ...rows].map(row => [row.id, row]));
    recent = Array.from(byId.values()).sort((a, b) => b.id - a.id).slice(0, 20);
    renderRows($("policy-recent"), recent, true);
  }

  function appendDecision(event) {
    const change = event.payload;
    if (!Number.isSafeInteger(change?.decision_id)) return;
    mergeDecisions([{ ...change, id: change.decision_id, session_id: event.session_id, ts: event.ts }]);
  }

  async function loadDecisions() {
    const revision = ++decisionRevision;
    recent = [];
    const table = $("policy-recent");
    table.replaceChildren();
    try {
      const response = await apiFetch("/api/policies/recent?limit=20");
      const rows = await response.json();
      if (revision === decisionRevision) mergeDecisions(rows);
    } catch (err) {
      if (revision === decisionRevision) emptyRow(table, 6, err.message);
    }
  }

  let directorRevision = 0;
  let refreshTimer = null;
  const actions = { advisory: "仅提示", temporary_strict: "临时加强", unchanged: "未更改" };
  const fallbacks = {
    budget: "预算不足", timeout: "超时", invalid: "响应无效", provider: "服务异常",
    busy: "模型忙", shutdown: "停机中",
  };

  async function loadDirector() {
    const revision = ++directorRevision;
    const history = $("director-recent");
    try {
      const data = await (await apiFetch("/api/director/status")).json();
      if (revision !== directorRevision) return;
      const mode = data.auto_harden ? "允许临时加强" : "仅提示";
      $("director-status").textContent = data.running
        ? `${mode} · ${data.window_seconds} 秒内连续 ${data.threshold} 次拦截触发`
        : "已关闭";
      const counters = [
        `本进程复核 ${data.reviewed} 次`, `临时加强 ${data.hardened} 次`,
        `队列 ${data.queue_depth}`, `异常 ${data.errors} 次`,
        data.llm_enabled ? `模型调用 ${data.model_calls} 次 · 预算计入 ${data.charged_tokens} Token · 回退 ${data.model_fallbacks} 次` : "模型复核关闭",
      ];
      $("director-metrics").textContent = counters.join(" · ");
      history.replaceChildren();
      for (const item of data.recent) {
        appendRow(history, [
          utc(item.ts), item.session_id, item.source === "llm" ? "模型" : "离线规则",
          item.priority === "high" ? "高" : "待复核", actions[item.action] || "—",
          fallbacks[item.fallback] || "—",
        ]);
      }
      if (!data.recent.length) emptyRow(history, 6, "暂无复核记录");
    } catch (err) {
      if (revision !== directorRevision) return;
      $("director-status").textContent = "状态不可用";
      $("director-metrics").textContent = err.message;
      history.replaceChildren();
    }
  }

  function scheduleDirectorRefresh() {
    if (refreshTimer !== null) return;
    refreshTimer = setTimeout(() => { refreshTimer = null; loadDirector(); }, 500);
  }

  $("waf-window").addEventListener("change", loadWaf);
  return {
    loadWaf, renderActivity, renderHistory, appendDecision, loadDecisions,
    loadDirector, scheduleDirectorRefresh,
  };
}
