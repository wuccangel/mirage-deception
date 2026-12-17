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

  $("waf-window").addEventListener("change", loadWaf);
  return { loadWaf };
}
