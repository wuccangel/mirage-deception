// Admin-only snapshots. Never call the target polling route from the console.
function createJobPanel($, apiFetch, showBanner) {
  "use strict";
  const kinds = {
    report_export: "报表导出", batch_review: "批量复核",
    diagnostic_snapshot: "诊断快照", config_rebuild: "配置重建",
  };
  const labels = {
    queued: "已排队",
    collecting: "收集中",
    verifying: "核验中",
    awaiting_second_signoff: "等待复核",
    blocked_by_policy: "策略拒绝（终态）",
  };
  const limit = 25;
  let offset = 0;
  let sessionId = "";
  let status = "";
  let pageRevision = 0;
  let detailRevision = 0;
  let cleaning = false;
  const time = (value) => new Date(value).toISOString().slice(0, 23).replace("T", " ");
  const scope = () => sessionId ? `会话 ${sessionId}` : "全部会话";

  function closeDetail() {
    detailRevision++;
    $("job-detail").classList.add("hidden");
  }

  async function showDetail(id) {
    closeDetail();
    const revision = detailRevision;
    try {
      const response = await apiFetch(`/api/jobs/${encodeURIComponent(id)}/timeline`);
      const data = await response.json();
      if (revision !== detailRevision) return;
      $("job-detail-title").textContent = `${kinds[data.kind] || "作业"} · ${id}`;
      const table = $("job-timeline");
      table.replaceChildren();
      for (const step of data.timeline) {
        const row = table.insertRow();
        const current = step.status === data.status;
        if (current) row.classList.add("current");
        row.insertCell().textContent = labels[step.status] + (current ? " · 当前" : "");
        row.insertCell().textContent = `${step.progress}%`;
        row.insertCell().textContent = time(step.scheduled_ms);
        row.insertCell().textContent = step.observed_at ? time(step.observed_at) : "—";
      }
      $("job-detail").classList.remove("hidden");
      $("job-detail").scrollIntoView({ block: "nearest" });
    } catch (err) {
      if (revision === detailRevision) showBanner(err.message);
    }
  }

  function render(data) {
    $("job-enabled").textContent = data.enabled ? "允许新建作业" : "剧本已关闭新建作业";
    $("job-scope").textContent = `${scope()} · ${time(data.as_of_ms)} UTC · 状态筛选只影响列表`;
    const counts = $("job-counts");
    counts.replaceChildren();
    for (const [key, value] of Object.entries({ ...data.counts, expired: data.expired })) {
      const tile = document.createElement("div");
      tile.className = "kpi";
      const name = document.createElement("div");
      name.className = "label";
      name.textContent = key === "expired" ? "已过期待清理" : labels[key];
      const number = document.createElement("div");
      number.className = "val";
      number.textContent = String(value);
      tile.append(name, number);
      counts.appendChild(tile);
    }
    const table = $("job-rows");
    table.replaceChildren();
    for (const item of data.items) {
      const row = table.insertRow();
      for (const id of [item.job_id, item.session_id]) {
        const cell = row.insertCell();
        cell.className = "job-id";
        cell.textContent = id;
      }
      row.insertCell().textContent = kinds[item.kind] || "未知";
      row.insertCell().textContent = labels[item.status];
      row.insertCell().textContent = `${item.progress}%`;
      row.insertCell().textContent = labels[item.observed_status];
      row.insertCell().textContent = time(item.created_ms);
      row.insertCell().textContent = time(item.expires_ms);
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary small";
      button.textContent = "时间线";
      button.addEventListener("click", () => showDetail(item.job_id));
      row.insertCell().appendChild(button);
    }
    if (!data.items.length) {
      const cell = table.insertRow().insertCell();
      cell.colSpan = 9;
      cell.textContent = "没有符合条件的未过期作业";
    }
    $("job-page").textContent = `第 ${1 + offset / limit} 页，共 ${data.total} 条`;
    $("job-prev").disabled = offset === 0;
    $("job-next").disabled = offset + limit >= data.total;
    $("job-cleanup").disabled = cleaning || data.expired === 0;
  }

  async function load() {
    const revision = ++pageRevision;
    closeDetail();
    showBanner("");
    for (const id of ["job-prev", "job-next", "job-cleanup"]) $(id).disabled = true;
    const params = new URLSearchParams({ limit, offset });
    if (sessionId) params.set("session_id", sessionId);
    if (status) params.set("status", status);
    try {
      const response = await apiFetch(`/api/jobs?${params}`);
      const data = await response.json();
      if (revision !== pageRevision) return;
      if (offset && !data.items.length) {
        offset = 0;
        return load();
      }
      render(data);
    } catch (err) {
      if (revision === pageRevision) showBanner(err.message);
    }
  }

  async function cleanup() {
    if (cleaning || $("job-cleanup").disabled) return;
    if ($("job-session").value.trim() !== sessionId) {
      showBanner("会话 ID 已改变，请先点击「筛选」确认清理范围。");
      return;
    }
    const prompt = `清理${scope()}的全部已过期作业记录？\n状态筛选不限制清理范围，未过期作业和事件记录将保留。`;
    if (!window.confirm(prompt)) return;
    const selected = sessionId;
    cleaning = true;
    $("job-cleanup").disabled = true;
    try {
      const response = await apiFetch("/api/jobs/cleanup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: selected || null }),
      });
      const result = await response.json();
      if (sessionId === selected) $("job-cleanup-result").textContent = `已清理 ${result.removed} 条记录`;
    } catch (err) {
      $("job-cleanup-result").textContent = err.message;
    } finally {
      cleaning = false;
      await load();
    }
  }

  function applyFilters() {
    sessionId = $("job-session").value.trim();
    status = $("job-status").value;
    offset = 0;
    $("job-cleanup-result").textContent = "";
    return load();
  }

  for (const [value, label] of Object.entries(labels)) {
    $("job-status").add(new Option(label, value));
  }
  $("job-filter").addEventListener("submit", (event) => {
    event.preventDefault();
    applyFilters();
  });
  $("job-reset").addEventListener("click", () => {
    $("job-filter").reset();
    applyFilters();
  });
  $("job-prev").addEventListener("click", () => { offset = Math.max(0, offset - limit); load(); });
  $("job-next").addEventListener("click", () => { offset += limit; load(); });
  $("job-close").addEventListener("click", closeDetail);
  $("job-cleanup").addEventListener("click", cleanup);
  return { load };
}
