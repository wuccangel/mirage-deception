// Read-only evidence matrix; revocation annotates tracking, never the simulated world.
function createCluePanel($, apiFetch) {
  "use strict";
  const states = { registered: "已注册", observed: "已观测", expired: "已过期", revoked: "已撤销" };
  const issues = {
    missing_fact: "缺少账本记录", missing_observation: "缺少观测事件",
    value_conflict: "公开值不一致", invalid_digest: "摘要无效",
  };
  const labels = {
    "clue.observed": "公开事实", "clue.revealed": "链线索", "clue.revoked": "撤销跟踪",
    "canary.issued": "标记签发", "canary.reused": "重放告警",
  };
  const utc = value => value ? new Date(value).toISOString().replace("T", " ").slice(0, 23) : "—";
  let sid = null, version = 0, data = null, next = null;
  const base = () => `/api/sessions/${encodeURIComponent(sid)}/clues`;
  const notice = msg => { $("clue-notice").textContent = msg; };

  function empty(table, count, text) {
    const cell = table.insertRow().insertCell();
    cell.colSpan = count;
    cell.textContent = text;
  }

  function render() {
    const table = $("clue-rows");
    table.replaceChildren();
    if (!data) return;
    const pct = data.coverage === null ? "不可计算" : `${(data.coverage * 100).toFixed(1)}%`;
    $("clue-summary").textContent = `直接覆盖 ${pct}（${data.direct}/${data.registered}） · 跨协议 ${data.cross_protocol} · 异常 ${data.inconsistent} · 标记签发 ${data.canary_events.issued} · 重放告警 ${data.canary_events.reused}`;
    $("clue-scope").textContent = data.available
      ? `注册 ${utc(data.created_at)} UTC · 到期 ${utc(data.expires_at)} UTC · 目录外观测 ${data.unmatched_observations} · 目录外事实 ${data.unmatched_facts}`
      : "旧会话没有目录快照，无法核对覆盖率。";
    let shown = 0;
    for (const item of data.items) {
      if ($("clue-only").checked && !item.observations && !item.issues.length) continue;
      shown++;
      const row = table.insertRow();
      row.insertCell().textContent = item.clue_id;
      row.insertCell().textContent = states[item.state] + (item.supplemental ? " · 仅补投" : "");
      for (const surface of ["http", "redis", "memcached", "mq"]) {
        const cell = row.insertCell();
        const count = item.surfaces[surface];
        cell.textContent = count ? String(count) : "—";
        if (count) cell.className = "observed";
      }
      row.insertCell().textContent = item.first_at ? `${utc(item.first_at)}\n${utc(item.last_at)}` : "—";
      const audit = row.insertCell();
      audit.textContent = item.issues.map(code => issues[code]).join("、") || "—";
      if (item.issues.length) audit.className = "conflict";
      const control = row.insertCell();
      if (item.state === "expired" || item.state === "revoked") {
        control.textContent = utc(item.revoked_at);
      } else {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "small secondary";
        button.textContent = "撤销跟踪";
        const revision = version;
        button.addEventListener("click", () => revoke(item.clue_id, revision, button));
        control.appendChild(button);
      }
    }
    if (!shown) empty(table, 9, "暂无匹配的线索");
  }

  async function history(revision) {
    const table = $("clue-events");
    $("clue-more").disabled = true;
    const query = next === null ? "" : `?before=${next}`;
    try {
      const result = await (await apiFetch(`${base()}/history${query}`)).json();
      if (revision !== version) return;
      if (!result.items.length && next === null) empty(table, 4, "暂无相关事件");
      for (const item of result.items) {
        const row = table.insertRow();
        row.insertCell().textContent = utc(item.ts);
        row.insertCell().textContent = item.supplemental ? "补投" : labels[item.type];
        row.insertCell().textContent = item.clue_id || "—";
        row.insertCell().textContent = item.surface || "—";
      }
      next = result.next_before;
    } catch (err) {
      if (revision === version) notice(err.message);
    } finally {
      if (revision === version) $("clue-more").disabled = next === null;
    }
  }

  async function select(id) {
    const revision = ++version;
    sid = id;
    data = next = null;
    $("clue-more").disabled = true;
    for (const name of ["clue-rows", "clue-events", "clue-summary", "clue-scope"]) $(name).replaceChildren();
    notice("");
    if (!sid || !$("clue-panel").open) return;
    try {
      const result = await (await apiFetch(base())).json();
      if (revision !== version) return;
      data = result;
      render();
      await history(revision);
    } catch (err) {
      if (revision === version) notice(err.message);
    }
  }

  async function revoke(key, revision, button) {
    if (revision !== version || !sid || button.disabled) return;
    if (!window.confirm(`确认撤销当前会话 ${key} 的跟踪标记？历史证据和业务行为保持不变。`)) return;
    button.disabled = true;
    try {
      await apiFetch(`${base()}/${encodeURIComponent(key)}/revoke`, { method: "POST" });
      if (revision === version) await select(sid);
    } catch (err) {
      if (revision === version) {
        button.disabled = false;
        notice(err.message);
      }
    }
  }

  $("clue-only").addEventListener("change", render);
  $("clue-panel").addEventListener("toggle", () => select(sid));
  $("clue-more").addEventListener("click", () => history(version));
  return { select };
}
