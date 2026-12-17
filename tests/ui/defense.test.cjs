// Run with `node --test tests/ui/defense.test.cjs`. No DOM package or server required.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

function element() {
  return {
    children: [], style: {}, attributes: {}, listeners: {}, textContent: "",
    addEventListener(name, fn) { this.listeners[name] = fn; },
    setAttribute(name, value) { this.attributes[name] = value; },
    replaceChildren(...children) { this.children = children; this.textContent = ""; },
    append(...children) { this.children.push(...children); },
    appendChild(child) { this.children.push(child); return child; },
    insertRow() { return this.appendChild(element()); },
    insertCell() { return this.appendChild(element()); },
  };
}

function mount(fetch) {
  const elements = new Map();
  const $ = (id) => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  const path = join(__dirname, "../../src/mirage/dashboard/static/defense.js");
  const context = { document: { createElement: element } };
  vm.runInNewContext(readFileSync(path, "utf8"), context);
  $("waf-window").value = "1h";
  return { $, panel: context.createDefensePanel($, fetch) };
}

const until = "2026-12-03T12:00:00.000+00:00";
const response = (data) => ({ json: async () => data });
const empty = {
  since: "2026-12-03T11:00:00.000+00:00", until, bucket_seconds: 300,
  affected_sessions: 0, blocked: 0, modes: {}, rules: [], trend: [{ until, blocked: 0 }],
};

test("WAF chart ignores stale responses and renders numeric shares", async () => {
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  const { $, panel } = mount(async path => {
    if (path.endsWith("window=1h")) return pending;
    assert.equal(path, "/api/waf/summary?window=24h");
    return response({
      ...empty, blocked: 4, affected_sessions: 2, modes: { balanced: 4 },
      trend: [{ until, blocked: 1 }, { until, blocked: 3 }],
      rules: [{ rule: "W201", blocked: 3 }, { rule: "W202", blocked: 1 }],
    });
  });
  const old = panel.loadWaf();
  $("waf-window").value = "24h";
  await $("waf-window").listeners.change();
  release(response(empty));
  await old;
  assert.match($("waf-totals").textContent, /拦截 4 次/);
  assert.equal($("waf-trend").children.length, 2);
  assert.equal($("waf-trend").children[1].style.height, "100%");
  assert.match($("waf-modes").textContent, /均衡 4/);
  assert.equal($("waf-rules").children[0].children[2].children[1], "75.0%");
});

test("no blocks and unavailable data are distinct states", async () => {
  let fail = false;
  const { $, panel } = mount(async () => {
    if (fail) throw new Error("offline");
    return response(empty);
  });
  await panel.loadWaf();
  assert.match($("waf-rules").children[0].children[0].textContent, /无 WAF/);
  fail = true;
  await panel.loadWaf();
  assert.equal($("waf-totals").textContent, "offline");
  assert.equal($("waf-trend").children.length, 0);
});

test("policy stream merges with delayed history, stays newest-first and bounded", async () => {
  let release;
  const { $, panel } = mount(() => new Promise(resolve => { release = resolve; }));
  const pending = panel.loadDecisions();
  const decision = {
    source: "admin", previous_mode: "strict", waf_mode: null, effective_mode: "balanced",
  };
  const event = id => ({
    ts: until, session_id: `session-${id}`, payload: { ...decision, decision_id: id },
  });
  panel.appendDecision(event(3));
  panel.appendDecision(event(2));
  const history = [2, 1].map(id => ({ ...decision, id, session_id: `session-${id}`, ts: until }));
  release(response(history));
  await pending;
  const table = $("policy-recent");
  assert.equal(table.children.length, 3);
  assert.equal(table.children[0].children[1].textContent, "session-3");
  assert.equal(table.children[0].children[4].textContent, "跟随剧本");
  for (let id = 4; id <= 24; id++) panel.appendDecision(event(id));
  assert.equal(table.children.length, 20);
  assert.equal(table.children[19].children[1].textContent, "session-5");
  panel.renderHistory([{ ...history[0], waf_mode: "off", effective_mode: "off" }]);
  const cells = $("waf-history").children[0].children;
  assert.equal(cells.length, 5);
  assert.equal(cells[3].textContent, "设为关闭");
});

test("policy history renders revision, deadline and scoped rollback action", () => {
  const { $, panel } = mount();
  const row = { ts: until, source: "rule", previous_mode: "balanced", waf_mode: "strict",
    effective_mode: "strict", latency_multiplier: 1, expires_at: until };
  let selected = null;
  panel.renderHistory([{ ...row, id: 8 }, { ...row, id: 4 }], id => { selected = id; });
  const [latest, older] = $("waf-history").children;
  assert.equal(latest.children[1].textContent, "离线规则");
  assert.match(latest.children[5].textContent, /#8.*到期/);
  assert.equal(latest.children[6].children[0].disabled, true);
  older.children[6].children[0].listeners.click();
  assert.equal(selected, 4);
});

test("director panel keeps model priority separate from deterministic enforcement", async () => {
  const { $, panel } = mount(async path => {
    assert.equal(path, "/api/director/status");
    return response({ running: true, auto_harden: false, llm_enabled: true,
      window_seconds: 60, threshold: 3, reviewed: 1, hardened: 0, queue_depth: 0,
      errors: 0, model_calls: 1, charged_tokens: 42, model_fallbacks: 0,
      recent: [{ ts: until, session_id: "session-1", source: "llm", priority: "high", action: "advisory" }],
    });
  });
  await panel.loadDirector();
  assert.match($("director-metrics").textContent, /42 Token/);
  assert.match($("director-status").textContent, /仅提示/);
  const cells = $("director-recent").children[0].children;
  assert.deepEqual(cells.slice(2).map(c => c.textContent), ["模型", "高", "仅提示", "—"]);
});

test("protocol-only session keeps HTTP counters separate and renders attribution", () => {
  const { $, panel } = mount();
  const activity = {
    actor_id: "demo", http: { requests: 0, waf_blocked: 0, first_ts: null, last_ts: null },
    protocols: [{
      name: "redis", connections: 2, commands: 5, ceiling_hits: 1,
      via: { ip: 1, new: 1, unknown: 0 }, first_ts: until, last_ts: until,
    }],
  };
  panel.renderActivity(activity);
  const rows = $("activity-rows").children;
  assert.equal(rows[0].children[5].textContent, "—");
  assert.deepEqual(rows[1].children.slice(0, 5).map(cell => cell.textContent),
    ["Redis", "2", "5", "1", "同源地址 1 · 新建 1"]);
  panel.renderActivity({ ...activity, protocols: [] });
  assert.equal($("activity-rows").children[1].children[0].colSpan, 7);
});
