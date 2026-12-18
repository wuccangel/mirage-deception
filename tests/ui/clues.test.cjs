const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

function element() {
  return {
    children: [], listeners: {}, textContent: "",
    addEventListener(type, handler) { this.listeners[type] = handler; },
    replaceChildren() { this.children = []; this.textContent = ""; },
    appendChild(node) { this.children.push(node); return node; },
    insertRow() { return this.appendChild(element()); },
    insertCell() { return this.appendChild(element()); },
  };
}

function mount(api) {
  const elements = new Map();
  const $ = (name) => {
    if (!elements.has(name)) elements.set(name, element());
    return elements.get(name);
  };
  const context = { document: { createElement: element }, window: { confirm: () => true } };
  vm.runInNewContext(readFileSync(join(__dirname, "../../src/mirage/dashboard/static/clues.js"), "utf8"), context);
  $("clue-only").checked = true;
  return { $, panel: context.createCluePanel($, api) };
}

const frame = { type: "clue.observed", ts: "2026-12-03T12:00:00Z", surface: "http", clue_id: "public.portal" };
const sample = (state = "observed") => ({
  available: true, direct: 1, registered: 2, coverage: 0.5, cross_protocol: 1, inconsistent: 0,
  canary_events: { issued: 2, reused: 1 }, created_at: frame.ts, expires_at: frame.ts,
  items: [
    { clue_id: "public.portal", state, surfaces: { http: 2, redis: 1 }, observations: 3, issues: [] },
    { clue_id: "public.health", state: "registered", surfaces: {}, observations: 0, issues: [] },
  ],
});
const response = (data) => ({ json: async () => data });

test("lazy evidence matrix, cursor history, filters and revocation", async () => {
  let revoked = false;
  let calls = 0;
  const { $, panel } = mount(async (path, opts) => {
    calls++;
    if (path.endsWith("/history")) return response({ items: [frame], next_before: 42 });
    if (path.endsWith("/history?before=42")) return response({ items: [frame], next_before: null });
    if (opts?.method === "POST") {
      assert.equal(path, "/api/sessions/session-1/clues/public.portal/revoke");
      revoked = true;
    }
    return response(sample(revoked ? "revoked" : "observed"));
  });
  await panel.select("session-1");
  assert.equal(calls, 0);
  $("clue-panel").open = true;
  await $("clue-panel").listeners.toggle();
  assert.match($("clue-summary").textContent, /50.0%/);
  assert.equal($("clue-rows").children.length, 1);
  assert.deepEqual($("clue-rows").children[0].children.slice(2, 6).map(c => c.textContent), ["2", "1", "—", "—"]);
  $("clue-only").checked = false;
  $("clue-only").listeners.change();
  assert.equal($("clue-rows").children.length, 2);
  await $("clue-more").listeners.click();
  assert.equal($("clue-events").children.length, 2);
  assert.equal($("clue-more").disabled, true);
  await $("clue-rows").children[0].children[8].children[0].listeners.click();
  assert.equal($("clue-rows").children[0].children[1].textContent, "已撤销");
});

test("a stale response cannot restore a different session's evidence or actions", async () => {
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  const { $, panel } = mount(async path => {
    if (path.includes("/old/")) return pending;
    if (path.endsWith("/history")) return response({ items: [], next_before: null });
    return response({ ...sample(), available: false, coverage: null, items: [] });
  });
  $("clue-panel").open = true;
  const stale = panel.select("old");
  await panel.select("fresh");
  release(response(sample()));
  await stale;
  assert.match($("clue-summary").textContent, /不可计算/);
  assert.equal($("clue-rows").children[0].children[0].colSpan, 9);
  await panel.select(null);
  assert.equal($("clue-events").children.length, 0);
});
