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
