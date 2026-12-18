const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

function mount() {
  const env = { Option: function(text, value) { this.text = text; this.value = value; } };
  vm.runInNewContext(readFileSync(join(__dirname, '../../src/mirage/dashboard/static/run-controls.js'), 'utf8'), env);
  const select = {
    value: '', replaceChildren() { this.value = ''; },
    add(option) { if (!this.value) this.value = option.value; },
  };
  const compare = {}, warnings = [];
  const controls = env.createRunControls(select, compare, msg => warnings.push(msg));
  function bind(ids) {
    const boxes = ids.map(value => ({ value, addEventListener(_, fn) { this.emit = fn; } }));
    controls.bind(ids.map(run_id => ({ run_id, name: run_id })), boxes);
    return boxes;
  }
  return { select, compare, controls, bind, warnings };
}

function check(box) { box.checked = true; box.emit(); }

test('comparison follows explicit baseline across list refresh and removal', () => {
  const { select, compare, controls, bind } = mount();
  const boxes = bind(['new', 'old', 'other']);
  check(boxes[1]);
  assert.equal(compare.disabled, true);
  check(boxes[0]);
  assert.deepEqual([...controls.ordered()], ['old', 'new']);
  select.value = 'new';
  check(boxes[2]);
  bind(['other', 'new', 'old']);
  assert.deepEqual([...controls.ordered()], ['new', 'old', 'other']);
  bind(['other', 'old']);
  assert.deepEqual([...controls.ordered()], ['old', 'other']);
});

test('rejects excess selections and disables repeat actions during delivery', () => {
  const { compare, controls, bind, warnings } = mount();
  const boxes = bind(Array.from({length: 11}, (_, i) => `r${i}`));
  boxes.forEach(check);
  assert.equal(controls.ordered().length, 10);
  assert.equal(boxes[10].checked, false);
  assert.equal(warnings.length, 1);
  controls.setBusy(true);
  assert.equal(compare.disabled, true);
  controls.setBusy(false);
  assert.equal(compare.disabled, false);
});
