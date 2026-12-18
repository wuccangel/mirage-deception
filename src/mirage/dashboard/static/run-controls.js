// Keep the baseline explicit and independent of the newest-first table order.
function createRunControls(select, compare, warn) {
  "use strict";
  const selected = new Map();
  let busy = false;
  function update() {
    const baseline = select.value;
    select.replaceChildren();
    for (const [id, name] of selected) select.add(new Option(`${name} (${id})`, id));
    if (selected.has(baseline)) select.value = baseline;
    select.disabled = busy || !selected.size;
    compare.disabled = busy || selected.size < 2;
  }
  function bind(rows, controls) {
    const names = new Map(rows.map(row => [row.run_id, row.name]));
    for (const id of selected.keys()) if (!names.has(id)) selected.delete(id);
    for (const box of controls) {
      box.checked = selected.has(box.value);
      box.addEventListener("change", () => {
        if (box.checked && selected.size >= 10) {
          box.checked = false;
          warn("单次最多对比 10 个批次。");
          return;
        }
        if (box.checked) selected.set(box.value, names.get(box.value));
        else selected.delete(box.value);
        update();
      });
    }
    update();
  }
  function ordered() {
    const first = select.value;
    if (!selected.has(first) || selected.size < 2) return [];
    return [first, ...Array.from(selected.keys()).filter(id => id !== first)];
  }
  return { bind, ordered, setBusy(value) { busy = value; update(); } };
}
