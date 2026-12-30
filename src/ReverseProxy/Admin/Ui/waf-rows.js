import { h } from './dom.js';

// Resolve indexes when a validation response arrives, so deleting a row never misdirects the next error.
export function wafRows(form, prefix, label, maximum, initial, build) {
  const rows = h('div', { class: 'fields waf-rows' });
  const add = h('button', { type: 'button', onclick: () => {
    const row = append({});
    changed();
    row.querySelector('input').focus();
  } }, 'Add ' + label);
  const element = h('div', { class: 'stack' }, rows, h('div', { class: 'buttons' }, add));
  form.watch(prefix, add, element);

  function append(item) {
    const row = h('fieldset', { class: 'waf-entry' });
    const field = (name, ...args) => form.field(() => `${prefix}[${[...rows.children].indexOf(row)}].${name}`, ...args);
    const editor = build(field, item);
    row.read = editor.read;
    row.append(h('legend'), editor.fields, h('div', { class: 'buttons' },
      h('button', { type: 'button', class: 'quiet', onclick: () => {
        row.remove();
        changed();
        add.focus();
      } }, 'Remove ' + label)));
    rows.append(row);
    return row;
  }

  function renumber() {
    add.disabled = rows.childElementCount >= maximum;
    [...rows.children].forEach((row, index) => {
      row.firstElementChild.textContent = ({ rule: 'Custom rule ', exclusion: 'Exclusion ', patch: 'Virtual patch ' })[label] + (index + 1);
    });
  }

  function changed() {
    renumber();
    // Buttons do not fire input. Mark the form dirty and invalidate any open access preview.
    rows.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function replace(items) {
    rows.replaceChildren();
    items.forEach(append);
    renumber();
  }

  replace(initial);
  return { element, replace, read: () => [...rows.children].map(row => row.read()) };
}
