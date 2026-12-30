import { h } from './dom.js';
import { number, select } from './form.js';

export function advancedWaf(form, policy, mode) {
  const enabled = form.check('waf.advanced', 'Enable advanced inspection', Boolean(policy));
  const core = form.check('waf.advanced.coreRuleSet', 'Use bundled OWASP CRS signatures', policy?.coreRuleSet ?? true);
  const bytes = number(policy?.inspectionBytes ?? 65536, 0, 262144);
  const threshold = number(policy?.threshold ?? 5, 1, 100);
  bytes.required = threshold.required = true;
  const rules = entries(form, 'rules', 'rule', 32, policy?.rules ?? [], customRule);
  const exclusions = entries(form, 'exclusions', 'exclusion', 64, policy?.exclusions ?? [], exclusion);
  const warning = h('p', { class: 'hint', role: 'status' });
  const fields = h('fieldset', { class: 'fields', 'aria-label': 'Advanced inspection settings' },
    h('div', { class: 'stack' }, core.field,
      h('p', { class: 'hint' }, 'Uses supported inbound signatures from OWASP Core Rule Set 4.30.0 at paranoia level 1.')),
    h('div', { class: 'side-by-side' },
      form.field('waf.advanced.inspectionBytes', 'Body inspection budget', bytes, '0 to 262,144 bytes. Zero skips body inspection.'),
      form.field('waf.advanced.threshold', 'Blocking threshold', threshold, '1 to 100 points. In Block mode, lower scores appear as detections in Traffic.')),
    h('p', { class: 'hint' }, 'With body inspection on, Block mode rejects bodies over budget, invalid bodies and unsupported formats regardless of score.'),
    h('div', { class: 'stack' },
      h('h3', {}, 'Custom rules'),
      h('p', { class: 'hint' }, 'Add up to 32 rules. Matches add points to the request score. Rule text is saved in configuration files and exports. Keep secrets out.'),
      rules.element),
    h('div', { class: 'stack' },
      h('h3', {}, 'Exclusions'),
      h('p', { class: 'hint' }, 'Skip one rule under a specific path. Enter the exact custom ID or six-digit CRS number. Up to 64 exclusions.'),
      exclusions.element));
  const element = h('div', { class: 'fields waf-advanced' },
    h('div', { class: 'stack' }, enabled.field,
      h('p', { class: 'hint' }, 'Score requests using signatures and custom rules. The basic checks above still apply independently.'), warning),
    fields);

  function update() {
    const active = enabled.control.checked;
    fields.disabled = fields.hidden = !active;
    if (!active) {
      warning.textContent = policy ? 'Saving removes these advanced settings, including custom rules and exclusions.' : '';
    } else {
      warning.textContent = mode.value === 'block' ? 'This policy can block requests. Switch to Detect only to review new matches first.' : '';
    }
    warning.hidden = !warning.textContent;
  }

  enabled.control.addEventListener('input', update);
  mode.addEventListener('input', update);
  update();
  const read = () => enabled.control.checked ? {
    coreRuleSet: core.control.checked,
    inspectionBytes: bytes.valueAsNumber,
    threshold: threshold.valueAsNumber,
    rules: rules.read(),
    exclusions: exclusions.read(),
  } : undefined;
  return { element, read };
}

// Resolve indexes when a validation response arrives, so deleting a row never misdirects the next error.
function entries(form, key, label, maximum, initial, build) {
  const rows = h('div', { class: 'fields waf-rows' });
  const add = h('button', { type: 'button', onclick: () => {
    const row = append({});
    changed();
    row.querySelector('input').focus();
  } }, 'Add ' + label);
  const element = h('div', { class: 'stack' }, rows, h('div', { class: 'buttons' }, add));
  const prefix = `waf.advanced.${key}`;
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
      row.firstElementChild.textContent = (key === 'rules' ? 'Custom rule ' : 'Exclusion ') + (index + 1);
    });
  }

  function changed() {
    renumber();
    // Buttons do not fire input. Mark the form dirty and invalidate any open access preview.
    rows.dispatchEvent(new Event('input', { bubbles: true }));
  }

  initial.forEach(append);
  renumber();
  return { element, read: () => [...rows.children].map(row => row.read()) };
}

const text = (value = '', properties = {}) => h('input', { value, autocomplete: 'off', spellcheck: 'false', ...properties });

function customRule(field, rule) {
  const id = text(rule.id, { required: true, maxlength: 32, placeholder: 'ReportTag' });
  const target = select(rule.target ?? 'query', { path: 'Path', query: 'Query', header: 'Header', body: 'Body' });
  const name = text(rule.name);
  const nameField = field('name', 'Field name', name, 'Optional exact name, ignoring case.');
  const contains = text(rule.contains, { required: true, maxlength: 128, placeholder: 'monthly' });
  const score = number(rule.score ?? 5, 1, 100);
  score.required = true;
  const path = text(rule.path ?? '/', { required: true });
  const method = text(rule.method, { placeholder: 'Any method' });
  const update = () => { nameField.hidden = name.disabled = target.value === 'path'; };
  target.addEventListener('input', update);
  update();
  const fields = h('div', { class: 'fields' },
    h('div', { class: 'side-by-side' },
      field('id', 'Rule ID', id, 'Start with a letter. Use up to 32 ASCII letters, digits, underscores or hyphens.'),
      field('score', 'Score', score, '1 to 100 points.')),
    h('div', { class: 'side-by-side' }, field('target', 'Inspect', target), nameField),
    field('contains', 'Contains', contains, 'Literal text, ignoring case. Up to 128 characters.'),
    h('div', { class: 'side-by-side' },
      field('path', 'Path prefix', path, '/ applies to the whole site.'),
      field('method', 'HTTP method', method, 'Optional. For example, GET.')));
  const read = () => ({
    id: id.value.trim(), target: target.value, name: name.disabled ? '' : name.value.trim(),
    contains: contains.value, score: score.valueAsNumber, path: path.value.trim(), method: method.value.trim(),
  });
  return { fields, read };
}

function exclusion(field, item) {
  const id = text(item.ruleId, { required: true, placeholder: 'ReportTag' });
  const path = text(item.path, { required: true, placeholder: '/reports' });
  const fields = h('div', { class: 'side-by-side' },
    field('ruleId', 'Excluded rule ID', id), field('path', 'Excluded path prefix', path));
  return { fields, read: () => ({ ruleId: id.value.trim(), path: path.value.trim() }) };
}
