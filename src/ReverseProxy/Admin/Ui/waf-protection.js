import { call, sessionSignal } from './api.js';
import { h } from './dom.js';
import { ask, busy, lines, number } from './form.js';
import { state } from './state.js';
import { wafRows } from './waf-rows.js';
import { checkedProtection, protectionSummary, readProtectionFile } from './waf-update.js';

const text = (value, properties = {}) => h('input', { value, autocomplete: 'off', spellcheck: 'false', ...properties });
const entries = control => control.value.split('\n').map(line => line.trim()).filter(Boolean);

export function wafProtection(form, policy) {
  const enabled = form.check('waf.protection', 'Enable protection updates', Boolean(policy));
  const revision = text(policy?.revision ?? 'rev1', { required: true, maxlength: 40 });
  const networks = lines(policy?.threatNetworks ?? []);
  const bots = lines(policy?.botAgents ?? []);
  const missing = form.check('waf.protection.matchMissingAgent', 'Match requests without a User-Agent', policy?.matchMissingAgent ?? false);
  const patches = wafRows(form, 'waf.protection.patches', 'patch', 32, policy?.patches ?? [], patchFields);
  const temporary = temporaryBlock(form, policy?.temporaryBlock);
  const read = () => enabled.control.checked ? {
    revision: revision.value.trim(), threatNetworks: entries(networks), botAgents: entries(bots),
    matchMissingAgent: missing.control.checked, patches: patches.read(), temporaryBlock: temporary.read(),
  } : undefined;

  function apply(candidate) {
    form.clear();
    revision.value = candidate.revision;
    networks.value = candidate.threatNetworks.join('\n');
    bots.value = candidate.botAgents.join('\n');
    missing.control.checked = candidate.matchMissingAgent;
    patches.replace(candidate.patches);
    temporary.replace(candidate.temporaryBlock);
    revision.dispatchEvent(new Event('input', { bubbles: true }));
  }

  const fields = h('fieldset', { class: 'fields', 'aria-label': 'Protection settings' },
    form.field('waf.protection.revision', 'Protection revision', revision, 'Use 1 to 40 ASCII letters, digits, dots, underscores or hyphens. Change the revision with each update.'),
    offlineUpdate(read, apply),
    form.field('waf.protection.threatNetworks', 'Threat networks', networks, 'One IP address, CIDR network or address range per line. Up to 4,096 entries.'),
    form.field('waf.protection.botAgents', 'Bot user agents', bots, 'One literal User-Agent substring per line, ignoring case. Use up to 64 patterns of 128 characters each.'),
    missing.field,
    h('div', { class: 'stack' }, h('h3', {}, 'Virtual patches'),
      h('p', { class: 'hint' }, 'Match a path prefix and optionally a method until a UTC expiry. Add up to 32 patches.'), patches.element),
    temporary.element);

  const warning = h('p', { class: 'hint' }, 'Saving removes this protection revision and its settings.');
  const element = h('div', { class: 'fields waf-advanced' },
    h('div', { class: 'stack' }, enabled.field,
      h('p', { class: 'hint' }, 'Manage threat networks, bot patterns, virtual patches and temporary IP blocks.'), warning),
    fields);
  function update() {
    fields.hidden = fields.disabled = !enabled.control.checked;
    warning.hidden = !policy || enabled.control.checked;
  }
  enabled.control.addEventListener('input', update);
  update();
  return { element, read };
}

function patchFields(field, patch) {
  const id = text(patch.id, { required: true, maxlength: 32, placeholder: 'Reports' });
  const path = text(patch.path, { required: true, maxlength: 256, placeholder: '/reports' });
  const method = text(patch.method, { maxlength: 128, placeholder: 'Any method' });
  const expiry = text(patch.expiresUtc ?? '', { placeholder: '2030-01-01T00:00:00Z' });
  const fields = h('div', { class: 'fields' },
    h('div', { class: 'side-by-side' },
      field('id', 'Patch ID', id, 'Start with a letter. Use ASCII letters, digits, underscores or hyphens.'),
      field('path', 'Patch path prefix', path, 'A plain path starting with /. Use / for all paths.')),
    h('div', { class: 'side-by-side' },
      field('method', 'Patch method', method, 'Optional. For example, POST.'),
      field('expiresUtc', 'Expires in UTC', expiry, 'Use ISO 8601 ending in Z or +00:00. Leave blank for no expiry.')));
  const read = () => ({
    id: id.value.trim(), path: path.value.trim(), method: method.value.trim(), expiresUtc: expiry.value.trim() || null,
  });
  return { fields, read };
}

function temporaryBlock(form, value) {
  const key = 'waf.protection.temporaryBlock';
  const enabled = form.check(key, 'Temporarily block repeat clients', Boolean(value));
  const strikes = number(5, 2, 1000);
  const window = number(60, 1, 3600);
  const duration = number(300, 1, 86400);
  strikes.required = window.required = duration.required = true;
  const fields = h('fieldset', { class: 'side-by-side', 'aria-label': 'Temporary IP blocks' },
    form.field(key + '.strikes', 'Strikes', strikes, '2 to 1,000'),
    form.field(key + '.windowSeconds', 'Window seconds', window, '1 to 3,600'),
    form.field(key + '.durationSeconds', 'Block duration seconds', duration, '1 to 86,400'));
  const element = h('div', { class: 'stack' }, enabled.field,
    h('p', { class: 'hint' }, 'Only WAF blocks in Block mode count as strikes. Detections and inspection engine failures do not count.'), fields);
  const update = () => { fields.hidden = fields.disabled = !enabled.control.checked; };
  enabled.control.addEventListener('input', update);
  function replace(block) {
    enabled.control.checked = Boolean(block);
    strikes.value = block?.strikes ?? 5;
    window.value = block?.windowSeconds ?? 60;
    duration.value = block?.durationSeconds ?? 300;
    update();
  }
  replace(value);
  const read = () => enabled.control.checked ? {
    strikes: strikes.valueAsNumber, windowSeconds: window.valueAsNumber, durationSeconds: duration.valueAsNumber,
  } : undefined;
  return { element, read, replace };
}

function offlineUpdate(read, apply) {
  const file = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'Protection JSON file',
    oninput: event => { event.stopPropagation(); message.textContent = ''; } });
  const message = h('p', { role: 'status' });
  const review = h('button', { type: 'button', onclick: () => busy(review, () => process(true)) }, 'Review update');
  const download = h('button', { type: 'button', onclick: () => busy(download, () => process(false)) }, 'Export protection JSON');

  async function process(importing) {
    const signal = sessionSignal();
    const version = state.version;
    const before = read();
    const selected = file.files[0];
    function checkCurrent() {
      if (signal.aborted || state.version !== version || !file.isConnected || file.matches(':disabled') || file.form.inert
          || selected !== file.files[0] || JSON.stringify(before) !== JSON.stringify(read())) {
        throw new Error('The draft, file or active settings changed. Review the update again.');
      }
    }
    try {
      message.className = 'hint';
      message.textContent = 'Checking protection settings…';
      const json = importing ? await readProtectionFile(selected) : JSON.stringify(before);
      checkCurrent();
      const candidate = checkedProtection(await call('POST', '/api/waf/protection/preview', { json }));
      checkCurrent();
      message.textContent = '';
      if (!importing) {
        const url = URL.createObjectURL(new Blob([JSON.stringify(candidate, null, 2)], { type: 'application/json' }));
        h('a', { href: url, download: `waf-protection-${candidate.revision}.json` }).click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        return;
      }

      if (!await ask('Review protection update', comparison(before, candidate), 'Apply to draft')) return;
      checkCurrent();
      apply(candidate);
      file.value = '';
      message.textContent = 'Applied to the draft. Save the editor to activate these settings.';
    } catch (error) {
      message.className = 'problem';
      const first = error.problems?.[0];
      message.textContent = first ? `${first.field} — ${first.message}` : error.message;
    }
  }

  return h('div', { class: 'stack' }, h('h3', {}, 'Offline update'),
    h('p', { class: 'hint' }, 'Import a protection JSON file up to 512 KiB or export this draft’s protection section. Other WAF settings stay unchanged.'),
    file, h('div', { class: 'buttons' }, review, download), message);
}

function comparison(before, candidate) {
  const draft = protectionSummary(before);
  return h('div', { class: 'comparison' },
    h('p', {}, 'Replace only the protection section in this draft. The WAF mode, basic checks and advanced rules stay unchanged.'),
    before.revision === candidate.revision && h('p', { class: 'quiet-text' }, 'Both revisions have the same name. Check the proposed settings before applying.'),
    protectionSummary(candidate).map(([label, value], i) => h('div', { class: 'comparison-row' },
      h('strong', {}, label), h('div', { class: 'quiet-text' }, 'Draft · ', draft[i][1]), h('div', {}, 'Proposed · ', value))),
    h('details', { class: 'more' }, h('summary', {}, 'Proposed protection JSON'),
      h('pre', { class: 'waf-json' }, JSON.stringify(candidate, null, 2))));
}
