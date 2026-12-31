import { call, sessionSignal } from './api.js';
import { count, fill, formatNumber, h } from './dom.js';
import { combineReports, readReports } from './waf-report-data.js';

export async function showSecurityReport() {
  const session = sessionSignal();
  const content = h('div', { class: 'fields', role: 'status' }, 'Reading this proxy’s counters…');
  const tuning = h('div', { class: 'fields' }, 'Reading local tuning counters…');
  const error = h('div', { class: 'problem', role: 'alert' });
  const files = h('input', { type: 'file', multiple: true, accept: '.json,application/json', disabled: true,
    'aria-label': 'Load reports', onchange: load });
  const download = h('button', { type: 'button', disabled: true, onclick: save }, 'Download JSON');
  const dialog = h('dialog', { class: 'question', 'aria-label': 'Security report', onclose: () => {
    session.removeEventListener('abort', close);
    dialog.remove();
  } }, h('form', { method: 'dialog' },
    h('header', {}, h('h2', {}, 'Security report')),
    h('div', { class: 'content fields comparison' },
      h('p', {}, 'Each WAF match counts once under its first rule. Counters reset when a proxy restarts.'),
      h('label', { class: 'field' }, 'Load reports', files),
      h('p', { class: 'hint' }, 'Combine this snapshot with up to 16 trusted JSON files, 256 KiB each. Files stay in this browser. Each selection replaces the last. Only the newest counters from each process count.'),
      h('details', {}, h('summary', {}, 'Local policy outcomes'), tuning),
      error, content),
    h('footer', {}, download, h('span', { class: 'hint' }, 'This proxy only'), h('button', {}, 'Close'))));
  function close() { dialog.close(); }
  const active = () => dialog.open && !session.aborted;
  session.addEventListener('abort', close, { once: true });
  document.body.append(dialog);
  dialog.showModal();

  // The local view has its own request and never participates in imported v1 totals.
  call('GET', '/api/waf/tuning').then(report => {
    if (active()) fill(tuning, policyOutcomes(report));
  }).catch(() => {
    if (active()) fill(tuning, 'Could not load local policy outcomes.');
  });

  let local;
  try {
    local = await call('GET', '/api/waf/report');
    if (active()) {
      fill(content, results(combineReports([local])));
      files.disabled = download.disabled = false;
    }
  } catch {
    if (active()) fill(content, 'Could not load the security report. Close and reopen it to retry.');
  }

  async function load() {
    files.disabled = true;
    error.textContent = '';
    try {
      const selected = await readReports([...files.files]);
      if (active()) fill(content, results(combineReports([local, ...selected])));
    } catch (reason) {
      if (active()) {
        files.value = '';
        fill(content, results(combineReports([local])));
        error.textContent = reason.message + ' Showing this proxy only.';
      }
    } finally {
      files.disabled = false;
    }
  }

  function save() {
    if (!active()) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(local, null, 2)], { type: 'application/json' }));
    h('a', { href: url, download: 'hyproxy-waf-' + local.source + '.json' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

function results({ sources, rows, detections, blocks }) {
  const stamp = value => new Date(value).toLocaleString();
  const body = h('tbody');
  const more = h('button', { type: 'button', onclick: append }, 'Show more');
  function append() {
    const start = body.childElementCount;
    body.append(...rows.slice(start, start + 100).map(row => h('tr', {},
      h('td', { class: 'wrap' }, row.site ?? 'Other sites and rules'),
      h('td', { class: 'wrap' }, row.rule ?? '—'),
      h('td', { class: 'number' }, formatNumber(row.detections)),
      h('td', { class: 'number' }, formatNumber(row.blocks)))));
    more.hidden = body.childElementCount >= rows.length;
  }
  append();
  return h('div', { class: 'fields' },
    h('strong', {}, [count(sources.length, 'process', 'processes'), count(detections, 'detection'), count(blocks, 'block')].join(' · ')),
    h('details', {}, h('summary', {}, 'Source IDs and time ranges'),
      sources.map(item => h('p', { class: 'wrap' }, h('code', {}, item.source), ' · ', stamp(item.started), ' – ', stamp(item.generated)))),
    rows.length === 0 ? 'No WAF matches recorded.' :
      h('div', { class: 'table' }, h('table', { 'aria-label': 'WAF matches by site and rule' },
        h('thead', {}, h('tr', {}, ['Site', 'First rule', 'Detections', 'Blocks'].map(label => h('th', {}, label)))), body)),
    rows.some(row => row.site === null) && h('p', { class: 'hint' }, 'Other sites and rules includes pairs beyond the first 256 per process.'),
    more);
}

function policyOutcomes({ started, generated, entries, overflow }) {
  const stamp = value => new Date(value).toLocaleString();
  return h('div', { class: 'fields' },
    h('p', { class: 'hint' }, 'This proxy only · ', stamp(started), ' – ', stamp(generated)),
    h('p', {}, 'Would block counts detections that reached the threshold or triggered an unscored check. Each request counts once.'),
    entries.length === 0 ? 'No WAF matches recorded.' :
      h('div', { class: 'table' }, h('table', { 'aria-label': 'Local WAF policy outcomes' },
        h('thead', {}, h('tr', {}, ['Site and settings', 'Rule and threshold', 'Below', 'Would block', 'Blocked']
          .map(label => h('th', {}, label)))),
        h('tbody', {}, entries.map(row => h('tr', {},
          h('td', { class: 'wrap' }, row.site, h('div', { class: 'quiet-text' }, row.version ?? 'Unknown version')),
          h('td', { class: 'wrap' }, row.rule, h('div', { class: 'quiet-text' },
            row.threshold != null ? 'Threshold ' + row.threshold : row.failureCategory ?? 'Unscored')),
          h('td', { class: 'number' }, formatNumber(row.belowThreshold)),
          h('td', { class: 'number' }, formatNumber(row.wouldBlock)),
          h('td', { class: 'number' }, formatNumber(row.blocks))))))),
    overflow > 0 && h('p', { class: 'hint' }, count(overflow, 'additional match', 'additional matches'),
      ' outside the 256 displayed groups. See the cumulative totals below.'));
}
