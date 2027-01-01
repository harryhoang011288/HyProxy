import { h, fill, formatBytes, icon } from './dom.js';
import { busy, ask, toast } from './form.js';
import { call, sessionSignal } from './api.js';
import { replaceConfig, state } from './state.js';

export function configHistory(sync) {
  const history = h('div', { class: 'stack' });
  const error = h('div', { class: 'problem', role: 'alert' });
  function report(reason) {
    error.textContent = reason.problems?.map(item => `${item.field} — ${item.message}`).join(' ') || reason.message;
  }

  function button(label, action) {
    const control = h('button', { type: 'button', onclick: () => {
      error.textContent = '';
      busy(control, action).catch(report);
    } }, label);
    return control;
  }

  async function download() {
    const data = await call('GET', '/api/config/export');
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    h('a', { href: url, download: 'config.json' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function replace(operation, description, payload, version) {
    const session = sessionSignal();
    const review = await call('POST', `/api/config/${operation}/preview`, { ...payload, basedOn: version });
    if (!review?.reviewedVersion || ![review.changes, review.settingsChanges, review.warnings, review.unavailable].every(Array.isArray)) {
      throw new Error('The comparison is incomplete. Nothing was replaced.');
    }
    function comparison(title, changes) {
      return changes.length > 0 && h('div', { class: 'access-review' },
        h('h3', {}, title + ' · ' + changes.length),
        changes.map(change => h('div', { class: 'comparison-row' },
          h('strong', {}, change.name),
          h('div', { class: 'quiet-text' }, 'Current · ', change.before || 'None'),
          h('div', {}, 'Proposed · ', change.after || 'None'))));
    }
    const content = h('div', { class: 'fields comparison' },
      h('p', {}, description, ' HyProxy will back up the current configuration before replacing it. Custom header values stay hidden.'),
      h('p', { class: 'quiet-text' }, 'Current version ', h('code', {}, version), ' → ', h('code', {}, review.reviewedVersion)),
      review.warnings.map(text => h('div', { class: 'with-icon' }, icon('warning'), h('strong', {}, text))),
      comparison('Access changes', review.changes),
      comparison('Other settings', review.settingsChanges),
      !review.changes.length && !review.settingsChanges.length && h('p', {}, 'No settings changes detected.'));
    const locked = review.unavailable.length > 0;
    if (!await ask('Replace active settings?', content, locked ? 'Replace and deny access' : 'Replace settings')) return;
    if (session.aborted || state.version !== version) throw new Error('Settings changed. Review the replacement again.');
    await replaceConfig(operation, { ...payload, reviewedVersion: review.reviewedVersion }, version);
    toast('Settings replaced.');
    // Rebuild the port and logging forms with the restored values.
    if (state.config.listen.adminPort === Number(location.port)) location.reload();
  }

  const file = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'Configuration file' });
  async function importFile() {
    const selected = file.files[0];
    if (!selected) throw new Error('Choose a JSON file first.');
    const version = state.version;
    await replace('import', 'Import ' + selected.name + '?', { json: await selected.text() }, version);
  }

  async function list() {
    const version = state.version;
    const entries = await call('GET', '/api/config/history');
    fill(history, entries.length === 0 ? 'No backups yet.' : [
      h('h3', {}, 'Compare and roll back'),
      h('p', { class: 'quiet-text' }, 'Select Restore to compare a backup with the current settings. You can cancel before applying any changes.'),
      entries.map(({ id, created, bytes }) => {
      const when = new Date(created).toLocaleString();
      return h('div', { class: 'buttons' },
        button('Restore', () => replace('restore', 'Restore ' + id + '?', { id }, version)),
        h('span', { title: id }, when + ' · ' + formatBytes(bytes)));
      })]);
  }

  const backups = button('Show backups', list);
  const imports = h('div', { class: 'buttons' }, file, button('Import JSON', importFile));
  const element = h('section', {}, h('h2', {}, 'Configuration history'), sync,
    h('p', { class: 'quiet-text' }, 'Exports include custom headers. Accounts, certificates, logs and audit history stay on this server.'),
    h('div', { class: 'buttons' }, button('Export JSON', download), backups), imports, error, history);
  return { element, update() {
    backups.hidden = imports.hidden = history.hidden = state.live.sync.role === 'follower';
  } };
}
