// Local administrators and recent changes. The server checks who can manage accounts.
import { h, fill, formatTime } from './dom.js';
import { ask, busy, openEditor, toast } from './form.js';
import { call } from './api.js';

export const title = 'Accounts';

export function open(page) {
  const content = h('div', { class: 'page' });
  const reload = h('button', { type: 'button', onclick: () => busy(reload, refresh) }, 'Refresh');
  fill(page, h('header', {}, h('h1', {}, title), reload), content);

  async function refresh() {
    try {
      const { current, names, audit } = await call('GET', '/api/accounts');
      const owner = current === 'admin';
      fill(content, h('section', {},
        h('header', {}, h('h2', {}, 'Administrators'),
          owner && h('button', { type: 'button', class: 'primary', onclick: () => add(refresh) }, 'Add account')),
        h('p', {}, 'Signed in as ', h('strong', {}, current), '. Change your password in ', h('a', { href: '#settings' }, 'Settings'), '.'),
        owner && names.length === 1 && h('p', { class: 'problem', role: 'status' },
          'Only the built-in account exists. Add a separate account for each administrator so changes can be traced.'),
        h('p', { class: 'quiet-text' }, 'All administrators can edit proxy settings and view traffic. Only admin can add and remove accounts.'),
        h('table', { class: 'with-buttons' }, h('tbody', {}, names.map(name => h('tr', {},
          h('td', { class: 'wrap' }, name),
          h('td', { class: 'number' }, name === 'admin' ? 'Built-in' : owner && h('button', {
            type: 'button', class: 'quiet', 'aria-label': `Remove ${name}`, onclick: () => remove(name, refresh),
          }, 'Remove'))))))), history(audit));
    } catch (error) {
      fill(content, h('p', { role: 'alert' }, error.message));
    }
  }

  busy(reload, refresh);
  return () => {}; // Refresh on demand so we don't download the whole history every two seconds.
}

function add(refresh) {
  const name = h('input', { type: 'text', autocomplete: 'username', required: true, maxlength: 40, spellcheck: 'false' });
  const password = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 12 });
  const again = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  openEditor('Add administrator', form => [
    form.field('name', 'Account name', name, 'Use letters a–z, digits, dots, underscores or hyphens. Start with a letter or digit.'),
    form.field('password', 'Password', password, 'At least 12 characters'),
    form.field('again', 'Repeat password', again),
  ], async () => {
    if (password.value !== again.value) {
      throw new Error('The two passwords are different.');
    }
    await call('POST', '/api/accounts', { name: name.value, password: password.value });
    await refresh();
    toast('Administrator added.');
  }, () => '', { local: true });
}

async function remove(name, refresh) {
  if (await ask(`Remove ${name}?`, 'This ends all sessions for this account. Its audit history stays.', 'Remove account')) {
    try {
      await call('DELETE', `/api/accounts/${encodeURIComponent(name)}`);
      await refresh();
      toast(`${name} was removed.`);
    } catch (error) {
      toast(error.message);
    }
  }
}

function history({ items, problem }) {
  function changes(label, entries) {
    return entries?.length > 0 && h('details', {},
      h('summary', {}, label),
      entries.map(change => h('div', { class: 'stack' },
        h('strong', {}, change.name),
        h('div', { class: 'quiet-text' }, 'Before · ', change.before || 'None'),
        h('div', {}, 'After · ', change.after || 'None'))));
  }

  return h('section', {}, h('h2', {}, 'Audit history'),
    h('p', { class: 'quiet-text' }, 'The last 200 actions on the admin page, including earlier sessions.'),
    problem && h('p', { role: 'alert' }, problem),
    h('div', { class: 'table audit-log' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Account'), h('th', {}, 'Action'))),
      h('tbody', {}, items.map(item => h('tr', {},
        h('td', {}, formatTime(new Date(item.time))),
        h('td', { class: 'wrap' }, item.name),
        h('td', { class: 'wrap' }, item.action,
          item.details && h('div', { class: 'quiet-text' }, item.details),
          changes('Country changes', item.countryChanges),
          changes('WAF changes', item.wafChanges))))))));
}
