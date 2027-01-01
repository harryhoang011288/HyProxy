// Who may connect, and what they may open.
import { h, fill, icon, iconButton, drawWhenChanged, formatTime } from './dom.js';
import { countryCodes, countryLabel, countryPicker, countrySettings, getCountries, trustedWarning } from './countries.js';
import { countryGroupsPanel } from './country-groups.js';
import { ask, busy, Form, lines, openEditor, readLines, saving, toast } from './form.js';
import { call, sessionSignal } from './api.js';
import { refresh, remember, save, state } from './state.js';

export const title = 'Access';

export function open(page) {
  const allowed = h('div', { class: 'table' });
  const refused = h('div');
  const rules = h('ol', { class: 'rules' });
  const moved = h('span', { role: 'status', 'aria-atomic': 'true' });
  const addAddress = addressForm();
  const addRule = h('button', { type: 'button', onclick: () => edit() }, 'Add rule');
  const advanced = h('button', { type: 'button', onclick: () => loadCountries(advanced) }, 'Trusted countries');
  const countries = h('div', { class: 'stack' });
  const groups = countryGroupsPanel();
  const preview = tryOut();
  fill(page,
    h('header', {}, h('h1', {}, title), advanced),
    h('section', {},
      h('h2', {}, 'Who may connect'),
      h('p', { class: 'quiet-text' }, 'Only addresses on this list can connect. Country checks and access rules still apply.'),
      allowed, addAddress, countries),
    groups.element, refused,
    h('section', {},
      h('header', {}, h('h2', {}, 'Rules'), addRule),
      h('p', { class: 'quiet-text' }, 'After the address and country checks, the first matching rule decides. Rules can match a client, site, path or server. Requests that match no rule are allowed. ', moved),
      rules),
    preview.element);

  const drawCountries = drawWhenChanged(([required, codes, assigned, sites, follower]) => {
    advanced.hidden = follower;
    fill(countries,
      required ? [
        h('h3', {}, 'Trusted countries only'),
        h('p', { class: 'country-summary' }, codes.map(countryLabel).sort().join(', ')),
        assigned.length > 0 && h('p', { class: 'hint' }, 'Country groups · ', assigned.join(', ')),
        h('p', { class: 'hint' }, trustedWarning),
      ] : h('p', { class: 'quiet-text' }, sites.length ? 'No global country restriction.' : 'No country restrictions.'),
      sites.length > 0 && h('p', { class: 'hint' },
        'Site-specific trusted countries apply to ', sites.join(', '), '. ', h('a', { href: '#sites' }, 'Review site settings')),
      follower && h('p', { class: 'hint' }, 'Change country settings on the publisher.'));
  });

  const drawAllowed = drawWhenChanged(([addresses, follower]) => fill(allowed, h('table', { class: 'with-buttons' }, h('tbody', {}, addresses.map(address => h('tr', {},
    h('td', { class: 'wrap' }, address),
    h('td', { class: 'quiet-text' }, meaning[address] ?? ''),
    !follower && h('td', { class: 'number' }, h('button', { type: 'button', class: 'quiet', 'aria-label': `Remove ${address}`, onclick: () => removeAddress(address) }, 'Remove'))))))));

  const drawRefused = drawWhenChanged(([clients, follower]) => fill(refused, clients.length > 0 && h('section', {},
    h('h2', {}, 'Turned away recently'),
    h('p', { class: 'quiet-text' }, 'These addresses tried to connect but are not in the list above.'),
    h('div', { class: 'table' }, h('table', { class: 'with-buttons' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Address'), h('th', { class: 'number' }, 'Attempts'), h('th', {}, 'Last attempt'), !follower && h('th'))),
      h('tbody', {}, clients.map(client => h('tr', {},
        h('td', { class: 'wrap' }, client.address),
        h('td', { class: 'number' }, client.attempts),
        h('td', {}, formatTime(new Date(client.last))),
        !follower && h('td', { class: 'number' }, h('button', { type: 'button', 'aria-label': `Allow ${client.address}`, onclick: event => allow(client.address, event.target) }, 'Allow'))))))))));

  const drawRules = drawWhenChanged(([items, follower]) => {
    moved.textContent = '';
    if (items.length === 0) return fill(rules, h('li', { class: 'empty' }, 'No rules yet.'));
    // All row actions refer to this exact order. Keep one snapshot for the list.
    const isSame = follower ? null : remember(config => config.rules);
    fill(rules, items.map((rule, index) => describe(rule, index, items.length, update, isSame, move)));
  });

  async function move(button, from, to, isSame) {
    if (button.hasAttribute('aria-disabled')) return;
    button.setAttribute('aria-disabled', 'true'); // Keep keyboard focus while waiting.
    moved.textContent = '';
    const saved = await saveOrSay(config => config.rules.splice(to, 0, ...config.rules.splice(from, 1)), isSame);
    button.removeAttribute('aria-disabled');
    if (!saved || !rules.isConnected || state.live.sync.role === 'follower') return;

    // Names can repeat. Use the committed position, even for two identical rules.
    const row = rules.children[to];
    if (document.activeElement === button || document.activeElement === document.body) {
      const direction = to > from ? 'down' : 'up';
      const again = row.querySelector(`button:enabled:has(.${direction})`);
      (again ?? row.querySelector('input')).focus();
    }
    moved.textContent = `Moved ${state.config.rules[to].name} to position ${to + 1} of ${state.config.rules.length}.`;
  }

  function update() {
    const follower = state.live.sync.role === 'follower';
    addAddress.hidden = addRule.hidden = follower;
    drawAllowed([state.config.allowedClients, follower]);
    const filteredSites = state.config.sites.filter(site => site.requireTrustedCountry).map(site => site.name);
    drawCountries([state.config.requireTrustedCountry, countryCodes(state.config, state.config.countryGroups),
      state.config.trustedCountryGroups ?? [], filteredSites, follower]);
    groups.update();
    drawRefused([state.live.refused, follower]);
    drawRules([state.config.rules, follower]);
    preview.versionChanged(state.version);
  }
  return update;
}

function siteLists(config) {
  return config.sites.filter(site => site.requireTrustedCountry).map(site => ({ name: site.name, ...countrySettings(site) }));
}

async function loadCountries(button) {
  try {
    const catalogue = await busy(button, getCountries);
    if (!button.isConnected || button.hidden) return;
    const isSame = remember(config => [countrySettings(config), config.countryGroups, siteLists(config)]);
    const draft = countrySettings(state.config);
    const restrictedSites = siteLists(state.config);
    const groups = state.config.countryGroups;
    openEditor('Trusted countries', form => countryPicker(form, draft, catalogue, { restrictedSites, groups }), submit => {
      const edited = { ...draft };
      return submit(config => Object.assign(config, edited), isSame);
    }, () => '');
  } catch (error) {
    if (button.isConnected) toast(error.message);
  }
}

const meaning = {
  '127.0.0.1': 'This server itself',
  '::1': 'This server itself (IPv6)',
  '0.0.0.0/0': 'Every IPv4 address',
  '::/0': 'Every IPv6 address',
};

function addressForm() {
  const form = new Form();
  const input = h('input', { placeholder: '10.0.0.0/8' });
  const button = h('button', {}, 'Allow');
  return h('form', {
    class: 'fields',
    onsubmit: event => {
      event.preventDefault();
      form.clear();
      saving(button, () => save(config => config.allowedClients.push(input.value))).then(() => {
        input.value = '';
      }, error => form.showError(error));
    },
  },
    h('div', { class: 'inline-form' },
      form.field('allowedClients', 'Allow an address or range', input, 'One address (10.0.0.25), a block (10.0.0.0/8) or a range (10.0.0.10-10.0.0.50)'), button),
    form.general);
}

async function allow(address, button) {
  try {
    await busy(button, () => save(config => config.allowedClients.push(address)));
    toast(`${address} was added to the address list.`);
  } catch (error) {
    toast(error.message);
  }
}

async function removeAddress(address) {
  if (await ask(`Remove ${address}?`, 'Visitors with this address lose access at once, unless another entry covers them.', 'Remove')) {
    await saveOrSay(config => { config.allowedClients = config.allowedClients.filter(other => other !== address); });
  }
}

async function saveOrSay(change, isSame) {
  try {
    await save(change, isSame);
    return true;
  } catch (error) {
    toast(error.problems?.[0]?.message ?? error.message);
  }
}

function describe(rule, index, total, update, isSame, move) {
  const position = `position ${index + 1} of ${total}`;
  const openRule = () => {
    if (isSame && !isSame()) return toast('Rules changed. Reopen the rule from the current list.');
    edit(index);
  };
  async function toggle({ target }) {
    const session = sessionSignal();
    const enabled = target.checked;
    try {
      await busy(target, () => save(config => { config.rules[index].enabled = enabled; }, isSame));
    } catch (error) {
      if (session.aborted || !target.isConnected) return;
      // Unchanged rules won't redraw, so undo the browser toggle explicitly.
      target.checked = rule.enabled;
      toast(error.problems?.[0]?.message ?? error.message);
      update(); // A conflict may already have loaded different rules.
      if (error.status === 0 || error.status === 200 || error.status >= 500) {
        // A lost response can hide a successful commit. Read it back without replaying the write.
        try {
          if (await refresh() && !session.aborted && target.isConnected) update();
        } catch {
          // Regular polling will report the connection problem and try again.
        }
      }
    }
  }
  const conditions = [
    [rule.clients, 'client', 'clients'],
    [rule.sites, 'site', 'sites'],
    [rule.paths, 'path', 'paths'],
    [rule.servers, 'server', 'servers'],
  ].filter(([entries]) => entries.length > 0).map(([entries, one, many]) => `${entries.length === 1 ? one : many} ${entries.join(', ')}`);
  return h('li', { class: rule.enabled ? '' : 'off' },
    h('span', { class: 'position' }, `${index + 1}.`),
    h('span', { class: 'with-icon action' }, icon(rule.action === 'block' ? 'blocked' : 'ok'), rule.action === 'block' ? 'Block' : 'Allow'),
    h('div', { class: 'what' }, h('h3', {}, rule.name), h('div', { class: 'quiet-text' }, conditions.length === 0 ? 'Everything' : capital(conditions.join('; ')))),
    !isSame ? h('div', { class: 'buttons' },
      h('span', {}, rule.enabled ? 'On' : 'Off'),
      h('button', { type: 'button', 'aria-label': `View ${rule.name}`, onclick: openRule }, 'View'))
    : h('div', { class: 'buttons' },
      h('label', { class: 'check' }, h('input', {
        type: 'checkbox', 'aria-label': `On, ${rule.name}, ${position}`, checked: rule.enabled, onchange: toggle,
      }), 'On'),
      iconButton('up', `Move ${rule.name} up, ${position}`, event => move(event.currentTarget, index, index - 1, isSame), index === 0),
      iconButton('down', `Move ${rule.name} down, ${position}`, event => move(event.currentTarget, index, index + 1, isSame), index === total - 1),
      h('button', { type: 'button', 'aria-label': `Edit ${rule.name}`, onclick: openRule }, 'Edit'),
      h('button', { type: 'button', class: 'quiet', 'aria-label': `Delete ${rule.name}`, onclick: () => remove(rule, index, isSame) }, 'Delete')));
}

const capital = text => text[0].toUpperCase() + text.slice(1);

async function remove(rule, index, isSame) {
  if (await ask(`Delete the rule "${rule.name}"?`, rule.action === 'block' ? 'What it blocks becomes available again, unless another rule blocks it.' : 'What it allows is then decided by the rules below it.', 'Delete rule')) {
    await saveOrSay(config => config.rules.splice(index, 1), isSame);
  }
}

/** Opens the editor for the rule at this position, or for a new one at the end of the list. */
function edit(index) {
  const rule = state.config.rules[index] ?? { name: '', enabled: true, action: 'block', clients: [], sites: [], paths: [], servers: [] };
  // Ordering changes rule precedence. A concurrent site edit can also change
  // which destinations are included by the checkboxes in this editor.
  const isSame = remember(config => [config.rules, config.sites]);
  let read;

  const action = state.live.sync.role === 'follower' ? 'View' : 'Edit';
  openEditor(rule.name === '' ? 'Add rule' : `${action} ${rule.name}`, form => {
    const name = h('input', { value: rule.name, maxlength: 60, placeholder: 'No admin pages from outside' });
    const block = h('input', { type: 'radio', name: 'action', checked: rule.action === 'block' });
    const allowInstead = h('input', { type: 'radio', name: 'action', checked: rule.action === 'allow' });
    const clients = lines(rule.clients, 2);
    const paths = lines(rule.paths, 2);
    const sites = choices('Sites', state.config.sites.map(site => site.name), rule.sites);
    const servers = choices('Servers', [...new Set(state.config.sites.flatMap(site => site.servers.map(server => server.address)))], rule.servers);
    form.watch('sites', sites.element, sites.element);
    form.watch('servers', servers.element, servers.element);

    read = () => ({
      ...rule, name: name.value, action: block.checked ? 'block' : 'allow',
      clients: readLines(clients), paths: readLines(paths, '\n'), sites: sites.read(), servers: servers.read(),
    });

    form.trackDraft(read);
    return [
      form.field('name', 'Name', name, 'Appears in the traffic log when the rule blocks something.'),
      h('fieldset', {}, h('legend', {}, 'What it does'),
        h('label', { class: 'check' }, block, 'Block the request'),
        h('label', { class: 'check' }, allowInstead, h('span', {}, 'Allow the request', h('span', { class: 'hint' }, 'Makes an exception to the rules below it.')))),
      h('p', { class: 'quiet-text' }, 'The rule applies when everything you fill in here matches. What you leave empty matches everything.'),
      form.field('clients', 'Clients', clients, 'One per line: 10.0.0.25, 10.0.0.0/8 or 10.0.0.10-10.0.0.50'),
      sites.element,
      form.field('paths', 'Paths', paths, 'One per line. Commas and semicolons are part of the path. /admin covers that folder and everything in it. * stands for anything, as in *.bak'),
      servers.element,
    ];
  }, submit => {
    const edited = read();
    return submit(config => { config.rules[index ?? config.rules.length] = edited; }, isSame);
  }, () => `rules[${index ?? state.config.rules.length}].`);
}

/** Checkboxes for a set of names. None checked means any. */
function choices(label, names, chosen) {
  // RuleValidation resolves references to the exact spelling in the saved settings.
  const boxes = names.map(name => ({ name, control: h('input', { type: 'checkbox', checked: chosen.includes(name) }) }));
  return {
    element: h('fieldset', {}, h('legend', {}, label),
      names.length === 0 ? h('span', { class: 'quiet-text' }, 'There are none yet.') : boxes.map(({ name, control }) => h('label', { class: 'check' }, control, h('span', { class: 'wrap' }, name)))),
    read: () => boxes.filter(box => box.control.checked).map(box => box.name),
  };
}

function tryOut() {
  const client = h('input', { placeholder: '10.0.0.25', id: 'try-client' });
  const url = h('input', { placeholder: 'https://intranet.example.com/admin', id: 'try-url' });
  const answer = h('div', { class: 'answer', role: 'status' });
  const button = h('button', {}, 'Check');
  let revision = 0;
  let tested = false;
  function clear() {
    revision++;
    tested = false;
    button.disabled = false;
    fill(answer);
  }

  async function check() {
    const started = ++revision;
    const version = state.version;
    const current = () => started === revision && version === state.version && answer.isConnected;
    tested = true;
    button.disabled = true;
    fill(answer, 'Checking access…');
    try {
      const { allowed, message, country } = await call('POST', '/api/test-access', { client: client.value, url: url.value });
      if (current()) fill(answer, icon(allowed ? 'ok' : 'blocked'),
        h('span', {}, h('strong', {}, allowed ? 'Allowed. ' : 'Blocked. '), message,
          h('span', { class: 'hint' }, country ? countryLabel(country) : 'Country unknown')));
    } catch (error) {
      if (current()) fill(answer, icon('error'), h('span', {}, error.message));
    } finally {
      if (started === revision) button.disabled = false;
    }
  }

  const element = h('section', {},
    h('h2', {}, 'Try it out'),
    h('p', { class: 'quiet-text' }, 'Check the IP address, trusted countries and access rules for a URL without contacting the server. This preview does not evaluate WAF checks or redirects.'),
    h('form', {
      class: 'inline-form', oninput: clear,
      onsubmit: event => {
        event.preventDefault();
        check();
      },
    },
      h('div', { class: 'field' }, h('label', { for: 'try-client' }, 'Client\'s IP address'), client),
      h('div', { class: 'field' }, h('label', { for: 'try-url' }, 'Address'), url),
      button),
    answer);
  return { element, versionChanged: drawWhenChanged(() => { if (tested) check(); }) };
}
