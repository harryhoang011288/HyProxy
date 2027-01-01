// Ports, the traffic log and the password of this page.
import { h, fill, icon, drawWhenChanged, formatNumber } from './dom.js';
import { busy, Form, number, saving, toast } from './form.js';
import { call, currentName, useKey } from './api.js';
import { remember, save, state } from './state.js';
import { configHistory } from './history.js';
import { globalWaf } from './waf-editor.js';

export const title = 'Settings';

// Keep the forms mounted when jumping between sections or following browser history.
export function focusSection(key) {
  const heading = document.getElementById('settings-section-' + key)?.querySelector('h2');
  if (!heading) return false;
  document.getElementById('jump-to').value = key;
  heading.focus({ preventScroll: true });
  heading.scrollIntoView({ block: 'start' });
  return true;
}

function index(sections) {
  const options = Object.entries(sections).map(([key, section]) => {
    section.id = 'settings-section-' + key;
    const heading = section.querySelector('h2');
    heading.tabIndex = -1;
    return h('option', { value: key }, key === 'history' ? 'Sync and backups' : heading.textContent);
  });
  const select = h('select', { id: 'jump-to' }, options);
  return h('form', { class: 'section-index', onsubmit: event => {
    event.preventDefault();
    const target = '#settings/' + select.value;
    if (location.hash === target) focusSection(select.value);
    else location.hash = target;
  } }, h('label', { for: select.id }, 'Jump to'), select, h('button', {}, 'Go'));
}

export function open(page) {
  const ports = h('div', { class: 'stack' });
  const routes = h('div', { class: 'stack wrap', role: 'status', 'aria-label': 'Route status' });
  const inspection = h('div', { class: 'stack wrap' });
  const sync = h('p', { role: 'status' });
  const firewall = globalWaf();
  const listeners = portForm(ports);
  const logging = logForm();
  const history = configHistory(sync);
  const sections = {
    ports: listeners.element,
    routes: h('section', {}, h('h2', {}, 'Route status'), routes),
    waf: firewall.element,
    inspection: h('section', { 'aria-labelledby': 'inspection-title' }, h('h2', { id: 'inspection-title' }, 'WAF inspection health'), inspection),
    log: logging.element,
    password: passwordForm(),
    countries: countryDatabase(),
    file: about(),
    history: history.element,
  };
  fill(page, h('header', {}, h('h1', {}, title), index(sections)), Object.values(sections));

  const drawInspection = drawWhenChanged(health => showInspection(inspection, health));
  const drawRoutes = drawWhenChanged(route => {
    if (!route) {
      fill(routes, h('p', {}, 'Checking route status…'));
      return;
    }
    const labels = { ready: 'Routes ready', pending: 'Applying routes', retrying: 'Retrying route update', failed: 'Route update failed' };
    fill(routes,
      h('p', { class: route.state === 'failed' ? 'problem' : 'answer' },
        icon(route.state === 'ready' ? 'ok' : route.state === 'failed' ? 'error' : 'warning'),
        h('span', {}, h('strong', {}, labels[route.state]), ' · Retries ', route.retries,
          route.state !== 'ready' && ` · Pending for ${route.pendingMilliseconds} ms`, route.failure && `. ${route.failure}`)),
      h('p', {}, 'Committed revision ', h('code', {}, route.committedRevision)),
      h('p', {}, 'Last applied revision ', h('code', {}, route.appliedRevision ?? 'none')));
  });
  const drawPorts = drawWhenChanged(items => fill(ports, items.map(port => h('div', { class: 'answer' },
    icon(port.problem !== null ? 'error' : port.warning !== null || port.wanted !== port.open ? 'warning' : port.open === null ? 'off' : 'ok'),
    h('span', {}, h('strong', {}, port.name), ` · Configured ${port.wanted ?? 'off'} · Active ${port.open ?? 'none'}`,
      port.problem && `. ${port.problem} The proxy keeps trying.`, port.warning && `. ${port.warning}`)))));
  function update() {
    drawPorts(state.live.ports);
    if (state.live.version === state.version) drawRoutes(state.live.routes);
    else drawRoutes(null);
    drawInspection(state.live.inspection);
    firewall.update();
    listeners.update();
    logging.update();
    history.update();
    const { role, problem, countryDatabaseVerified, publisherProblem, publisherHeartbeatUtc } = state.live.sync;
    const labels = {
      standalone: 'This server manages its own settings.',
      publisher: 'Publisher. Other servers use these settings with their own listeners.',
      follower: 'Read-only follower. Change shared settings on the publisher.',
    };
    const follower = role === 'follower' && !problem;
    const check = follower && (countryDatabaseVerified
      ? 'Country database matches the publisher.'
      : 'No database fingerprint from the publisher. Only settings without country checks can sync.');
    const heartbeat = publisherHeartbeatUtc && 'Last publisher heartbeat ' + new Date(publisherHeartbeatUtc).toLocaleString() + '.';
    sync.textContent = [labels[role], problem, check, heartbeat, publisherProblem].filter(Boolean).join(' ');
    sync.className = problem || publisherProblem || (follower && !countryDatabaseVerified) ? 'problem' : 'quiet-text';
  }

  // Only the two inline settings forms participate. Remember edit order, never password fields.
  const edited = new Set();
  for (const editor of [listeners, logging]) {
    editor.element.addEventListener('input', ({ target }) => {
      edited.delete(target);
      edited.add(target);
    });
  }
  const drafts = () => state.config ? [...listeners.dirty(), ...logging.dirty()] : [];
  update.hasDraft = () => drafts().length > 0;
  update.focusDraft = () => {
    const dirty = drafts();
    const target = [...edited].reverse().find(input => dirty.includes(input)) ?? dirty[0];
    if (!target) return false;
    if (target.matches(':disabled') || target.form.inert) {
      return focusSection(listeners.element.contains(target) ? 'ports' : 'log');
    }
    target.focus();
    return true;
  };
  return update;
}

function showInspection(panel, health) {
  const engine = { uninitialized: 'Engine idle', ready: 'Engine ready', unavailable: 'Engine unavailable' };
  const preparation = { unused: 'No warmup yet', succeeded: 'Warmup succeeded', failed: 'Warmup failed' };
  const last = { none: 'none yet', succeeded: 'succeeded', engine: 'engine error', timeout: 'timed out',
    inputLimit: 'input limit reached', invalidUri: 'invalid URI' };
  const problem = health.enabled && health.engine === 'unavailable';
  const queue = health.queue;
  fill(panel,
    h('p', { class: problem ? 'problem' : 'answer' },
      icon(problem ? 'error' : !health.enabled ? 'off' : health.engine === 'ready' ? 'ok' : 'warning'),
      h('span', {}, h('strong', {}, health.enabled ? 'Core Rule Set enabled' : 'Core Rule Set off'),
        ' · ', engine[health.engine], ' · ', preparation[health.preparation], ' · Last evaluation ', last[health.lastEvaluation])),
    h('p', {}, `Active ${queue.active} of ${queue.permits} · Waiting ${queue.depth} of ${queue.queueLimit} · Peak queue ${queue.peakDepth}`),
    h('p', { class: 'quiet-text' }, 'All sites since process start'),
    h('p', {}, `Completed ${formatNumber(health.completed)} · Engine errors ${formatNumber(health.engineErrors)} · Timeouts ${formatNumber(health.timeouts)}`),
    h('p', {}, `Waits ${formatNumber(queue.waits)} · Total wait ${formatNumber(queue.totalWaitMs)} ms · Longest wait ${formatNumber(queue.maxWaitMs)} ms`),
    h('p', {}, `Queue full ${formatNumber(queue.full)} · Wait expired ${formatNumber(queue.expired)} · Cancelled while waiting ${formatNumber(queue.cancelled)}`));
}

/** Refresh untouched controls in place. A changed draft needs a decision before it can be saved. */
function section(part, heading, build, read, write, describe) {
  const form = new Form();
  const button = h('button', { class: 'primary' }, 'Save');
  const help = h('p', { class: 'quiet-text', hidden: true }, part === 'listen'
    ? 'Follower ports are local. Stop the service, edit listen in the local file and restart the service.'
    : 'Change traffic logging on the publisher.');
  const comparison = h('div', { class: 'stack', role: 'status' });
  const conflict = h('div', { class: 'stack section-conflict', hidden: true }, comparison,
    h('div', { class: 'buttons' },
      h('button', { type: 'button', onclick: () => resolve(true) }, 'Use latest values'),
      h('button', { type: 'button', onclick: () => resolve(false) }, 'Keep my draft')));
  const fields = h('fieldset', { class: 'fields' }, build(form), conflict, h('div', { class: 'buttons' }, button));
  const controls = describe();
  let base = state.config[part];
  let isSame = remember(config => config[part]);
  let reviewed;

  function resolve(reload) {
    if (reviewed !== state.config[part]) {
      update();
      return;
    }
    adopt(reload);
    if (!reload) toast('Draft kept. Review your changes before saving.');
    button.focus();
  }

  function adopt(reload) {
    base = state.config[part];
    isSame = remember(config => config[part]);
    reviewed = undefined;
    if (reload) write(base);
    form.clear();
    conflict.hidden = true;
    button.disabled = false;
  }

  // A partial number can read as an empty optional port. Unlike :invalid, validity
  // still reports the unfinished input when a follower disables the fieldset.
  const changes = (saved, draft) => controls.filter(({ key, control }) => !control.validity.valid || draft[key] !== saved[key]);
  const dirty = () => changes(state.config[part], read()).map(item => item.control);
  const value = item => item === true ? 'On' : item === false ? 'Off' : item ?? 'Off';
  const compare = drawWhenChanged(items => {
    fill(comparison, h('strong', {}, 'Changed elsewhere. Your draft is still here.'),
      items.map(([label, saved, draft]) =>
        h('p', {}, label, ' · Saved ', h('strong', {}, saved), ' · Draft ', h('strong', {}, draft))));
  });
  function showChanges(draft) {
    compare(changes(reviewed, draft).map(({ key, control, label }) =>
      [label, value(reviewed[key]), control.validity.badInput ? 'Incomplete' : value(draft[key])]));
  }
  function update() {
    const follower = state.live.sync.role === 'follower';
    fields.disabled = follower;
    help.hidden = !follower;
    if (fields.form.inert) return; // Wait for this submission to finish.
    const draft = read();
    const equal = saved => changes(saved, draft).length === 0;
    if (isSame()) {
      reviewed = undefined;
      conflict.hidden = true;
      button.disabled = false;
    } else if ((!reviewed && equal(base)) || equal(state.config[part])) {
      adopt(true);
    } else {
      // A follower hides the choices without resolving the conflict.
      reviewed = state.config[part];
      showChanges(draft);
      conflict.hidden = follower;
      button.disabled = true;
    }
  }

  const element = h('section', {}, h('h2', {}, heading), help, h('form', {
    class: 'fields',
    oninput: () => { if (!conflict.hidden) showChanges(read()); },
    onsubmit: event => {
      event.preventDefault();
      if (fields.disabled || button.disabled) return;
      form.clear();
      const edited = read();
      saving(button, () => save(config => { config[part] = edited; }, isSame)).then(() => {
        adopt(true);
        if (part === 'listen') toast('Saved. Check the active ports above.');
      }, error => {
        update();
        if (conflict.hidden) form.showError(error);
      });
    },
  }, fields, form.general));
  return { element, update, dirty };
}

function portForm(status) {
  const { listen } = state.config;
  const http = number(listen.httpPort, 1, 65535);
  const https = number(listen.httpsPort, 1, 65535);
  const admin = number(listen.adminPort, 1, 65535);
  const address = h('input', { value: listen.address });
  return section('listen', 'Ports', form => [
    status,
    h('div', { class: 'side-by-side' },
      form.field('listen.httpPort', 'HTTP port', http, 'Usually 80. Leave empty to switch HTTP off.'),
      form.field('listen.httpsPort', 'HTTPS port', https, 'Usually 443. Leave empty to switch HTTPS off.'),
      form.field('listen.adminPort', 'Port of this page', admin, 'This page can only be opened on the server itself.')),
    form.field('listen.address', 'IP address', address, '* listens on all addresses of this server. Enter one of them to leave the others to another program, such as IIS.'),
  ], () => {
    const port = control => Number.isNaN(control.valueAsNumber) ? null : control.valueAsNumber;
    return { address: address.value, httpPort: port(http), httpsPort: port(https), adminPort: port(admin) ?? 0 };
  }, current => {
    address.value = current.address;
    http.value = current.httpPort ?? '';
    https.value = current.httpsPort ?? '';
    admin.value = current.adminPort;
  }, () => [
    { key: 'address', control: address, label: 'IP address' },
    { key: 'httpPort', control: http, label: 'HTTP port' },
    { key: 'httpsPort', control: https, label: 'HTTPS port' },
    { key: 'adminPort', control: admin, label: 'Admin port' },
  ]);
}

function logForm() {
  const { log } = state.config;
  const keep = number(log.keepDays, 1, 3650);
  const size = number(log.maxTotalMegabytes, 10, 1000000);
  let enabled;
  let queries;
  const updateQueries = () => { queries.control.disabled = !enabled.control.checked; };
  return section('log', 'Traffic log', form => {
    enabled = form.check('log.enabled', 'Write every request to a file', log.enabled);
    queries = form.check('log.queryStrings', 'Include query parameter names in CSV files', log.queryStrings, 'Values are omitted. The Traffic page always hides the entire query string.');
    enabled.control.addEventListener('change', updateQueries);
    updateQueries();
    return [
      h('p', { class: 'quiet-text' }, 'One CSV file per day, for Excel or any log tool, in ', h('code', {}, state.live.logFolder)),
      enabled.field, queries.field,
      h('div', { class: 'side-by-side' },
        form.field('log.keepDays', 'Keep files for this many days', keep),
        form.field('log.maxTotalMegabytes', 'Use at most this many megabytes', size, 'The oldest files are deleted first.')),
    ];
  }, () => ({ enabled: enabled.control.checked, queryStrings: queries.control.checked, keepDays: keep.valueAsNumber || 0, maxTotalMegabytes: size.valueAsNumber || 0 }), current => {
    enabled.control.checked = current.enabled;
    queries.control.checked = current.queryStrings;
    keep.value = current.keepDays;
    size.value = current.maxTotalMegabytes;
    updateQueries();
  }, () => [
    { key: 'enabled', control: enabled.control, label: 'Logging' },
    { key: 'queryStrings', control: queries.control, label: 'Query names' },
    { key: 'keepDays', control: keep, label: 'Retention (days)' },
    { key: 'maxTotalMegabytes', control: size, label: 'Limit (MB)' },
  ]);
}

function passwordForm() {
  const form = new Form();
  const field = (autocomplete, minlength) => h('input', { type: 'password', autocomplete, minlength, required: true });
  const current = field('current-password');
  const wanted = field('new-password', 12);
  const repeated = field('new-password');
  const button = h('button', { class: 'primary' }, 'Change password');
  return h('section', {}, h('h2', {}, `Password for ${currentName()}`), h('form', {
    class: 'fields',
    onsubmit: event => {
      event.preventDefault();
      form.clear();
      if (wanted.value !== repeated.value) {
        form.showError({ message: 'The two new passwords are different.' });
        return;
      }

      busy(button, () => call('POST', '/api/password', { current: current.value, new: wanted.value })).then(({ key }) => {
        useKey(key);
        event.target.reset();
        toast('Your password was changed. Your other sessions have ended.');
      }, error => form.showError(error));
    },
  },
    h('input', { type: 'text', autocomplete: 'username', value: currentName(), hidden: true }),
    h('div', { class: 'side-by-side' },
      form.field('current', 'Current password', current),
      form.field('new', 'New password', wanted, 'At least 12 characters'),
      form.field('repeated', 'New password again', repeated)),
    h('div', { class: 'buttons' }, button), form.general));
}

function countryDatabase() {
  const status = h('div', { class: 'stack wrap', role: 'status' }, 'Checking the active database…');
  call('GET', '/api/countries').then(({ version }) => {
    if (version.problem) throw new Error(version.problem);
    const age = version.ageDays === 0 ? 'today' : version.ageDays === 1 ? '1 day ago' : `${version.ageDays} days ago`;
    fill(status, h('p', {}, h('strong', {}, version.source), ' · Built ', version.updated, ' · ', age),
      h('p', { class: 'quiet-text' }, 'SHA-256 · ', h('code', {}, version.sha256)));
  }).catch(error => fill(status, h('p', { class: 'problem' }, error.message)));
  return h('section', {}, h('h2', {}, 'Country database'), status,
    h('p', { class: 'quiet-text' }, 'Install a verified local update with ', h('code', {}, 'ReverseProxy.exe country-db --file <mmdb> --sha256 <digest>'),
      '. Restart HyProxy to activate it. Use the same file on all synchronized proxies.'));
}

function about() {
  return h('section', {}, h('h2', {}, 'Settings file'),
    h('p', { class: 'quiet-text' }, 'Site, access, port and log settings are in ', h('code', {}, state.live.configFile),
      '. You can also edit that file by hand: the proxy notices within a few seconds. Before every change made here, a copy is kept in the folder "backups" next to it.'));
}
