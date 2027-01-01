// Ports, the traffic log and the password of this page.
import { h, fill, icon, drawWhenChanged, formatNumber } from './dom.js';
import { busy, Form, number, saving, toast } from './form.js';
import { call, currentName, useKey } from './api.js';
import { remember, save, state } from './state.js';
import { configHistory } from './history.js';
import { globalWaf } from './waf-editor.js';

export const title = 'Settings';

export function focusRoutes() {
  const heading = document.getElementById('route-title');
  heading.focus({ preventScroll: true });
  heading.scrollIntoView({ block: 'center' });
}

export function open(page) {
  const ports = h('div', { class: 'stack' });
  const routes = h('div', { class: 'stack wrap', role: 'status', 'aria-label': 'Route status' });
  const inspection = h('div', { class: 'stack wrap' });
  const sync = h('p', { role: 'status' });
  const firewall = globalWaf();
  fill(page, h('header', {}, h('h1', {}, title)), portForm(ports),
    h('section', {}, h('h2', { id: 'route-title', tabindex: -1 }, 'Route status'), routes),
    firewall.element,
    h('section', { 'aria-labelledby': 'inspection-title' }, h('h2', { id: 'inspection-title' }, 'WAF inspection health'), inspection),
    logForm(), passwordForm(), countryDatabase(), about(), configHistory(sync));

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
  return () => {
    drawPorts(state.live.ports);
    if (state.live.version === state.version) drawRoutes(state.live.routes);
    else drawRoutes(null);
    drawInspection(state.live.inspection);
    firewall.update();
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
  };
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

/** A form that saves one part of the settings: "listen" or "log". */
function section(part, heading, build, read) {
  const form = new Form();
  let isSame = remember(config => config[part]);
  const button = h('button', { class: 'primary' }, 'Save');
  return h('section', {}, h('h2', {}, heading), h('form', {
    class: 'fields',
    onsubmit: event => {
      event.preventDefault();
      form.clear();
      const edited = read();
      saving(button, () => save(config => { config[part] = edited; }, isSame)).then(() => {
        isSame = remember(config => config[part]);
        if (part === 'listen') toast('Saved. Check the active ports above.');
      }, error => form.showError(error));
    },
  }, build(form), h('div', { class: 'buttons' }, button), form.general));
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
  });
}

function logForm() {
  const { log } = state.config;
  const keep = number(log.keepDays, 1, 3650);
  const size = number(log.maxTotalMegabytes, 10, 1000000);
  let enabled;
  let queries;
  return section('log', 'Traffic log', form => {
    enabled = form.check('log.enabled', 'Write every request to a file', log.enabled);
    queries = form.check('log.queryStrings', 'Include query parameter names in CSV files', log.queryStrings, 'Values are omitted. The Traffic page always hides the entire query string.');
    const updateQueries = () => { queries.control.disabled = !enabled.control.checked; };
    enabled.control.addEventListener('change', updateQueries);
    updateQueries();
    return [
      h('p', { class: 'quiet-text' }, 'One CSV file per day, for Excel or any log tool, in ', h('code', {}, state.live.logFolder)),
      enabled.field, queries.field,
      h('div', { class: 'side-by-side' },
        form.field('log.keepDays', 'Keep files for this many days', keep),
        form.field('log.maxTotalMegabytes', 'Use at most this many megabytes', size, 'The oldest files are deleted first.')),
    ];
  }, () => ({ enabled: enabled.control.checked, queryStrings: queries.control.checked, keepDays: keep.valueAsNumber || 0, maxTotalMegabytes: size.valueAsNumber || 0 }));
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
