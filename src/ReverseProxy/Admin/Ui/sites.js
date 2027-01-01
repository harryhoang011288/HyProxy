// The websites behind the proxy and the servers they run on.
import { h, fill, icon, iconButton, count, drawWhenChanged, formatDay } from './dom.js';
import { ask, busy, lines, number, openEditor, readLines, select, toast } from './form.js';
import { call } from './api.js';
import { remember, save, state } from './state.js';
import { changeSite, parseHeaders } from './site-edit.js';
import { countryCodes, countryLabel, countryPicker, countrySettings, effectiveCountries, getCountries } from './countries.js';
import { applyAccess } from './bulk-access.js';
import { siteAccessPreview } from './site-access.js';
import { siteWaf } from './waf-editor.js';
import { siteWafStatus } from './waf.js';

const balancing = {
  roundRobin: 'Each server in turn',
  leastBusy: 'The server with the fewest requests in progress',
  firstAvailable: 'The first server that is up; the others are standbys',
};

const newSite = {
  name: '', hosts: [], path: '/', stripPath: false, redirectToHttps: false, servers: [{ address: '', enabled: true }],
  loadBalancing: 'roundRobin', stickySessions: false, sendOriginalHost: true, timeoutSeconds: 100,
  healthCheck: { enabled: true, path: '/', intervalSeconds: 10, requireSuccess: false },
};

export const title = 'Sites';

function globalLists(config) {
  return { ...countrySettings(config), countryGroups: config.countryGroups ?? [] };
}

export function open(page) {
  const list = h('div', { class: 'page' });
  let preview;
  const editSite = site => {
    const index = site && state.config.sites.findIndex(current => current.name === site.name);
    if (index === -1) return toast('Sites changed. Reopen the site from the current list.');
    preview = edit(index);
  };
  const apply = h('button', { type: 'button', onclick: () => applyAccess(apply) }, 'Apply access settings');
  const add = h('button', { type: 'button', class: 'primary', onclick: () => editSite() }, 'Add site');
  fill(page,
    h('header', {}, h('h1', {}, title), h('div', { class: 'buttons' }, apply, add)),
    list);
  let activity = new Map();

  const draw = drawWhenChanged(({ sites, listen, globalCountries, follower }) => {
    activity = new Map();
    fill(list, sites.length === 0 && (follower
      ? h('section', {}, h('h2', {}, 'No sites yet'), h('p', {}, 'Add sites on the publisher.'))
      : firstSteps(true)),
      sites.map(site => describe(site, listen, globalCountries, activity, () => editSite(site), follower)));
  });

  return () => {
    const follower = state.live.sync.role === 'follower';
    add.hidden = follower;
    apply.hidden = !state.config.sites.length || follower;
    if (preview && !preview.element.isConnected) preview = null;
    preview?.checkVersion();
    const liveSites = state.live.version === state.version ? state.live.sites : [];
    const live = new Map(liveSites.map(site => [site.name, site]));
    draw({
      follower,
      listen: state.config.listen,
      globalCountries: globalLists(state.config),
      // The number of requests in progress changes all the time, so it is updated on its own below.
      sites: state.config.sites.map(site => {
        const { servers = [], certificates = [] } = live.get(site.name) ?? {};
        const firewall = (site.waf || state.config.waf) && siteWafStatus(site.waf, state.config.waf);
        return { ...site, certificates, firewall, states: servers.map(({ active, ...rest }) => rest) };
      }),
    });
    for (const site of liveSites) {
      for (const server of site.servers) {
        const place = activity.get(`${site.name} ${server.address}`);
        if (place !== undefined) {
          place.textContent = server.active > 0 ? `, ${count(server.active, 'request')} in progress` : '';
        }
      }
    }
  };
}

/** What to do right after the installation. */
export function firstSteps(onSitesPage = false) {
  return h('section', {},
    h('h2', {}, 'Publish your first site'),
    h('ol', { class: 'setup' },
      h('li', {}, onSitesPage ? h('strong', {}, 'Choose Add site') : h('a', { href: '#sites' }, 'Open Sites'),
        h('p', {}, 'Enter the host name visitors use and the address of the server behind it.')),
      h('li', {}, h('a', { href: '#access' }, 'Allow access'),
        h('p', {}, 'Allow your visitors’ IP addresses. By default, only this server can connect.')),
      h('li', {}, h('strong', {}, 'Update DNS'),
        h('p', {}, 'Point the site’s host name to this proxy server.'))));
}

function describe(site, listen, globalCountries, activity, onEdit, follower) {
  const action = follower ? 'View' : 'Edit';
  const allowed = effectiveCountries(site, globalCountries);
  const source = globalCountries.requireTrustedCountry
    ? site.requireTrustedCountry ? 'Global and site lists' : 'Global list'
    : 'Site list';
  const summary = [
    site.servers.length > 1 && balancing[site.loadBalancing],
    site.stickySessions && 'Visitors stay on the same server',
    site.redirectToHttps && 'http:// is sent to https://',
    site.requestsPerMinute > 0 && `${site.requestsPerMinute} requests per minute per client IP`,
    site.stripPath && `${site.path} is removed before passing on`,
    !site.healthCheck.enabled && 'Servers are not checked regularly',
  ].filter(Boolean);
  return h('section', {},
    h('header', {}, h('h2', {}, site.name),
      h('div', { class: 'buttons' },
        h('button', { type: 'button', onclick: onEdit, 'aria-label': `${action} ${site.name}` }, action),
        !follower && h('button', { type: 'button', class: 'quiet', onclick: () => remove(site), 'aria-label': `Delete ${site.name}` }, 'Delete'))),
    h('dl', { class: 'facts' },
      h('dt', {}, site.hosts.length === 1 ? 'Address' : 'Addresses'),
      h('dd', {}, site.hosts.map(host => h('div', {}, host === '*' ? 'Any name' : host, site.path === '/' ? '' : site.path))),
      h('dt', {}, site.servers.length === 1 ? 'Server' : 'Servers'),
      h('dd', {}, h('ul', { class: 'servers' }, site.servers.map(server => describeServer(site, server, activity)))),
      site.firewall && [h('dt', {}, 'WAF'), h('dd', {}, site.firewall)],
      allowed !== null && [
        h('dt', {}, 'Trusted countries'),
        h('dd', {}, allowed.length > 0
          ? h('div', { class: 'country-summary' }, allowed.map(countryLabel).sort().join(', '))
          : h('div', { class: 'with-icon' }, icon('warning'), 'No country passes both checks. This site is inaccessible.'),
        h('span', { class: 'hint' }, source),
        globalCountries.requireTrustedCountry && globalCountries.trustedCountryGroups.length > 0 &&
          h('span', { class: 'hint' }, 'Global groups · ', globalCountries.trustedCountryGroups.join(', ')),
        site.requireTrustedCountry && site.trustedCountryGroups?.length > 0 &&
          h('span', { class: 'hint' }, 'Site groups · ', site.trustedCountryGroups.join(', '))),
      ],
      listen.httpsPort !== null && site.certificates.length > 0 && [
        h('dt', {}, 'Certificate'),
        h('dd', {}, site.certificates.map(certificate => describeCertificate(certificate, site))),
      ],
      summary.length > 0 && [h('dt', {}, 'Settings'), h('dd', {}, summary.map(text => h('div', {}, text)))]));
}

function describeServer(site, server, activity) {
  const known = site.states.find(item => item.address === server.address);
  const [picture, text] = {
    up: ['ok', 'Up'],
    down: ['error', known?.problem ? `Down. ${known.problem}` : 'Down'],
    off: ['off', 'Switched off'],
  }[known?.state] ?? ['unknown', site.healthCheck.enabled ? 'Not checked yet' : 'Not checked'];
  const active = h('span', { class: 'quiet-text' });
  activity.set(`${site.name} ${server.address}`, active);
  return h('li', {},
    h('span', { class: 'wrap' }, server.address),
    h('div', { class: 'stack' },
      h('div', { class: 'with-icon' }, icon(picture), h('span', {}, text, active)),
      known?.windowsSignIn && h('div', { class: 'with-icon' }, icon('warning'), h('span', {}, 'Asks for Windows sign-in, which can\'t pass through this proxy'))));
}

function describeCertificate({ host, found, expires, soon, trusted }, site) {
  if (!found) {
    return h('div', { class: 'with-icon' }, icon(site.redirectToHttps ? 'error' : 'info'),
      h('span', {}, `None for ${host}, so https:// does not work for this name. `, h('a', { href: '#certificates' }, 'How to add one')));
  }

  return h('div', { class: 'with-icon' }, icon(soon || !trusted ? 'warning' : 'ok'),
    h('span', {}, `${host}: valid until ${formatDay(new Date(expires))}`, trusted ? '' : ', but this server does not trust its issuer'));
}

async function remove(site) {
  const index = state.config.sites.findIndex(other => other.name === site.name);
  if (index < 0) return;
  const unchanged = remember(config => [config.sites, config.rules]);
  const affected = changeSite(structuredClone(state.config), index, null);
  if (await ask(`Delete ${site.name}?`, ['Visitors will lose access to this site.', ...affected].join(' '), 'Delete site')) {
    try {
      await save(config => changeSite(config, index, null), unchanged);
      toast(`${site.name} was deleted.`);
    } catch (error) {
      toast(error.message);
    }
  }
}

/** Opens the editor for the site at this position, or for a new one. */
function edit(index) {
  const site = index === undefined ? newSite : structuredClone(state.config.sites[index]);
  const countries = countrySettings(site);
  const globalCountries = globalLists(state.config);
  const isSame = remember(config => [config.sites, config.rules, globalLists(config), config.waf]);
  let originals;
  let read;
  let preview;

  const action = state.live.sync.role === 'follower' ? 'View' : 'Edit';
  openEditor(site.name === '' ? 'Add site' : `${action} ${site.name}`, form => {
    const name = h('input', { value: site.name, maxlength: 60, placeholder: 'Intranet' });
    const hosts = lines(site.hosts, 2);
    const servers = serverRows(form, site.servers, () => ({
      hosts: readLines(hosts),
      sendOriginalHost: originalHost.control.checked,
      path: healthPath.value,
      requireSuccess: strict.control.checked,
      requestHeaders: parseHeaders(requestHeaders.value),
    }), rowCount => {
      together.hidden = rowCount < 2;
      preview.invalidate();
    });
    originals = servers.originals;
    const policy = select(site.loadBalancing, balancing);
    const sticky = form.check('stickySessions', 'Keep each visitor on the same server', site.stickySessions, 'For sites that forget the sign-in or the shopping cart when a request reaches another server. Uses a cookie.');
    const together = h('div', { class: 'fields', hidden: site.servers.length < 2 }, form.field('loadBalancing', 'Share the requests', policy), sticky.field);
    const redirect = form.check('redirectToHttps', 'Send visitors from http:// to https://', site.redirectToHttps, 'Needs a certificate for the site\'s name in the Windows certificate store.');
    const path = h('input', { value: site.path });
    const strip = form.check('stripPath', 'Remove this path before passing requests on', site.stripPath);
    const originalHost = form.check('sendOriginalHost', 'Tell the server which name the visitor used', site.sendOriginalHost, 'Switch off if the server only answers to its own name.');
    const timeout = number(site.timeoutSeconds, 1, 86400);
    const limit = number(site.requestsPerMinute ?? 0, 0, 1000000);
    const firewall = siteWaf(form, site.waf, state.config.waf);
    const headerText = headers => lines(Object.entries(headers ?? {}).map(([name, value]) => name + ': ' + value));
    const requestHeaders = headerText(site.requestHeaders);
    const responseHeaders = headerText(site.responseHeaders);
    const check = form.check('healthCheck.enabled', 'Check regularly whether the servers are up', site.healthCheck.enabled);
    const healthPath = h('input', { value: site.healthCheck.path });
    const interval = number(site.healthCheck.intervalSeconds, 2, 3600);
    const strict = form.check('healthCheck.requireSuccess', 'Only a success (status 200 to 299) counts as up', site.healthCheck.requireSuccess, 'Otherwise a sign-in page or a redirect is fine too, and only errors of the server (500 and above) count as down.');

    // These probe inputs are shared by every server in the editor.
    for (const control of [hosts, originalHost.control, healthPath, strict.control, requestHeaders]) {
      control.addEventListener('input', servers.clearTests);
    }

    read = () => ({
      ...site,
      ...countries,
      name: name.value,
      hosts: readLines(hosts),
      servers: servers.read(),
      loadBalancing: policy.value,
      stickySessions: sticky.control.checked,
      redirectToHttps: redirect.control.checked,
      path: path.value,
      stripPath: strip.control.checked,
      sendOriginalHost: originalHost.control.checked,
      acceptAnyCertificate: false,
      requestsPerMinute: limit.valueAsNumber || 0,
      waf: firewall.read(),
      requestHeaders: parseHeaders(requestHeaders.value),
      responseHeaders: parseHeaders(responseHeaders.value),
      timeoutSeconds: timeout.valueAsNumber || 0,
      healthCheck: { enabled: check.control.checked, path: healthPath.value, intervalSeconds: interval.valueAsNumber || 0, requireSuccess: strict.control.checked },
    });

    // Original server addresses also affect how rules are remapped on save.
    form.trackDraft(() => [read(), originals()]);
    preview = siteAccessPreview(form, { index, read, originals, isSame, hosts, path });
    const fields = [
      form.field('name', 'Name', name, 'For this page, the rules and the log.'),
      form.field('hosts', 'Host names', hosts, 'What visitors type into their browser, one name per line: intranet.example.com, *.example.com for all names below it, or * for any name.'),
      servers.element,
      together,
      redirect.field,
      siteCountries(form, countries, globalCountries),
      firewall.element,
      h('details', { class: 'more' }, h('summary', {}, 'More settings'), h('div', { class: 'fields' },
        form.field('path', 'Path', path, 'With /app, only addresses that start with /app belong to this site. / means everything.'), strip.field,
        originalHost.field,
        form.field('timeoutSeconds', 'Give up after this many seconds without data', timeout, 'Also closes WebSockets that are silent for so long.'),
        form.field('requestsPerMinute', 'Requests per minute per client IP', limit, '0 means unlimited. Counts reset each minute on each proxy.'),
        form.field('requestHeaders', 'Set request headers', requestHeaders, 'One per line, for example X-Site: Intranet. These also go to health checks and manual tests. Keep secrets out of settings.'),
        form.field('responseHeaders', 'Set response headers', responseHeaders, 'One per line, for example X-Frame-Options: SAMEORIGIN. Existing values are replaced.'),
        check.field,
        h('div', { class: 'side-by-side' },
          form.field('healthCheck.path', 'Page to check', healthPath),
          form.field('healthCheck.intervalSeconds', 'Seconds between checks', interval)),
        strict.field)),
    ];
    return [h('div', { class: 'fields', oninput: preview.invalidate }, fields), preview.element];
  }, async submit => {
    if (!isSame()) throw new Error('Sites or access settings changed. Reopen this site before saving.');
    const edited = read();
    const original = originals();
    const apply = config => changeSite(config, index, edited, original);
    const affected = apply(structuredClone(state.config));
    if (affected.length && !await ask('Update access rules?', affected.join('. '), 'Save changes')) {
      throw new Error('No changes were saved.');
    }
    await submit(apply, isSame);
  }, () => `sites[${index ?? state.config.sites.length}].`);
  return preview;
}

/** Opening the site editor does not need to load a list of every country. */
function siteCountries(form, draft, globalCountries) {
  const summary = h('summary');
  const fields = h('div', { class: 'fields', oninput: describeSelection });
  const section = h('details', { class: 'more', ontoggle: () => {
    if (section.open && !fields.hasChildNodes()) load();
  } }, summary, fields);

  function describeSelection() {
    const status = draft.requireTrustedCountry ? `${countryCodes(draft, globalCountries.countryGroups).length} selected` : globalCountries.requireTrustedCountry ? 'Global only' : 'Off';
    fill(summary, 'Trusted countries', h('span', { class: 'quiet-text' }, ' · ', status));
  }

  async function load() {
    fill(fields, h('p', { role: 'status' }, 'Loading countries…'));
    try {
      const catalogue = await getCountries();
      if (fields.isConnected) fill(fields, countryPicker(form, draft, catalogue, { globalSettings: globalCountries }));
    } catch (error) {
      fill(fields, h('p', { role: 'alert' }, error.message),
        h('div', { class: 'buttons' }, h('button', { type: 'button', onclick: load }, 'Try again')));
    }
  }

  describeSelection();
  return section;
}

/** The list of servers in the editor. */
function serverRows(form, servers, testOptions, onchange) {
  const rows = h('div', { class: 'fields' });

  function add(server) {
    const address = h('input', { value: server.address, placeholder: 'http://10.0.0.11:8080', 'aria-label': 'Address of the server' });
    const enabled = h('input', { type: 'checkbox', checked: server.enabled });
    const answer = h('div', { class: 'answer', role: 'status' });
    const test = h('button', { type: 'button', onclick: () => busy(test, async () => {
      // Editing any submitted input removes this marker, invalidating both kinds of reply.
      const pending = h('span', { class: 'quiet-text' }, 'Asking the server…');
      fill(answer, pending);
      try {
        const { ok, message } = await call('POST', '/api/test-server', { address: address.value, ...testOptions() });
        if (pending.isConnected) fill(answer, icon(ok ? 'ok' : 'error'), h('span', {}, message));
      } catch (error) {
        if (pending.isConnected) fill(answer, icon('error'), h('span', {}, error.message));
      }
    }) }, 'Test');
    const row = h('div', { class: 'server-row' }, address, h('label', { class: 'check' }, enabled, 'In use'), test,
      iconButton('remove', 'Remove this server', () => {
        row.remove();
        onchange(rows.children.length);
      }), answer);
    row.originalAddress = server.address;
    row.read = () => ({ address: address.value, enabled: enabled.checked });
    row.clearTest = () => fill(answer);
    address.addEventListener('input', row.clearTest);
    form.watch(() => `servers[${[...rows.children].indexOf(row)}]`, address, row);
    rows.append(row);
    onchange(rows.children.length);
  }

  // Calls onchange only once the editor is complete.
  queueMicrotask(() => servers.forEach(add));
  const addButton = h('button', { type: 'button', onclick: () => add({ address: '', enabled: true }) }, 'Add server');
  const element = h('fieldset', {}, h('legend', {}, 'Servers'),
    h('span', { class: 'quiet-text' }, 'HyProxy shares requests between available servers. Each HTTPS server needs a valid certificate trusted by this computer.'),
    rows, h('div', { class: 'buttons' }, addButton));
  form.watch('servers', addButton, element);
  return {
    element,
    originals: () => [...rows.children].map(row => row.originalAddress),
    read: () => [...rows.children].map(row => row.read()),
    clearTests: () => [...rows.children].forEach(row => row.clearTest()),
  };
}
