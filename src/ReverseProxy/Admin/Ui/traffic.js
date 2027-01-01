// The start page: how much is going on, and a sample of the latest requests.
import { h, fill, icon, count, drawWhenChanged, formatBytes, formatDuration, formatNumber, formatTime } from './dom.js';
import { trafficChart } from './chart.js';
import { countryLabel } from './countries.js';
import { firstSteps } from './sites.js';
import { state } from './state.js';
import { wafAction, wafFinding } from './waf.js';
import { showSecurityReport } from './waf-report.js';

const rowsToShow = 200;
const denials = {
  globalCountry: 'Global country list',
  siteCountry: 'Site country list',
  addressList: 'IP address list',
  accessRule: 'Access rule',
  rateLimit: 'Rate limit',
  waf: 'WAF',
};
const locationName = code => code ? countryLabel(code) : 'Unknown';
const siteKey = site => site ? 'site:' + site : 'unrouted';

/** What the Result column says: a picture for what needs attention, and a few words. */
const results = {
  forwarded: ({ status }) => status >= 500 ? ['error', `${status} from server`] : [null, status === 101 ? 'WebSocket' : `${status}`],
  redirected: () => [null, 'Sent to https'],
  blocked: ({ status }) => ['blocked', status === 429 ? 'Rate limited' : 'Blocked'],
  refused: () => ['blocked', 'Turned away'],
  noSite: () => ['blocked', 'No such site'],
  serverError: ({ status }) => ['error', `Failed (${status})`],
  reloading: () => ['info', 'Reload (503)'],
  visitorLeft: () => [null, 'Visitor left'],
};

const filters = {
  all: () => true,
  failed: request => results[request.result](request)[0] === 'error',
  reloading: request => request.result === 'reloading',
  blocked: request => results[request.result](request)[0] === 'blocked',
  wafDetect: request => wafAction(request) === 'wafDetect',
  wafBlock: request => wafAction(request) === 'wafBlock',
};

export const title = 'Traffic';

export function open(page) {
  const chart = trafficChart();
  const countries = countryTotals();
  const metrics = h('div', { class: 'metrics' });
  const ranges = { live: '10 minutes', hour: '1 hour', day: '24 hours' };
  const period = h('fieldset', { class: 'period', 'aria-label': 'Chart period', onchange: updateChart },
    Object.entries(ranges).map(([value, label]) => h('label', {},
      h('input', { type: 'radio', name: 'period', value, checked: value === 'live' }), h('span', {}, label))));
  const body = h('tbody');
  const nothing = h('div', { class: 'empty' });
  const search = h('input', { type: 'search', placeholder: 'Client, address or server', 'aria-label': 'Find requests', oninput: redraw });
  const kind = h('select', { 'aria-label': 'Which requests', onchange: redraw },
    h('option', { value: 'all' }, 'All requests'), h('option', { value: 'failed' }, 'Only failed'),
    h('option', { value: 'reloading' }, 'Only reload 503s'), h('option', { value: 'blocked' }, 'Only blocked'),
    h('option', { value: 'wafDetect' }, 'WAF detections'), h('option', { value: 'wafBlock' }, 'WAF blocks'));
  const website = h('select', { 'aria-label': 'Website', onchange: redraw });
  const country = h('select', { 'aria-label': 'Country', onchange: redraw });
  const reason = h('select', { 'aria-label': 'Denial reason', onchange: redraw },
    h('option', { value: '' }, 'All denial reasons'),
    Object.entries(denials).map(([value, label]) => h('option', { value }, label)));
  const drawOptions = drawWhenChanged(([sites, codes]) => {
    const selectedSite = website.value;
    const selectedCountry = country.value;
    fill(website, h('option', { value: '' }, 'All websites'), h('option', { value: 'unrouted' }, 'No matched site'),
      sites.map(name => h('option', { value: siteKey(name) }, name)));
    fill(country, h('option', { value: '' }, 'All countries'), h('option', { value: 'unknown' }, 'Unknown'),
      codes.map(code => h('option', { value: code }, locationName(code))));
    website.value = selectedSite;
    country.value = selectedCountry;
  });
  const pause = h('button', { type: 'button', 'aria-pressed': 'false', onclick: togglePause }, icon('pause'), 'Pause list');
  const coverage = h('p', { class: 'hint', id: 'request-coverage' });
  const heading = h('h2', { tabindex: -1, 'aria-describedby': coverage.id }, 'Latest requests');
  const filterLabel = h('summary');
  const reset = h('button', { type: 'button', class: 'quiet', onclick: () => {
    showRequests('all');
    search.focus();
  } }, 'Clear filters');
  const skipped = h('p', { class: 'hint', role: 'status', hidden: true });
  const showSkipped = drawWhenChanged(total => {
    skipped.hidden = total === 0;
    skipped.textContent = total === 0 ? '' :
      `This tab missed ${count(total, 'request')} between updates. Filters only search received rows. See Security report for WAF totals.`;
  });
  const steps = firstSteps();
  let paused = null;
  let newest = 0;
  let started = state.live.started;

  fill(page,
    h('header', {}, h('h1', {}, title),
      h('div', { class: 'request-shortcuts' },
        h('button', { type: 'button', onclick: () => showRequests('all') }, 'Latest requests'),
        h('button', { type: 'button', onclick: () => showRequests('failed') }, 'Recent failures')),
      h('div', { class: 'chart-period' }, h('span', { class: 'hint' }, 'Chart period'), period)),
    steps,
    h('section', { class: 'activity', 'aria-label': 'Requests' }, chart.legend, chart.picture, metrics,
      h('div', { class: 'chart-details' }, chart.details, countries.element)),
    h('section', { class: 'latest' },
      h('header', {}, heading,
        h('div', { class: 'toolbar' }, h('div', { class: 'search' }, icon('search'), search), kind, pause,
          h('button', { type: 'button', onclick: showSecurityReport }, 'Security report'))),
      h('div', { class: 'request-tools' },
        h('details', {}, filterLabel, h('div', { class: 'traffic-filters' }, website, country, reason)), reset),
      coverage,
      skipped,
      h('div', { class: 'table' }, h('table', { class: 'requests' },
        h('thead', {}, h('tr', {},
          h('th', { class: 'time' }, 'Time'), h('th', { class: 'client' }, 'Client'), h('th', {}, 'Address'), h('th', { class: 'result' }, 'Result'),
          h('th', { class: 'server' }, 'Website / server'), h('th', { class: 'number size' }, 'Size'), h('th', { class: 'number took' }, 'Took'))),
        body)),
      nothing));

  function showRequests(value) {
    for (const control of [search, website, country, reason]) control.value = '';
    kind.value = value;
    redraw();
    heading.focus({ preventScroll: true });
    heading.scrollIntoView({ block: 'start' });
  }

  function matches(request) {
    if (website.value && siteKey(request.site) !== website.value) return false;
    if (country.value && (request.country ?? 'unknown') !== country.value) return false;
    if (reason.value && request.denialReason !== reason.value) return false;
    const text = search.value.trim().toLowerCase();
    return filters[kind.value](request) && (text === ''
      || [request.client, `${request.host}${request.path}`, request.server, request.site, request.detail,
        locationName(request.country), denials[request.denialReason] ?? '', wafFinding(request)].some(value => value.toLowerCase().includes(text)));
  }

  function updateOptions() {
    const records = paused ?? state.requests;
    const sites = new Set(state.config.sites.map(site => site.name));
    const codes = new Set();
    for (const request of records) {
      if (request.site) sites.add(request.site);
      if (request.country) codes.add(request.country);
    }
    // Keep selected filters even after the last matching request leaves the list.
    if (website.value.startsWith('site:')) sites.add(website.value.slice(5));
    if (country.value && country.value !== 'unknown') codes.add(country.value);
    drawOptions([[...sites].sort(), [...codes].sort((a, b) => locationName(a).localeCompare(locationName(b)))]);
  }

  function redraw() {
    const records = paused ?? state.requests;
    updateOptions();
    fill(body, records.filter(matches).slice(0, rowsToShow).map(row));
    newest = records[0]?.id ?? 0;
    started = state.live.started;
    describeSample();
  }

  function describeSample() {
    const records = paused ?? state.requests;
    const selected = [website, country, reason].filter(control => control.value);
    filterLabel.textContent = selected.length
      ? 'Filters · ' + selected.map(control => control.selectedOptions[0].textContent).join(' · ')
      : 'Filter by website, country or reason';
    reset.hidden = !selected.length && !search.value && kind.value === 'all';
    const range = records.length ? ` · ${formatTime(new Date(records.at(-1).time))}–${formatTime(new Date(records[0].time))}` : '';
    coverage.textContent = (paused ? 'List paused · ' : '') +
      `Showing ${formatNumber(body.children.length)} · Filters search ${count(records.length, 'recent request')} received by this tab${range}. The chart period applies only to the chart and country totals.`;
    nothing.hidden = body.children.length > 0;
    if (!nothing.hidden) {
      const empty = records.length === 0;
      const message = empty ? (paused ? 'Resume the list to see incoming requests.' : 'Incoming requests will appear here.')
        : kind.value === 'failed' && !records.some(filters.failed)
          ? `No failures in the ${count(records.length, 'recent request')} received by this tab.`
          : 'Try another search or clear the filters.';
      fill(nothing, icon(empty ? 'tray' : 'search'), h('h3', {}, empty ? 'No requests yet' : 'No matching requests'),
        h('p', {}, message), !empty && state.config.log.enabled && h('p', { class: 'hint' }, 'Check the CSV traffic logs for earlier requests if logging was enabled.'));
    }
  }

  function togglePause() {
    paused = paused ? null : state.requests;
    fill(pause, paused ? icon('play') : icon('pause'), paused ? 'Resume list' : 'Pause list');
    pause.setAttribute('aria-pressed', String(Boolean(paused)));
    if (paused) describeSample();
    else redraw();
  }

  function updateChart() {
    const range = period.querySelector(':checked').value;
    const data = state.live.metrics[range];
    chart.update(data?.counts ?? state.live.history, state.live.inProgress);
    countries.update([ranges[range], data?.countries ?? []]);
    metrics.hidden = !data?.counts;
    if (data?.counts) {
      fill(metrics,
        h('strong', {}, count(data.requests, 'HTTP request')),
        h('span', {}, 'Mean duration ', h('strong', {}, formatDuration(data.meanMilliseconds))),
        h('span', {}, h('strong', {}, formatBytes(data.bytes)), ' transferred'),
        h('span', {}, 'History since service start, including the current interval'));
    }
  }

  function update() {
    steps.hidden = state.config.sites.length > 0 || state.live.sync.role === 'follower';
    updateChart();
    showSkipped(state.skippedRequests);
    const latest = state.requests[0]?.id ?? 0;
    if (paused) {
      if (state.live.started !== started) togglePause();
      return;
    }

    if (state.live.started !== started || latest < newest) {
      redraw();
      return;
    }

    updateOptions();
    if (latest === newest) return;
    body.prepend(...state.requests.filter(request => request.id > newest && matches(request)).map(row));
    const oldest = state.requests.at(-1)?.id ?? 0;
    while (body.children.length > rowsToShow || Number(body.lastChild?.dataset.id) < oldest) {
      body.lastChild.remove();
    }

    newest = latest;
    describeSample();
  }

  redraw();
  return update;
}

function countryTotals() {
  const period = h('span', { class: 'hint' });
  const body = h('tbody');
  const table = h('div', { class: 'country-totals-scroll' }, h('table', { 'aria-label': 'Traffic by country' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Country'), h('th', { class: 'number' }, 'Allowed'), h('th', { class: 'number' }, 'Denied'))),
    body));
  const empty = h('p', { class: 'hint' }, 'No access decisions in this period.');
  const info = h('p', { class: 'hint' }, 'Allowed includes forwarded requests and redirects. Denied includes blocks and every refused connection. Other outcomes are excluded.');
  const element = h('details', { class: 'country-totals' },
    h('summary', {}, 'Traffic by country ', period), table, info, empty);
  const update = drawWhenChanged(([range, countries]) => {
    period.textContent = `All websites · Last ${range}`;
    table.hidden = info.hidden = countries.length === 0;
    empty.hidden = !table.hidden;
    const sorted = [...countries].sort((a, b) => (b.allowed + b.denied) - (a.allowed + a.denied));
    fill(body, sorted.map(entry => h('tr', {},
      h('td', {}, locationName(entry.country)),
      h('td', { class: 'number' }, formatNumber(entry.allowed)),
      h('td', { class: 'number' }, formatNumber(entry.denied)))));
  });
  return { element, update };
}

function row(request) {
  const [picture, text] = results[request.result](request);
  const address = wafAction(request) ? 'Request details hidden'
    : request.method === '' ? 'Connection attempt' : `${request.method} ${request.host}${request.path}`;
  const detail = request.denialReason === 'accessRule' || request.blockedByRule ? `By the rule "${request.detail}"` : request.detail;
  const finding = wafFinding(request);
  const size = request.received + request.sent;
  const transfer = `${count(request.received, 'byte')} received from the client, ${count(request.sent, 'byte')} sent`;
  return h('tr', { 'data-id': request.id },
    h('td', { class: 'time' }, formatTime(new Date(request.time))),
    h('td', { class: 'client', title: request.client }, request.client, h('span', { class: 'detail' }, locationName(request.country))),
    h('td', { class: 'address' },
      h('details', {},
        h('summary', { title: address }, address),
        h('span', { class: 'detail' }, `Request #${request.id}`, request.method !== '' && ' · ' + transfer)),
      finding && h('span', { class: 'detail' }, finding),
      detail && request.denialReason !== 'waf' && h('span', { class: 'detail' }, detail)),
    h('td', { class: 'result' }, picture === null ? text : h('span', { class: 'with-icon' }, icon(picture), text),
      request.denialReason && request.denialReason !== 'rateLimit' && h('span', { class: 'detail' }, denials[request.denialReason])),
    h('td', { class: 'server', title: request.server }, request.site || '—',
      request.server && h('span', { class: 'detail' }, request.server)),
    h('td', { class: 'number size', title: transfer }, request.method === '' ? '' : formatBytes(size)),
    h('td', { class: 'number took' }, request.method === '' ? '' : formatDuration(request.milliseconds)));
}
