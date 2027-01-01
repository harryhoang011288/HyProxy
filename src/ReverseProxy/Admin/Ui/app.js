// The frame around all pages: signing in, the menu, notices, and asking the proxy for news every two seconds.
import { h, fill, icon, drawWhenChanged, formatTime } from './dom.js';
import { ask as confirmChange, busy, Form, toast, updateEditorRole } from './form.js';
import { ApiError, call, currentName, isSignedIn, noteActivity, onSignedOut, readTimeout, revokeSession, sessionSignal, useKey } from './api.js';
import { forget, onConfigChanged, onSaved, refresh, state } from './state.js';
import * as access from './access.js';
import * as accounts from './accounts.js';
import * as certificates from './certificates.js';
import * as events from './events.js';
import * as settings from './settings.js';
import * as sites from './sites.js';
import * as traffic from './traffic.js';

const proxy = { traffic, sites, access, certificates };
const system = { settings, accounts, events };
const pages = { ...proxy, ...system };
const interval = 2000;

const freshness = h('div', { class: 'freshness', role: 'status', 'aria-atomic': 'true' });
const main = h('main');
const notices = h('ul', { class: 'notices' });
const follower = h('div', { class: 'follower', hidden: true, role: 'status' },
  h('strong', {}, 'Read-only follower'), ' · Edit shared settings on the publisher.');
const toggle = h('button', {
  type: 'button', class: 'quiet square menu-toggle', 'aria-label': 'Pages', 'aria-controls': 'pages', 'aria-expanded': 'false',
  onclick: () => toggle.setAttribute('aria-expanded', String(toggle.getAttribute('aria-expanded') !== 'true')),
}, icon('bars'));
const menu = h('nav', { id: 'pages', 'aria-label': 'Pages', onclick: event => {
  const link = event.target.closest('a');
  if (!link) return;
  toggle.setAttribute('aria-expanded', 'false');
  if (link.hash === location.hash) focusPage();
}, onkeydown: event => {
  if (event.key === 'Escape' && toggle.getAttribute('aria-expanded') === 'true') {
    toggle.setAttribute('aria-expanded', 'false');
    toggle.focus();
  }
} });
const version = h('span');
let updatePage = () => {};
let page;
let renderedHash;
let entryKey;
let deciding = false;
let lastUpdate;
let stale = false;
let expiry;
let clearRecovery;
// A forwarded browser port can differ from the listener on the server.
let confirmedPort = null;
const verifyPort = 'Check the ReverseProxy service’s loopback listener and the latest Admin page event 110 on the server.';

function resetUpdates() {
  page?.abort();
  deciding = false;
  for (const input of main.querySelectorAll('input[type="password"]')) input.value = '';
  updatePage = () => {};
  main.replaceChildren();
  clearTimeout(expiry);
  clearTimeout(clearRecovery);
  lastUpdate = undefined;
  confirmedPort = null;
  stale = false;
  freshness.textContent = '';
}

function warnStale(message = 'Live updates are delayed.') {
  if (stale) return;
  stale = true;
  clearTimeout(clearRecovery);
  const when = lastUpdate ? ' Last updated ' + formatTime(lastUpdate) + '.' : '';
  const port = confirmedPort === null ? '' : ` Last confirmed admin port ${confirmedPort}.`;
  fill(freshness, icon('warning'), h('span', {}, message + when + port + ' Trying again… ' + verifyPort));
}

function checkAge() {
  if (!document.hidden && lastUpdate && Date.now() - lastUpdate >= readTimeout) warnStale();
}

function markCurrent() {
  lastUpdate = new Date();
  clearTimeout(expiry);
  expiry = setTimeout(checkAge, readTimeout);
  if (stale) {
    stale = false;
    freshness.textContent = 'Live updates resumed.';
    clearRecovery = setTimeout(() => { freshness.textContent = ''; }, 4000);
  }
}

let timer;
let asking = false;
let askAgain = false;

/** Says what needs attention, on every page. */
const drawNotices = drawWhenChanged(items => fill(notices, items.map(({ level, text, page, section }) => h('li', { class: level },
  icon(level), h('span', {}, text),
  page === 'settings' && section === 'routes'
    ? h('a', { href: '#settings/routes', onclick: () => {
      if (location.hash === '#settings/routes') settings.focusSection('routes');
    } }, 'View route status')
    : page !== '' && page !== currentPage() && h('a', { href: `#${page}` }, `Go to ${pages[page].title}`)))));

function currentPage(hash = renderedHash) {
  const name = hash.slice(1).split('/')[0];
  return Object.hasOwn(pages, name) ? name : 'traffic';
}

// Only a fresh status response for the saved version can confirm route activation.
let savedVersion;
let previousStatus;
function checkPublication() {
  if (!savedVersion) return;
  const { version, routes } = state.live;
  if (version !== savedVersion) {
    savedVersion = null;
    toast('Settings changed again. Review the latest settings.');
    return;
  }
  const ready = routes.state === 'ready' && routes.committedRevision && routes.appliedRevision === routes.committedRevision;
  const status = ready ? 'Routes ready.' : routes.state === 'failed' ? 'Route update failed. Check Settings.'
    : routes.state === 'retrying' ? 'Retrying route update.' : 'Applying routes…';
  if (status !== previousStatus) toast('Settings saved. ' + status);
  previousStatus = status;
  if (ready) savedVersion = null;
}

function focusPage() {
  const heading = main.querySelector('h1');
  heading.tabIndex = -1;
  heading.focus({ preventScroll: true });
  window.scrollTo(0, 0);
  heading.scrollIntoView({ block: 'nearest' });
}

// Intercept dashboard links before they create history entries. Back and Forward
// have already moved by the time hashchange fires, so remember the original entry.
function followLink(event) {
  if (event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const link = event.target.closest('a[href^="#"]');
  if (!link || currentPage(link.hash) === 'settings' || !updatePage.hasDraft?.()) return;
  event.preventDefault();
  navigate(link.hash);
}

async function navigate(target) {
  if (!state.live || deciding) return;
  if (currentPage(target ?? location.hash) !== 'settings' && updatePage.hasDraft?.()) {
    const { signal } = page;
    deciding = true;
    const discard = await confirmChange('Discard unsaved changes?',
      'Leaving Settings will discard your changes to Ports or Traffic log.', 'Discard', 'Stay');
    if (signal.aborted) return;
    if (!discard) {
      if (location.hash !== renderedHash) {
        // Restore the history position as well as the hash when supported.
        if (entryKey) await window.navigation.traverseTo(entryKey).committed.catch(() => {});
        if (signal.aborted) return;
        if (location.hash !== renderedHash) history.replaceState(null, '', renderedHash);
      }
      deciding = false;
      if (!updatePage.focusDraft()) focusPage();
      return;
    }
    deciding = false;
    if (target && location.hash === renderedHash) history.pushState(null, '', target);
  }
  if (location.hash !== renderedHash) showPage(true);
}

function showPage(navigated = false) {
  if (state.live === null) {
    return;
  }

  renderedHash = location.hash;
  entryKey = window.navigation?.currentEntry?.key;
  const name = currentPage();
  document.title = `${pages[name].title} – HyProxy`;
  toggle.setAttribute('aria-expanded', 'false');
  for (const link of menu.querySelectorAll('a')) {
    if (link.hash === `#${name}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const section = location.hash.split('/')[1];
  if (navigated && name === 'settings' && main.querySelector('#jump-to')) {
    if (!settings.focusSection(section)) focusPage();
    return;
  }
  const content = h('div', { class: 'page' });
  page?.abort();
  page = new AbortController();
  updatePage = pages[name].open(content, page.signal);
  if (updatePage.hasDraft) {
    window.addEventListener('beforeunload', event => {
      if (updatePage.hasDraft()) event.preventDefault();
    }, { signal: page.signal });
  }
  // Keep the live region mounted. Page navigation cannot confirm a fresh reading.
  const previous = main.querySelector('.page');
  if (previous) previous.replaceWith(content);
  else fill(main, freshness, follower, notices, content);
  drawNotices([]);
  update();
  if (name === 'settings' && settings.focusSection(section)) return;
  if (navigated) focusPage();
  else window.scrollTo(0, 0);
}

function update() {
  follower.hidden = state.live.sync.role !== 'follower';
  updateEditorRole();
  drawNotices(state.live.notices);
  updatePage();
}

/** The browser keeps the sign-in for each port separately, so it can't simply go there. */
function showNewPort(port) {
  const forwarded = confirmedPort !== Number(location.port || (location.protocol === 'https:' ? 443 : 80));
  resetUpdates();
  document.title = 'Admin port changed – HyProxy';
  forget();
  const address = `${location.protocol}//${location.hostname}:${port}/`;
  document.body.replaceChildren(h('div', { class: 'sign-in' }, h('section', {},
    h('h1', {}, 'This page has moved'),
    !forwarded && h('p', {}, 'On the server, sign in again at ', h('a', { href: address, rel: 'noreferrer' }, address), '.'),
    h('p', {}, `If you use SSH, forward your local port to port ${port} on the server before signing in again.`))));
}

/** Asks for news now, and from then on regularly. */
async function poll() {
  clearTimeout(timer);
  if (!isSignedIn()) {
    return;
  }

  if (asking) {
    askAgain = true; // The answer on its way may already be out of date.
    return;
  }

  asking = true;
  askAgain = false;
  try {
    if (!document.hidden) {
      await ask();
    }
  } finally {
    asking = false;
    timer = setTimeout(poll, askAgain ? 0 : interval);
  }
}

async function ask() {
  const first = state.live === null;
  try {
    if (!await refresh()) return;
  } catch (error) {
    if (!(error instanceof ApiError)) {
      throw error;
    }

    if (isSignedIn()) {
      if (first && !freshness.isConnected) {
        fill(document.body, h('div', { class: 'sign-in' }, freshness));
      }
      warnStale(error.message);
    }

    return;
  }

  // A saved setting can point at a busy port. Only a fresh, matching listener
  // report from this session can confirm that the service moved.
  const admin = state.live.ports?.find(port => port.name === 'Admin page');
  const open = admin?.open;
  if (!Number.isInteger(open) || open < 1 || open > 65535) {
    warnStale('The active admin port is unknown.');
  } else if (confirmedPort !== null && open !== confirmedPort) {
    if (!admin.problem && open === admin.wanted && open === state.config.listen.adminPort) {
      showNewPort(open);
      return;
    }
    warnStale('The admin port change is unconfirmed.');
  } else {
    confirmedPort = open;
    markCurrent();
  }
  if (first) {
    document.body.replaceChildren(frame());
    showPage();
  } else {
    checkPublication();
    update();
  }
}

function frame() {
  const name = currentName();
  const group = (label, items) => h('div', { class: 'nav-group' }, h('h2', {}, label),
    Object.entries(items).map(([key, { title }]) => h('a', { href: `#${key}` }, icon(key), title)));
  fill(menu, group('Proxy', proxy), group('System', system));
  return h('div', { class: 'frame', onclick: followLink },
    h('aside', { class: 'menu' },
      toggle,
      h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'HyProxy'),
      menu,
      h('div', { class: 'foot' },
        h('span', { class: 'avatar', 'aria-hidden': 'true' }, name.charAt(0).toUpperCase()),
        h('div', { class: 'identity' }, h('strong', { title: name }, name), version),
        h('button', { type: 'button', class: 'quiet square', title: 'Sign out', 'aria-label': 'Sign out', onclick: signOut }, icon('signOut')))),
    main);
}

function signOut() {
  void revokeSession();
  showSignIn();
}

async function showSignIn(message) {
  savedVersion = null;
  resetUpdates();
  forget();
  const session = sessionSignal();
  document.title = 'Sign in – HyProxy';
  document.body.replaceChildren();
  const hello = await call('GET', '/api/hello').catch(error => error);
  if (session.aborted) return;
  const box = h('section');
  document.body.replaceChildren(h('div', { class: 'sign-in' }, box));
  const brand = h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), h('h1', {}, 'HyProxy'));
  if (hello instanceof Error || !hello.passwordSet) {
    fill(box, brand,
      hello instanceof Error ? h('p', {}, hello.message + ' ' + verifyPort) : [
        h('p', {}, 'This page has no password yet. To set one, open PowerShell as an administrator in the program\'s folder and run:'),
        h('p', {}, h('code', {}, '.\\ReverseProxy.exe set-password')),
      ],
      h('button', { type: 'button', onclick: () => showSignIn() }, 'Try again'));
    return;
  }

  version.textContent = `Version ${hello.version}`;
  const form = new Form();
  const username = h('input', { type: 'text', autocomplete: 'username', value: 'admin', required: true, maxlength: 40, spellcheck: 'false' });
  const password = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const button = h('button', { class: 'primary' }, 'Sign in');
  brand.append(h('p', {}, 'Sign in to manage your reverse proxy.'));
  const accountField = form.field('name', 'Account', username);
  const passwordField = form.field('password', 'Password', password);
  accountField.append(icon('account'));
  passwordField.append(icon('lock'));
  fill(box, brand, message !== undefined && h('p', {}, message), h('form', {
    class: 'fields',
    onsubmit: event => {
      event.preventDefault();
      form.clear();
      busy(button, () => call('POST', '/api/sign-in', { name: username.value, password: password.value })).then(({ key, name }) => {
        useKey(key, name);
        poll();
      }, error => {
        form.showError({ problems: [{ field: 'password', message: error.message }] });
        password.select();
      });
    },
  }, accountField, passwordField, button));
  password.focus();
}

onSignedOut(() => showSignIn('You have been signed out. This happens after an hour without use, after 12 hours in any case, and when the service restarts.'));
onConfigChanged(() => {
  // Redraw even if a conflicting save failed and the next live poll is delayed.
  if (['access', 'sites', 'settings'].includes(currentPage())) updatePage();
});

onSaved(() => {
  savedVersion = state.version;
  previousStatus = null;
  toast('Settings saved. Checking routes…');
  poll();
}, review => confirmChange('Make sites inaccessible?',
  `No country will pass both trusted lists for ${review.unavailable.join(', ')}. All visitors to these sites will be denied access.`,
  'Save anyway'));
window.addEventListener('hashchange', () => navigate());
for (const event of ['pointerdown', 'keydown', 'input', 'wheel']) {
  document.addEventListener(event, noteActivity, { capture: true, passive: true });
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) return;
  checkAge();
  poll();
});

if (isSignedIn()) {
  call('GET', '/api/hello').then(hello => { version.textContent = `Version ${hello.version}`; }, () => {});
  poll();
} else {
  showSignIn();
}
