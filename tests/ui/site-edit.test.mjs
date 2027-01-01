import test from 'node:test';
import assert from 'node:assert/strict';
import { changeSite, copySiteRules, parseHeaders } from '../../src/ReverseProxy/Admin/Ui/site-edit.js';

const site = (name, ...addresses) => ({ name, servers: addresses.map(address => ({ address })) });
const setup = () => ({
  sites: [site('Intranet', 'a', 'b'), site('Other', 'c')],
  rules: [{ name: 'Block', sites: ['intranet'], servers: ['a'], action: 'block' }],
});

test('copy includes only site rules and preserves order, disabled state and conditions', () => {
  const config = setup();
  config.sites[1].servers.push({ address: 'http://A:80/' });
  const global = { name: 'Shared', sites: [], servers: [], action: 'block' };
  const specific = { name: 'Staff', enabled: false, sites: ['Intranet'], paths: ['/staff'], servers: [], action: 'allow' };
  config.rules.push(global, specific);
  const before = structuredClone(config.rules);
  const changes = copySiteRules(config, 'Intranet', ['Other', 'other']);
  assert.equal(changes.length, 2);
  assert.match(changes[1], /allow.*Staff.*off/);
  before[0].sites.push('Other');
  before[2].sites.push('Other');
  assert.deepEqual(config.rules, before);
  assert.deepEqual(copySiteRules(config, 'Intranet', ['Other']), []);
});

test('one incompatible server restriction cancels the whole multi-site rule copy', () => {
  const config = setup();
  config.sites.push(site('Third', 'a'));
  config.rules.unshift({ name: 'Office', sites: ['Intranet'], servers: [], action: 'block' });
  for (const servers of [[{ address: 'c' }], [{ address: 'a', enabled: false }]]) {
    config.sites[1].servers = servers;
    const before = structuredClone(config);
    assert.throws(() => copySiteRules(config, 'intranet', ['Third', 'Other']), /Block.*Other.*server/);
    assert.deepEqual(config, before);
  }
});

test('an unrelated site edit preserves a mixed-case block rule', () => {
  const config = setup();
  assert.deepEqual(changeSite(config, 1, site('Elsewhere', 'c'), ['c']), []);
  assert.equal(config.rules[0].action, 'block');
  assert.deepEqual(config.rules[0].sites, ['Intranet']);
});

test('replacement rows do not inherit a deleted destination restriction', () => {
  const config = setup();
  assert.equal(changeSite(config, 0, site('Intranet', 'b', 'd'), ['b', '']).length, 1);
  assert.deepEqual(config.rules, []);
});

test('renamed rows keep their restrictions across insertions and site renames', () => {
  const config = setup();
  changeSite(config, 0, site('Portal', 'b', 'd', 'new'), ['b', 'a', '']);
  assert.deepEqual(config.rules[0].servers, ['d']);
  assert.deepEqual(config.rules[0].sites, ['Portal']);
});

test('a shared address survives in global rules but a scoped rule follows the edited site', () => {
  const config = setup();
  config.sites[1] = site('Other', 'a');
  config.rules.push({ name: 'Shared', sites: [], servers: ['a'] });
  changeSite(config, 0, site('Intranet', 'd', 'b'), ['a', 'b']);
  assert.deepEqual(config.rules.map(rule => rule.servers), [['d'], ['a']]);
  changeSite(config, 0, null);
  assert.deepEqual(config.rules.map(rule => rule.name), ['Shared']);
});

test('multi-site and global rules warn about lost coverage even when their lists stay unchanged', () => {
  const config = setup();
  config.sites[1] = site('Other', 'a');
  config.rules[0].sites.push('OTHER');
  config.rules.push({ name: 'Shared', action: 'allow', sites: [], servers: ['A'] });
  const changes = changeSite(config, 0, site('Intranet', 'd', 'b'), ['a', 'b']);
  assert.deepEqual(changes, [
    'The block rule "Block" no longer covers Intranet on a',
    'The allow rule "Shared" no longer covers Intranet on a',
  ]);
  assert.deepEqual(config.rules.map(rule => rule.servers), [['a'], ['a']]);
});

test('server aliases are normalized before comparing newly covered site and server pairs', () => {
  const config = setup();
  config.rules[0].sites = [];
  assert.deepEqual(changeSite(config, undefined, site('Public', 'HTTP://A:80/')),
    ['The block rule "Block" now covers Public on HTTP://A:80/']);
  assert.deepEqual(changeSite(config, 2, site('Public', 'a'), ['HTTP://A:80/']), []);
});

test('Unicode and punycode server names remain distinct rule targets across unrelated edits', () => {
  const unicode = 'http://büro.test';
  const ascii = 'http://xn--bro-hoa.test';
  const config = {
    sites: [site('Intranet', unicode), site('Other', ascii), site('Third', 'c')],
    rules: [{ name: 'Block', action: 'block', sites: ['Intranet'], servers: [unicode] }],
  };
  assert.deepEqual(changeSite(config, 2, site('Third', 'd'), ['c']), []);
  assert.deepEqual(config.rules[0].servers, [unicode]);
  config.rules[0].sites = [];
  assert.deepEqual(changeSite(config, 0, site('Intranet', ascii), [unicode]),
    [`The block rule "Block" no longer covers Intranet on ${unicode}, now covers Intranet on ${ascii}, now covers Other on ${ascii}`]);
});

test('a renamed backend cannot silently extend a rule to an existing site', () => {
  const config = setup();
  config.rules[0].sites.push('Other');
  const changes = changeSite(config, 0, site('Intranet', 'c', 'b'), ['a', 'b']);
  assert.match(changes[0], /now covers Other on c/);
});

test('headers preserve punctuation and reject duplicate names', () => {
  assert.equal(parseHeaders('X-Info: a, b; c:d')['X-Info'], 'a, b; c:d');
  assert.throws(() => parseHeaders('X-Test: one\nx-test: two'));
  assert.throws(() => parseHeaders('bad line'));
});

globalThis.sessionStorage = { getItem: () => null, removeItem() {}, setItem() {} };
const { state, remember, save, replaceConfig, refresh, forget, onSaved } = await import('../../src/ReverseProxy/Admin/Ui/state.js');
const { ApiError, call, isSignedIn, noteActivity, revokeSession, sessionSignal, useKey } = await import('../../src/ReverseProxy/Admin/Ui/api.js');

test('polling reports only fresh operator activity once, within the current session', async t => {
  let now = 100;
  t.mock.method(performance, 'now', () => now);
  globalThis.document = { hidden: false };
  t.after(() => { forget(); delete globalThis.document; });
  const poll = () => call('GET', '/api/live');
  t.mock.method(globalThis, 'fetch', async (_, { headers }) => Response.json(headers['X-HyProxy-Activity'] === '1'));
  useKey('one');
  noteActivity({ isTrusted: false });
  noteActivity({ isTrusted: true, repeat: true });
  assert.equal(await poll(), false);
  document.hidden = true;
  noteActivity({ isTrusted: true });
  document.hidden = false;
  assert.equal(await poll(), false);
  noteActivity({ isTrusted: true });
  assert.equal(await poll(), true);
  assert.equal(await poll(), false);
  noteActivity({ isTrusted: true });
  now += 6000;
  assert.equal(await poll(), false);
  noteActivity({ isTrusted: true });
  useKey('two');
  assert.equal(await poll(), false);
});

test('a broken settings response cannot publish live status without matching settings', async t => {
  forget();
  const broken = [
    new Response('{"version":"new","config":'),
    new Response(''),
    { ok: true, status: 200, text: async () => { throw new Error('Connection closed'); } },
    Response.json({ version: 'new', config: null }),
  ];
  for (const reply of broken) {
    const send = t.mock.method(globalThis, 'fetch', async path => path.startsWith('/api/live')
      ? Response.json({ version: 'new', requests: [{ id: 1 }] }) : reply);
    await assert.rejects(refresh(), ApiError);
    assert.equal(send.mock.callCount(), 2);
    assert.deepEqual(state, { config: null, version: '', live: null, requests: [], skippedRequests: 0 });
    send.mock.restore();
  }
});

test('account and sign-out endpoints accept successful responses with no body', async t => {
  t.mock.method(globalThis, 'fetch', async path => new Response(null, { status: path === '/api/sign-out' ? 200 : 204 }));
  assert.equal(await call('DELETE', '/api/accounts/old'), null);
  assert.equal(await call('POST', '/api/sign-out'), null);
});

test('a stalled revocation has its own deadline and a late 401 cannot end a new session', async t => {
  t.after(forget);
  const deadline = new AbortController();
  const timeout = t.mock.method(AbortSignal, 'timeout', () => deadline.signal);
  const response = Promise.withResolvers();
  const send = t.mock.method(globalThis, 'fetch', async (path, options) =>
    path === '/api/sign-out' ? response.promise : Response.json(options.headers.Authorization));
  useKey('first');
  const previous = sessionSignal();
  const pending = revokeSession();
  forget();
  assert.equal(previous.aborted, true);
  assert.equal(isSignedIn(), false);
  assert.deepEqual(timeout.mock.calls[0].arguments, [5000]);
  const [path, options] = send.mock.calls[0].arguments;
  assert.equal(path, '/api/sign-out');
  assert.equal(options.method, 'POST');
  assert.equal(options.headers.Authorization, 'Bearer first');
  assert.equal(options.signal, deadline.signal);
  assert.equal(options.signal.aborted, false);

  useKey('second');
  response.resolve(new Response(null, { status: 401 }));
  await pending;
  assert.equal(await call('GET', '/api/live'), 'Bearer second');
});

test('polling counts missed rows across bursts and resets the count on restart or sign-out', async t => {
  forget();
  t.after(forget);
  const rows = (first, length) => Array.from({ length }, (_, i) => ({ id: first + i }));
  const polls = [
    ['?after=0', 1, rows(1001, 200)],
    ['?after=1200', 1, rows(1351, 200)],
    ['?after=1550', 1, []],
    ['?after=1550', 1, rows(1551, 200)],
    ['?after=1750', 1, rows(1753, 200)],
    ['?after=1952', 2, []],
    ['', 2, rows(501, 200)],
    ['?after=700', 2, rows(702, 200)],
  ];
  t.mock.method(globalThis, 'fetch', async path => {
    if (path === '/api/config') return Response.json({ config: setup(), version: 'current' });
    const [query, started, requests] = polls.shift();
    assert.equal(path, '/api/live' + query);
    return Response.json({ version: 'current', started, requests });
  });
  for (const expected of [0, 150, 150, 150, 152]) {
    assert.equal(await refresh(), true);
    assert.equal(state.skippedRequests, expected);
  }
  assert.equal(state.requests.length, 500);
  assert.equal(await refresh(), true);
  assert.equal(state.skippedRequests, 0);
  assert.deepEqual(state.requests, rows(501, 200).reverse());
  assert.equal(await refresh(), true);
  assert.equal(state.skippedRequests, 1);
  forget();
  assert.equal(state.skippedRequests, 0);
});

test('a conflicting rule edit cancels the retry of a site deletion', async t => {
  Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
  const fresh = setup();
  fresh.rules[0].action = 'allow';
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, { method }) => {
    calls.push(method);
    return method === 'PUT' ? Response.json({}, { status: 409 }) : Response.json({ version: 'new', config: fresh });
  });
  await assert.rejects(save(config => changeSite(config, 0, null), remember(config => [config.sites, config.rules])), { status: 409 });
  assert.deepEqual(calls, ['PUT', 'GET']);
  assert.deepEqual(state.config, fresh);
});

test('a stale full restore is never retried', async t => {
  const send = t.mock.method(globalThis, 'fetch', async () => Response.json({}, { status: 409 }));
  await assert.rejects(replaceConfig('restore', { id: 'backup' }, 'old'), { status: 409 });
  assert.equal(send.mock.callCount(), 1);
});

test('a country confirmation is discarded when its settings or session change', async t => {
  t.after(() => onSaved(() => {}));
  for (const action of ['newer', 'sign-out']) {
    Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
    const reviewing = Promise.withResolvers();
    const permission = Promise.withResolvers();
    onSaved(() => assert.fail('Unexpected save'), review => {
      reviewing.resolve(review);
      return permission.promise;
    });
    const send = t.mock.method(globalThis, 'fetch', async () =>
      Response.json({ review: { reviewedVersion: 'proposed', unavailable: ['Other'] } }, { status: 422 }));
    const writing = save(config => { config.trustedCountries = ['AU']; });
    assert.deepEqual((await reviewing.promise).unavailable, ['Other']);
    if (action === 'newer') state.version = 'newer';
    else forget();
    permission.resolve(true);
    await assert.rejects(writing, { status: 409 });
    assert.equal(send.mock.callCount(), 1);
    send.mock.restore();
  }
});

test('a confirmed country edit never retries a rejected confirmation', async t => {
  Object.assign(state, { version: 'current', config: setup(), live: { sync: { role: 'standalone' } } });
  t.after(() => onSaved(() => {}));
  onSaved(() => assert.fail('Unexpected save'), async () => true);
  const bodies = [];
  t.mock.method(globalThis, 'fetch', async (path, { body }) => {
    bodies.push(JSON.parse(body));
    if (bodies.length === 1) return Response.json({ review: { reviewedVersion: 'proposed' } }, { status: 422 });
    return Response.json({}, { status: 409 });
  });
  await assert.rejects(save(config => { config.trustedCountries = ['AU']; }), { status: 409 });
  assert.equal(bodies.length, 2);
  assert.deepEqual(bodies[1], { ...bodies[0], reviewedVersion: 'proposed' });
  assert.equal(state.version, 'current');
});

test('a delayed poll cannot overwrite a completed save', async t => {
  Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
  const reading = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', async path => {
    if (path.startsWith('/api/live')) return Response.json({ version: 'polled', requests: [] });
    reading.resolve();
    await release.promise;
    return Response.json({ version: 'polled', config: setup() });
  });
  const waiting = refresh();
  await reading.promise;
  state.version = 'saved';
  release.resolve();
  assert.equal(await waiting, false);
  assert.equal(state.version, 'saved');
  assert.equal(state.live.version, undefined);
});

test('sign-out invalidates an entire in-flight update including traffic, then sign-in starts clean', async t => {
  useKey('first');
  Object.assign(state, { version: 'old', config: setup(), live: { started: 1 }, requests: [{ id: 45 }] });
  const reading = Promise.withResolvers();
  const release = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', async (path, { signal, headers }) => {
    if (headers.Authorization === 'Bearer second') {
      if (path === '/api/live?after=0') return Response.json({ version: 'new', started: 1, requests: [{ id: 80 }] });
      return Response.json({ version: 'new', config: setup() });
    }
    if (path.startsWith('/api/live')) return Response.json({ version: 'stale', started: 1, requests: [{ id: 46 }] });
    reading.resolve(signal);
    await release.promise;
    return Response.json({ version: 'stale', config: setup() });
  });
  const waiting = refresh();
  const pending = await reading.promise;
  forget();
  assert.equal(pending.aborted, true);
  assert.deepEqual(state, { config: null, version: '', live: null, requests: [], skippedRequests: 0 });
  useKey('second');
  assert.equal(await refresh(), true);
  release.resolve();
  assert.equal(await waiting, false);
  assert.equal(state.version, 'new');
  assert.equal(state.live.version, 'new');
  assert.deepEqual(state.requests, [{ id: 80 }]);
  forget();
});

test('pending writes and conflict retries cannot restore or use a signed-out session', async t => {
  for (const operation of ['save', 'restore', 'retry']) {
    useKey('first');
    Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
    const reading = Promise.withResolvers();
    const release = Promise.withResolvers();
    const send = t.mock.method(globalThis, 'fetch', async () => {
      reading.resolve();
      await release.promise;
      return operation === 'retry' ? Response.json({}, { status: 409 }) : Response.json({ version: 'stale', config: setup() });
    });
    const write = operation === 'restore' ? replaceConfig('restore', {}, 'old') : save(() => {});
    await reading.promise;
    forget();
    release.resolve();
    await assert.rejects(write, { status: 401 });
    assert.equal(send.mock.callCount(), 1);
    assert.equal(state.config, null);
    send.mock.restore();
  }
});

test('a delayed conflict reload uses the newer poll to detect a concurrent edit', async t => {
  Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
  const reading = Promise.withResolvers();
  const release = Promise.withResolvers();
  const send = t.mock.method(globalThis, 'fetch', async (path, { method }) => {
    if (method === 'PUT') return Response.json({}, { status: 409 });
    reading.resolve();
    await release.promise;
    return Response.json({ version: 'intermediate', config: setup() });
  });
  const waiting = save(config => config.rules.pop(), remember(config => config.rules));
  await reading.promise;
  state.version = 'newer';
  state.config.rules[0].action = 'allow';
  release.resolve();
  await assert.rejects(waiting, { status: 409 });
  assert.equal(send.mock.callCount(), 2);
  assert.equal(state.version, 'newer');
  assert.equal(state.config.rules[0].action, 'allow');
});

test('a successful write arriving after a newer update is never applied or retried', async t => {
  for (const operation of ['save', 'import']) {
    Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
    const release = Promise.withResolvers();
    const send = t.mock.method(globalThis, 'fetch', () => release.promise);
    const waiting = operation === 'save' ? save(() => {}) : replaceConfig('import', {}, 'old');
    state.version = 'latest';
    release.resolve(Response.json({ version: 'earlier', config: setup() }));
    await assert.rejects(waiting, { status: 409 });
    assert.equal(state.version, 'latest');
    assert.equal(send.mock.callCount(), 1);
    send.mock.restore();
  }
});

test('a write may retry once against an unrelated change, keeping both edits', async t => {
  Object.assign(state, { version: 'old', config: setup(), live: { sync: { role: 'standalone' } } });
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
    calls.push(method);
    if (calls.length === 1) return Response.json({}, { status: 409 });
    if (method === 'GET') return Response.json({ version: 'fresh', config: { ...setup(), log: { enabled: true } } });
    const { basedOn, config } = JSON.parse(body);
    assert.equal(basedOn, 'fresh');
    return Response.json({ version: 'saved', config });
  });
  await save(config => config.rules.pop(), remember(config => config.rules));
  assert.deepEqual(calls, ['PUT', 'GET', 'PUT']);
  assert.equal(state.config.log.enabled, true);
  assert.deepEqual(state.config.rules, []);
});

test('live status and settings from different versions wait for the next poll', async t => {
  Object.assign(state, { version: 'old', config: setup(), live: { version: 'old' }, requests: [] });
  t.mock.method(globalThis, 'fetch', async path => Response.json(path.startsWith('/api/live')
    ? { version: 'first', requests: [{ id: 1 }] } : { version: 'second', config: setup() }));
  assert.equal(await refresh(), false);
  assert.equal(state.live.version, 'old');
  assert.equal(state.version, 'old');
  assert.deepEqual(state.requests, []);
});

test('distinct canonical site names survive edits, copies, renames and deletion in either order', () => {
  // JavaScript lowercases the Kelvin sign to k. .NET OrdinalIgnoreCase keeps it distinct from K.
  for (const names of [['K', 'K'], ['K', 'K']]) {
    const config = {
      sites: [...names, 'Z'].map(name => site(name, 'a')),
      rules: names.map(name => ({ name, action: 'block', sites: [name], servers: ['a'] })),
    };
    const before = structuredClone(config.rules);
    assert.deepEqual(changeSite(config, 2, { ...config.sites[2], timeoutSeconds: 50 }, ['a']), []);
    assert.deepEqual(config.rules, before);
    assert.throws(() => copySiteRules(config, 'k', ['Z']), /ambiguous/i);
    assert.deepEqual(config.rules, before);
    assert.equal(copySiteRules(config, 'K', ['K']).length, 1);
    assert.deepEqual(config.rules.find(rule => rule.name === 'K').sites, ['K', 'K']);
    assert.deepEqual(config.rules.find(rule => rule.name === 'K').sites, ['K']);
    config.rules = before;
    const index = names.indexOf('K');
    changeSite(config, index, site('Kelvin', 'b'), ['a']);
    assert.deepEqual(config.rules.find(rule => rule.name === 'K').sites, ['K']);
    assert.deepEqual(config.rules.find(rule => rule.name === 'K').servers, ['a']);
    assert.deepEqual(config.rules.find(rule => rule.name === 'K').sites, ['Kelvin']);
    assert.deepEqual(config.rules.find(rule => rule.name === 'K').servers, ['b']);
    changeSite(config, index, null);
    assert.deepEqual(config.rules.map(rule => rule.sites), [['K']]);
  }
});
