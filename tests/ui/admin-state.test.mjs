import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.sessionStorage = { getItem: () => null, removeItem() {}, setItem() {} };
const { call, isSignedIn, onSignedOut, revokeSession, useKey } = await import('../../src/ReverseProxy/Admin/Ui/api.js');
const { forget, onConfigChanged, onSaved, refresh, remember, replaceConfig, save, state } = await import('../../src/ReverseProxy/Admin/Ui/state.js');

test.beforeEach(() => {
  useKey('first');
  Object.assign(state, {
    version: 'base',
    config: { log: { enabled: false }, rules: [], trustedCountries: ['US'] },
    live: { version: 'base', started: 1, sync: { role: 'standalone' } },
    requests: [{ id: 7 }],
    skippedRequests: 2,
  });
});

test.afterEach(() => {
  forget();
  onSaved(() => {});
  onSignedOut(() => {});
});

test('sign-in, polling and sign-out refuse other origins and redirects', async t => {
  const send = t.mock.method(globalThis, 'fetch', async () => Response.json({}));
  useKey(null);
  await call('POST', '/api/sign-in', { name: 'admin', password: 'fixture' });
  useKey('first');
  await call('GET', '/api/live');
  await revokeSession();
  assert.equal(send.mock.callCount(), 3);
  for (const { arguments: [, options] } of send.mock.calls) {
    assert.equal(options.mode, 'same-origin');
    assert.equal(options.redirect, 'error');
  }
});

test('a read-only follower rejects edits before building or sending a draft', async t => {
  state.live.sync.role = 'follower';
  const change = t.mock.fn();
  const send = t.mock.method(globalThis, 'fetch', async () => Response.json({}));
  await assert.rejects(save(change), /publisher/);
  assert.equal(change.mock.callCount(), 0);
  assert.equal(send.mock.callCount(), 0);
});

test('a second conflict stops the edit and retains only the settings fetched after the first conflict', async t => {
  const fresh = { ...state.config, log: { enabled: true } };
  const saved = t.mock.fn();
  onSaved(saved);
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
    calls.push([method, path, body && JSON.parse(body)]);
    if (method === 'GET') return Response.json({ version: 'fresh', config: fresh });
    return Response.json({}, { status: 409 });
  });

  const original = structuredClone(state.config);
  await assert.rejects(save(config => config.rules.push({ name: 'Office' }), remember(config => config.rules)), { status: 409 });
  assert.deepEqual(calls, [
    ['PUT', '/api/config', { basedOn: 'base', config: { ...original, rules: [{ name: 'Office' }] } }],
    ['GET', '/api/config', undefined],
    ['PUT', '/api/config', { basedOn: 'fresh', config: { ...fresh, rules: [{ name: 'Office' }] } }],
  ]);
  assert.equal(state.version, 'fresh');
  assert.deepEqual(state.config, fresh);
  assert.equal(saved.mock.callCount(), 0);
});

test('confirming after an unrelated conflict binds the review to the rebased draft and saves once', async t => {
  const fresh = { ...state.config, log: { enabled: true } };
  const review = { reviewedVersion: 'candidate', unavailable: ['Intranet'] };
  const saved = t.mock.fn();
  const confirm = t.mock.fn(async () => true);
  onSaved(saved, confirm);
  const writes = [];
  t.mock.method(globalThis, 'fetch', async (_, { method, body }) => {
    if (method === 'GET') return Response.json({ version: 'fresh', config: fresh });
    writes.push(JSON.parse(body));
    if (writes.length === 1) return Response.json({}, { status: 409 });
    if (writes.length === 2) return Response.json({ review }, { status: 422 });
    return Response.json({ version: 'candidate', config: writes[2].config });
  });

  await save(config => { config.trustedCountries = ['AU']; }, remember(config => config.trustedCountries));
  const draft = { basedOn: 'fresh', config: { ...fresh, trustedCountries: ['AU'] } };
  assert.deepEqual(writes.slice(1), [draft, { ...draft, reviewedVersion: 'candidate' }]);
  assert.deepEqual(confirm.mock.calls.map(call => call.arguments), [[review]]);
  assert.equal(state.version, 'candidate');
  assert.deepEqual(state.config, draft.config);
  assert.equal(saved.mock.callCount(), 1);
});

test('declining an access review leaves the current settings and traffic untouched', async t => {
  const before = structuredClone(state);
  const saved = t.mock.fn();
  const confirm = t.mock.fn(async () => false);
  onSaved(saved, confirm);
  const send = t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ review: { reviewedVersion: 'candidate', unavailable: ['Intranet'] } }, { status: 422 }));
  await assert.rejects(save(config => { config.trustedCountries = ['AU']; }), /No changes were saved/);
  assert.equal(send.mock.callCount(), 1);
  assert.equal(confirm.mock.callCount(), 1);
  assert.equal(saved.mock.callCount(), 0);
  assert.deepEqual(state, before);
});

test('an interrupted import response cannot publish the replacement or replay a possibly committed write', async t => {
  const before = structuredClone(state);
  const saved = t.mock.fn();
  onSaved(saved);
  const send = t.mock.method(globalThis, 'fetch', async () => new Response('{"version":"candidate","config":'));
  const candidate = { json: '{"rules":[]}', reviewedVersion: 'candidate' };
  await assert.rejects(replaceConfig('import', candidate, 'base'), { status: 200 });
  assert.equal(send.mock.callCount(), 1);
  const [path, { method, body }] = send.mock.calls[0].arguments;
  assert.equal(path, '/api/config/import');
  assert.equal(method, 'POST');
  assert.deepEqual(JSON.parse(body), { ...candidate, basedOn: 'base' });
  assert.equal(saved.mock.callCount(), 0);
  assert.deepEqual(state, before);
});

test('a poll can observe a successful write before the editor receives its acknowledgment', async t => {
  const committed = { version: 'updated', config: { ...state.config, log: { enabled: true } } };
  const saved = t.mock.fn();
  onSaved(saved);
  const response = Promise.withResolvers();
  const send = t.mock.method(globalThis, 'fetch', async (path, { method }) => {
    if (method === 'PUT') return response.promise;
    if (path === '/api/config') return Response.json(committed);
    return Response.json({ ...state.live, version: 'updated', requests: [{ id: 10 }] });
  });

  const pending = save(config => { config.log.enabled = true; }, remember(config => config.log));
  assert.equal(await refresh(), true);
  assert.equal(saved.mock.callCount(), 0);
  response.resolve(Response.json(committed));
  await pending;
  assert.equal(saved.mock.callCount(), 1);
  assert.equal(send.mock.callCount(), 3);
  assert.equal(state.version, 'updated');
  assert.equal(state.live.version, 'updated');
  assert.deepEqual(state.requests, [{ id: 10 }, { id: 7 }]);
  assert.equal(state.skippedRequests, 4);
});

test('a failed restart snapshot keeps the old cursor until a complete replacement arrives', async t => {
  const before = structuredClone(state);
  const live = { ...state.live, started: 2 };
  const replies = [
    Response.json({ ...live, requests: [] }),
    Response.json({ ...live, requests: null }),
    Response.json({ ...live, requests: [] }),
    Response.json({ ...live, requests: [{ id: 1 }, { id: 2 }] }),
  ];
  const send = t.mock.method(globalThis, 'fetch', async () => replies.shift());
  await assert.rejects(refresh(), { status: 200 });
  assert.deepEqual(state, before);
  assert.equal(await refresh(), true);
  assert.deepEqual(send.mock.calls.map(call => call.arguments[0]),
    ['/api/live?after=7', '/api/live', '/api/live?after=7', '/api/live']);
  assert.deepEqual(state.requests, [{ id: 2 }, { id: 1 }]);
  assert.equal(state.skippedRequests, 0);
});

test('a late unauthorized response from an ordinary request cannot sign out a new session', async t => {
  const signedOut = t.mock.fn();
  onSignedOut(signedOut);
  const response = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', async (_, { headers }) =>
    headers.Authorization === 'Bearer first' ? response.promise : Response.json(headers.Authorization));
  const pending = call('GET', '/api/accounts');
  forget();
  useKey('second');
  response.resolve(new Response(null, { status: 401 }));
  await assert.rejects(pending, { status: 401 });
  assert.equal(signedOut.mock.callCount(), 0);
  assert.equal(isSignedIn(), true);
  assert.equal(await call('GET', '/api/accounts'), 'Bearer second');
});

test('becoming a follower during review blocks confirmation and replacement writes', async t => {
  onSaved(() => assert.fail('unexpected save'), async () => {
    state.live.sync.role = 'follower';
    return true;
  });
  const send = t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ review: { reviewedVersion: 'candidate', unavailable: ['Intranet'] } }, { status: 422 }));
  await assert.rejects(save(config => { config.trustedCountries = ['AU']; }), { status: 409 });
  await assert.rejects(replaceConfig('restore', { id: 'latest' }, 'base'), /publisher/);
  assert.equal(send.mock.callCount(), 1);
});

test('a status read can time out after the headers without ending the session or publishing partial data', async t => {
  const deadline = new AbortController();
  const timer = t.mock.method(AbortSignal, 'timeout', () => deadline.signal);
  const reading = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', async (_, { signal }) => ({
    status: 200, ok: true,
    text() {
      reading.resolve();
      return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
    },
  }));
  const previous = state.live;
  const update = refresh();
  await reading.promise;
  assert.deepEqual(timer.mock.calls[0].arguments, [6000]);
  deadline.abort();
  await assert.rejects(update, { status: 408 });
  assert.equal(isSignedIn(), true);
  assert.equal(state.live, previous);
});

test('a late unauthorized response after a read timeout cannot sign out the current user', async t => {
  const deadline = new AbortController();
  t.mock.method(AbortSignal, 'timeout', () => deadline.signal);
  const reply = Promise.withResolvers();
  t.mock.method(globalThis, 'fetch', () => reply.promise);
  const pending = call('GET', '/api/live');
  deadline.abort();
  reply.resolve(new Response(null, { status: 401 }));
  await assert.rejects(pending, { status: 408 });
  assert.equal(isSignedIn(), true);
});

test('the read deadline never cancels or retries a settings write', async t => {
  const timer = t.mock.method(AbortSignal, 'timeout', () => AbortSignal.abort());
  const send = t.mock.method(globalThis, 'fetch', async (_, { signal }) => {
    assert.equal(signal.aborted, false);
    return Response.json({ version: 'new' });
  });
  assert.deepEqual(await call('PUT', '/api/config', {}), { version: 'new' });
  assert.equal(send.mock.callCount(), 1);
  assert.equal(timer.mock.callCount(), 0);
});

test('a conflicting change redraws the adopted settings without reporting a successful save', async t => {
  const seen = [];
  const saved = t.mock.fn();
  onSaved(saved);
  onConfigChanged(() => seen.push([state.version, state.config.rules]));
  t.after(() => onConfigChanged(() => {}));
  const config = { ...state.config, rules: [{ name: 'New target' }] };
  t.mock.method(globalThis, 'fetch', async (path, { method }) =>
    method === 'PUT' ? Response.json({}, { status: 409 }) : Response.json({ version: 'new', config }));
  await assert.rejects(save(draft => { draft.rules = []; }, remember(c => c.rules)), { status: 409 });
  assert.deepEqual(seen, [['new', config.rules]]);
  assert.equal(saved.mock.callCount(), 0);
});

test('checking a lost editor response reads back the submitted version without another write', async t => {
  const saved = t.mock.fn();
  onSaved(saved);
  const calls = [];
  let candidate;
  t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
    calls.push(method);
    if (method === 'PUT') {
      candidate = Object.fromEntries(Object.entries(JSON.parse(body).config).reverse());
      throw new Error('lost reply');
    }
    return Response.json({ version: 'next', config: candidate });
  });
  await save(config => config.log.enabled = true, remember(c => c.log), async (write, check) => {
    await assert.rejects(write(), { status: 0 });
    return check();
  });
  assert.deepEqual(calls, ['PUT', 'GET']);
  assert.equal(state.version, 'next');
  assert.equal(state.config.log.enabled, true);
  assert.equal(saved.mock.callCount(), 1);
});

test('read-back cannot confirm the base, another edit, a follower or a superseded response', async t => {
  onSaved(() => assert.fail('unexpected save'));
  const original = structuredClone(state.config);
  const edited = { ...original, log: { enabled: true } };
  let reply = { version: 'base', config: edited };
  t.mock.method(globalThis, 'fetch', async (_, { method }) => {
    assert.equal(method, 'GET');
    return Response.json(reply);
  });
  await assert.rejects(save(config => config.log.enabled = true, remember(c => c.log), async (_, check) => {
    await assert.rejects(check(), /previous version/);
    reply = { version: 'other', config: { ...edited, rules: [{ name: 'Other' }] } };
    await assert.rejects(check(), /differs/);
    reply = { version: 'next', config: edited };
    state.live.sync.role = 'follower';
    await assert.rejects(check(), /follower/);
    state.live.sync.role = 'standalone';
    const pending = check();
    state.version = 'newer';
    return pending;
  }), /changed while checking/);
  assert.equal(state.version, 'newer');
  assert.deepEqual(state.config, original);
});

test('an abandoned editor ignores a late write response even within the same session', async t => {
  onSaved(() => assert.fail('unexpected save'));
  const reply = Promise.withResolvers();
  const send = t.mock.method(globalThis, 'fetch', () => reply.promise);
  await assert.rejects(save(config => config.rules.push({ name: 'Late' }), undefined, write => {
    const attempt = new AbortController();
    const pending = write(attempt.signal);
    attempt.abort();
    reply.resolve(Response.json({ version: 'late', config: { rules: [{ name: 'Late' }] } }));
    return pending;
  }), /closed/);
  assert.equal(send.mock.callCount(), 1);
  assert.equal(state.version, 'base');
  assert.deepEqual(state.config.rules, []);
});
