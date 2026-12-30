import test from 'node:test';
import assert from 'node:assert/strict';
import { siteWafStatus, wafAction, wafDraft, wafEntries, wafFinding, wafStatus } from '../../src/ReverseProxy/Admin/Ui/waf.js';

test('missing policies leave inspection off, new drafts start in detection mode', () => {
  assert.equal(wafStatus(undefined), 'Off');
  assert.equal(wafDraft().mode, 'detect');
  assert.equal(wafStatus({ mode: 'block' }), 'Block · No checks configured');
  assert.equal(wafStatus({ maxBodyBytes: 42 }), 'Detect only');
});

test('a new override copies global checks once and never changes the original policy', () => {
  const global = { mode: 'block', allowedMethods: ['GET'], maxBodyBytes: 400 };
  assert.equal(siteWafStatus(undefined, global), 'Inherited · Block');
  const draft = wafDraft(undefined, global);
  assert.deepEqual(draft, { ...global, mode: 'detect' });
  draft.allowedMethods.push('POST');
  assert.deepEqual(global.allowedMethods, ['GET']);
  for (const mode of ['off', 'detect', 'block']) {
    const override = { mode, maxHeaderBytes: 123, blockedPaths: ['/staff,help'] };
    assert.deepEqual(wafDraft(override, global), override);
  }
  assert.equal(siteWafStatus({ mode: 'off' }, global), 'Site policy · Off');
});

test('path entries round-trip commas while method and name lists accept comma separators', () => {
  assert.deepEqual(wafEntries(' /a,b\n\n/c \n', true), ['/a,b', '/c']);
  assert.deepEqual(wafEntries('GET, POST\n  HEAD'), ['GET', 'POST', 'HEAD']);
  assert.deepEqual(wafEntries(''), []);
});

test('only a WAF denial counts as a WAF block, even when a backend returns HTTP 403', () => {
  const request = { result: 'forwarded', status: 403, wafRule: 'queryName', detail: 'private' };
  assert.equal(wafAction(request), 'wafDetect');
  assert.equal(wafFinding(request), 'WAF detection · Query parameter name (queryName)');
  const blocked = { ...request, result: 'blocked', denialReason: 'waf' };
  assert.equal(wafAction(blocked), 'wafBlock');
  assert.equal(wafFinding(blocked), 'WAF block · Query parameter name (queryName)');
  assert.equal(wafFinding({ ...blocked, wafRule: 'private' }), 'WAF block');
  assert.equal(wafAction({ result: 'blocked', denialReason: 'accessRule' }), null);
});
