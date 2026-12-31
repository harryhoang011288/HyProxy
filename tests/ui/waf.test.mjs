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

test('advanced settings are opt-in and site edits keep their own rules and exclusions', () => {
  assert.equal(wafDraft().advanced, undefined);
  const global = {
    mode: 'block',
    advanced: {
      coreRuleSet: false, inspectionBytes: 0, threshold: 7,
      rules: [{ id: 'ReportTag', target: 'query', contains: 'monthly' }],
      exclusions: [{ ruleId: 'ReportTag', path: '/sample' }],
    },
  };
  const draft = wafDraft(undefined, global);
  assert.equal(wafStatus(global), 'Block · Advanced');
  assert.equal(wafStatus({ advanced: { coreRuleSet: true } }), 'Detect only · Advanced');
  assert.equal(wafStatus({ advanced: { coreRuleSet: false, inspectionBytes: 1024 } }), 'Detect only · Advanced');
  assert.equal(siteWafStatus(draft, global), 'Site policy · Detect only · Advanced');
  assert.deepEqual(draft.advanced, global.advanced);
  draft.advanced.rules[0].score = 8;
  draft.advanced.exclusions.pop();
  assert.equal(global.advanced.rules[0].score, undefined);
  assert.equal(global.advanced.exclusions.length, 1);
  assert.equal(wafDraft({ mode: 'block' }, global).advanced, undefined);
});

test('scored findings use the recorded action and only show recognized rule IDs', () => {
  const request = { wafRule: 'custom.ReportTag', wafScore: 3, status: 502 };
  assert.equal(wafFinding(request), 'WAF detection · custom.ReportTag · Score 3');
  assert.equal(wafFinding({ ...request, wafRule: 'crs.942100', wafScore: 7, denialReason: 'waf' }),
    'WAF block · crs.942100 · Score 7');
  assert.equal(wafFinding({ wafRule: 'inspectionLimit' }), 'WAF detection · Inspection limit (inspectionLimit)');
  for (const wafRule of ['crs.949000', 'custom.1', 'custom.invalid name', 'custom.' + 'a'.repeat(33)]) {
    assert.equal(wafFinding({ wafRule, wafScore: 'private' }), 'WAF detection');
  }
});

test('tuning details include validated IDs, threshold outcomes and settings only', () => {
  const event = { wafRule: 'custom.Tag', wafScore: 6, wafThreshold: 6, wafVersion: 'abcd1234abcd1234',
    wafContributors: ['custom.Tag', 'private value', 'custom.Color', 'crs.942100'], wafContributorsTruncated: true };
  const finding = wafFinding(event);
  assert.match(finding, /Reached threshold 6 · Also custom.Color, crs.942100 … · Settings abcd1234abcd1234$/);
  assert.match(wafFinding({ ...event, wafThreshold: 7 }), /Below threshold 7/);
  assert.match(wafFinding({ wafRule: 'inspectionError', wafFailureCategory: 'busy' }), / · busy$/);
  assert.doesNotMatch(wafFinding({ ...event, wafFailureCategory: 'private value', wafVersion: 'private value' }), /private/);
});
