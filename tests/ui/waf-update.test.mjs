import test from 'node:test';
import assert from 'node:assert/strict';
import { wafDraft, wafFinding, wafStatus } from '../../src/ReverseProxy/Admin/Ui/waf.js';
import { checkedProtection, protectionSummary, readProtectionFile } from '../../src/ReverseProxy/Admin/Ui/waf-update.js';

const section = () => ({
  revision: 'office-1',
  threatNetworks: ['192.0.2.0/24'],
  botAgents: ['Office, Example'],
  matchMissingAgent: false,
  patches: [{ id: 'Reports', path: '/reports', method: 'GET', expiresUtc: null }],
});

test('offline updates reach the server with duplicate keys intact, subject to the UTF-8 and file size limits', async () => {
  const raw = '{"revision":"one","revision":"two"}';
  assert.equal(await readProtectionFile(new Blob([raw])), raw);
  await assert.rejects(readProtectionFile(), /choose/i);
  await assert.rejects(readProtectionFile(new Blob([new Uint8Array([0xff])])), /UTF-8/);
  await assert.rejects(readProtectionFile(new Blob([new Uint8Array(512 * 1024 + 1)])), /512 KiB/);
});

test('a partial or unfamiliar preview can never replace the protection draft', () => {
  const protection = section();
  assert.deepEqual(checkedProtection({ protection }), protection);
  for (const invalid of [
    null, {}, { ...protection, revision: 'one/two' }, { ...protection, mode: 'block' },
    { ...protection, patches: [{ ...protection.patches[0], extra: 1 }] },
    { ...protection, botAgents: null }, { ...protection, matchMissingAgent: undefined },
    { ...protection, temporaryBlock: { strikes: 3 } },
  ]) assert.throws(() => checkedProtection({ protection: invalid }), /unchanged/);
});

test('the protection summary shows revision, counts and block durations without listing submitted patterns', () => {
  const value = { ...section(), temporaryBlock: { strikes: 3, windowSeconds: 10, durationSeconds: 65 } };
  const summary = Object.fromEntries(protectionSummary(checkedProtection({ protection: value })));
  assert.equal(summary.Revision, 'office-1');
  assert.equal(summary['Virtual patches'], 1);
  assert.equal(summary['Bot patterns'], 1);
  assert.equal(summary['Threat networks'], 1);
  assert.equal(summary['Temporary IP blocks'], '3 strikes in 10 s · Block for 65 s');
  assert.doesNotMatch(JSON.stringify(summary), /Example|192\.0\.2\.|reports/i);
});

test('new overrides isolate protection revisions, preserve advanced checks and start in detect mode', () => {
  const global = { mode: 'block', protection: section(), advanced: { coreRuleSet: true } };
  const draft = wafDraft(undefined, global);
  draft.protection.revision = 'office-2';
  draft.protection.patches.pop();
  assert.equal(wafStatus(draft), 'Detect only · Advanced · Protection office-2');
  assert.deepEqual(global.protection, section());
  assert.equal(wafDraft({ mode: 'off' }, global).protection, undefined);
  assert.equal(wafDraft().protection, undefined);
});

test('traffic recognizes protection IDs but never displays arbitrary patch strings', () => {
  for (const wafRule of ['temporaryBlock', 'botAgent', 'missingAgent', 'threatNetwork', 'patch.Reports']) {
    assert.ok(wafFinding({ wafRule, denialReason: 'waf' }).includes(wafRule));
    assert.match(wafFinding({ wafRule }), /^WAF detection · /);
  }
  assert.equal(wafFinding({ wafRule: 'patch.invalid text' }), 'WAF detection');
});
