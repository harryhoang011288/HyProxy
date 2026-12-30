import test from 'node:test';
import assert from 'node:assert/strict';
import { combineReports, readReports } from '../../src/ReverseProxy/Admin/Ui/waf-report-data.js';

const row = { site: 'Portal', rule: 'custom.Tag', detections: 4, blocks: 1 };
const report = { version: 1, source: '1'.repeat(32), started: '2026-06-01T10:00:00+00:00',
  generated: '2026-06-01T11:02:03.9999999+00:00', entries: [row] };

test('newest counters win regardless of selection order or clock adjustment, without mutating snapshots', () => {
  const newer = { ...report, generated: report.started, entries: [{ ...row, blocks: 3 }] };
  const other = { ...report, source: 'a'.repeat(32) };
  for (const chosen of [[newer, report, other], [other, report, report, newer]]) {
    const merged = combineReports(chosen);
    assert.equal(merged.sources.length, 2);
    assert.deepEqual(merged.rows, [{ ...row, detections: 8, blocks: 4 }]);
    assert.equal(merged.detections, 8);
    assert.equal(merged.blocks, 4);
  }
  assert.equal(report.entries[0].blocks, 1);
});

test('validates overflow and keeps it distinct from named sites', () => {
  const entries = Array.from({ length: 256 }, (_, i) => ({ ...row, site: String(i) }));
  const overflow = { ...row, site: null, rule: null };
  assert.equal(combineReports([{ ...report, entries: [...entries, overflow] }]).rows.length, 257);
  assert.throws(() => combineReports([{ ...report, entries: [...entries, row] }]));
  assert.throws(() => combineReports([{ ...report, entries: [overflow] }]));
});

test('rejects conflicting snapshots, malformed reports, unknown fields and unsafe counter sums', () => {
  for (const change of [{ version: 2 }, { source: 'name' }, { client: 'unexpected' }, { generated: 'never' },
    { started: report.generated }, { entries: [row, row] }, { entries: [{ ...row, blocks: -1 }] },
    { entries: [{ ...row, site: null }] }, { entries: [{ ...row, rule: 'extra value' }] },
    { entries: [{ ...row, detections: 2, blocks: 2 }] }, { entries: [{ ...row, blocks: Number.MAX_SAFE_INTEGER }] }]) {
    assert.throws(() => combineReports([report, { ...report, ...change }]));
  }
  assert.throws(() => combineReports(Array(18).fill(report)));
});

test('limits files before reading and rejects invalid JSON without echoing it', async () => {
  const file = new Blob([JSON.stringify(report)]);
  assert.deepEqual(await readReports([file]), [report]);
  await assert.rejects(readReports(Array(17).fill(file)), /16 reports/);
  await assert.rejects(readReports([{ size: 262145 }]), /256 KiB/);
  await assert.rejects(readReports([new Blob(['private'])]), /Could not read/);
});

test('a later snapshot cannot hide conflicting counts in earlier snapshots of the same process', () => {
  const other = { ...report, entries: [{ ...row, detections: 2, blocks: 2 }] };
  const latest = { ...report, entries: [{ ...row, detections: 5, blocks: 3 }] };
  for (const selected of [[report, other, latest], [latest, report, other], [other, latest, report]]) {
    assert.throws(() => combineReports(selected), /conflicting/);
  }
});
