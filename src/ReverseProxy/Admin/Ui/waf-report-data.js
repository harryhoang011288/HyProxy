// Only locally selected, bounded snapshots enter the browser's combined report.
export async function readReports(files) {
  if (files.length > 16 || files.some(file => file.size > 256 * 1024)) {
    throw new Error('Choose up to 16 reports, at most 256 KiB each.');
  }
  try {
    return await Promise.all(files.map(async file => JSON.parse(await file.text())));
  } catch {
    throw new Error('Could not read a report. Choose JSON files downloaded from Security report.');
  }
}

function requireValid(ok) {
  if (!ok) throw new Error('Invalid or conflicting security reports. Check the selected files.');
}

function exactKeys(value, keys) {
  requireValid(value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
}

function timestamp(value) {
  return typeof value === 'string'
    && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)$/.test(value)
    && Number.isFinite(Date.parse(value));
}

function snapshot(report) {
  exactKeys(report, ['version', 'source', 'started', 'generated', 'entries']);
  requireValid(report.version === 1 && typeof report.source === 'string' && /^[a-f0-9]{32}$/.test(report.source)
    && timestamp(report.started) && timestamp(report.generated)
    && Array.isArray(report.entries) && report.entries.length <= 257);
  const rows = new Map();
  let total = 0;
  for (const row of report.entries) {
    exactKeys(row, ['site', 'rule', 'detections', 'blocks']);
    const { site, rule, detections, blocks } = row;
    const overflow = site === null && rule === null;
    requireValid(overflow || typeof site === 'string' && site.length > 0 && site.length <= 60
      && typeof rule === 'string' && /^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/.test(rule));
    requireValid(Number.isSafeInteger(detections) && detections >= 0 && Number.isSafeInteger(blocks) && blocks >= 0
      && detections + blocks > 0);
    total += detections + blocks;
    const key = overflow ? null : JSON.stringify([site, rule]);
    requireValid(Number.isSafeInteger(total) && !rows.has(key));
    rows.set(key, row);
  }
  requireValid(rows.has(null) === (rows.size === 257));
  return { report, rows, total };
}

// Counters only increase. Clock adjustments and file ordering cannot roll a source back.
function newest(a, b) {
  requireValid(a.report.started === b.report.started);
  if (a.total > b.total || a.total === b.total && Date.parse(a.report.generated) > Date.parse(b.report.generated)) {
    [a, b] = [b, a];
  }
  for (const [key, row] of a.rows) {
    const next = b.rows.get(key);
    requireValid(next && next.detections >= row.detections && next.blocks >= row.blocks);
  }
  return b;
}

export function combineReports(reports) {
  requireValid(reports.length >= 1 && reports.length <= 17);
  const sources = new Map();
  // Compare every adjacent pair in each process's cumulative history. Starting with the
  // highest total could otherwise hide two incompatible earlier snapshots.
  for (const item of reports.map(snapshot).sort((a, b) => a.total - b.total)) {
    const source = item.report.source;
    const prior = sources.get(source);
    sources.set(source, prior ? newest(prior, item) : item);
  }

  const totals = new Map();
  let detections = 0, blocks = 0;
  for (const { rows } of sources.values()) {
    for (const [key, row] of rows) {
      detections += row.detections;
      blocks += row.blocks;
      requireValid(Number.isSafeInteger(detections + blocks));
      const current = totals.get(key);
      if (current) {
        current.detections += row.detections;
        current.blocks += row.blocks;
      } else {
        totals.set(key, { ...row });
      }
    }
  }
  return {
    sources: [...sources.values()].map(item => item.report),
    rows: [...totals.values()].sort((a, b) => b.blocks - a.blocks || b.detections - a.detections),
    detections, blocks,
  };
}
