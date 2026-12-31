// A missing site policy inherits the whole global policy. Even an explicit Off overrides it.
export const wafModes = { off: 'Off', detect: 'Detect only', block: 'Block' };

export function wafDraft(policy, globalPolicy) {
  // Start a new override with familiar checks, but always start in detection mode.
  return { ...structuredClone(policy ?? globalPolicy), mode: policy?.mode ?? 'detect' };
}

export function wafStatus(policy) {
  if (!policy || policy.mode === 'off') return wafModes.off;
  const { advanced, protection } = policy;
  const basic = [policy.allowedMethods, policy.blockedPaths, policy.blockedQueryNames, policy.blockedHeaderNames]
    .some(list => list?.length) || policy.maxBodyBytes || policy.maxHeaderBytes || policy.maxUrlBytes;
  const status = [wafModes[policy.mode ?? 'detect']];
  if (advanced && (advanced.coreRuleSet !== false || advanced.rules?.length || advanced.inspectionBytes > 0)) status.push('Advanced');
  if (protection) status.push(`Protection ${protection.revision}`);
  if (!basic && status.length === 1) status.push('No checks configured');
  return status.join(' · ');
}

export function siteWafStatus(policy, globalPolicy) {
  return policy ? `Site policy · ${wafStatus(policy)}` : `Inherited · ${wafStatus(globalPolicy)}`;
}

// A comma is valid within a path. Keep it intact, even when reopening an existing policy.
export function wafEntries(text, paths = false) {
  return text.split(paths ? /\n/ : /[\n,]/).map(value => value.trim()).filter(Boolean);
}

const ruleLabels = {
  method: 'HTTP method',
  urlSize: 'URL size',
  headerSize: 'Header size',
  bodySize: 'Request body size',
  path: 'Path',
  queryName: 'Query parameter name',
  headerName: 'Header name',
  queryEncoding: 'Query encoding',
  inspectionLimit: 'Inspection limit',
  incompleteBody: 'Incomplete request body',
  unsupportedBody: 'Unsupported request body',
  invalidBody: 'Invalid request body',
  inspectionError: 'Inspection error',
  temporaryBlock: 'Temporary IP block',
  botAgent: 'Bot user agent',
  missingAgent: 'Missing user agent',
  threatNetwork: 'Threat network',
};

export function wafAction(request) {
  if (request.denialReason === 'waf') return 'wafBlock';
  return request.wafRule ? 'wafDetect' : null;
}

export function wafFinding(request) {
  const action = wafAction(request);
  if (!action) return '';
  const label = action === 'wafBlock' ? 'WAF block' : 'WAF detection';
  const id = request.wafRule;
  // Only known check names and validated rule IDs belong in the request list and search.
  const signature = /^(?:(?:custom|patch)\.[A-Za-z][A-Za-z0-9_-]{0,31}|crs\.(?:9[1-3]\d|94[0-8])\d{3})$/;
  const rule = Object.hasOwn(ruleLabels, id) ? `${ruleLabels[id]} (${id})` : signature.test(id) ? id : '';
  const score = Number.isSafeInteger(request.wafScore) && request.wafScore >= 0 ? `Score ${request.wafScore}` : '';
  const threshold = score && Number.isSafeInteger(request.wafThreshold) && request.wafThreshold > 0
    ? (request.wafScore >= request.wafThreshold ? 'Reached' : 'Below') + ' threshold ' + request.wafThreshold : '';
  const contributors = Array.isArray(request.wafContributors)
    ? request.wafContributors.slice(0, 8).filter(key => key !== id && typeof key === 'string' && signature.test(key)) : [];
  const others = contributors.length ? 'Also ' + contributors.join(', ') + (request.wafContributorsTruncated ? ' …' : '') : '';
  const reason = ['busy', 'timeout', 'engine', 'inputLimit', 'invalidUri', 'cancelled'].includes(request.wafFailureCategory)
    ? request.wafFailureCategory : '';
  const version = /^[a-f0-9]{16}$/.test(request.wafVersion) ? 'Settings ' + request.wafVersion : '';
  return [label, rule, score, threshold, others, reason, version].filter(Boolean).join(' · ');
}
