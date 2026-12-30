// A missing site policy inherits the whole global policy. Even an explicit Off overrides it.
export const wafModes = { off: 'Off', detect: 'Detect only', block: 'Block' };

export function wafDraft(policy, globalPolicy) {
  // Start a new override with familiar checks, but always start in detection mode.
  return { ...structuredClone(policy ?? globalPolicy), mode: policy?.mode ?? 'detect' };
}

export function wafStatus(policy) {
  if (!policy || policy.mode === 'off') return wafModes.off;
  const checks = [policy.allowedMethods, policy.blockedPaths, policy.blockedQueryNames, policy.blockedHeaderNames]
    .some(list => list?.length) || policy.maxBodyBytes || policy.maxHeaderBytes || policy.maxUrlBytes;
  return wafModes[policy.mode ?? 'detect'] + (checks ? '' : ' · No checks configured');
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
  return Object.hasOwn(ruleLabels, id) ? `${label} · ${ruleLabels[id]} (${id})` : label;
}
