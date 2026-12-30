// Keep the original JSON until the server has checked duplicate keys and validated every field.
export async function readProtectionFile(file) {
  if (!file) throw new Error('Choose a protection JSON file first.');
  if (file.size > 512 * 1024) throw new Error('Choose a file up to 512 KiB.');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
  } catch {
    throw new Error('The protection file could not be read as UTF-8.');
  }
}

// Never replace a draft with a partial response or fields this editor would discard.
export function checkedProtection(response) {
  const value = response?.protection;
  const keys = (object, allowed) => object && Object.keys(object).every(key => allowed.includes(key));
  const list = items => Array.isArray(items) && items.every(item => typeof item === 'string');
  const valid = keys(value, ['revision', 'botAgents', 'matchMissingAgent', 'threatNetworks', 'patches', 'temporaryBlock'])
    && typeof value.revision === 'string' && /^[A-Za-z0-9_.-]{1,40}$/.test(value.revision)
    && list(value.botAgents) && list(value.threatNetworks) && typeof value.matchMissingAgent === 'boolean'
    && Array.isArray(value.patches) && value.patches.every(patch =>
      keys(patch, ['id', 'path', 'method', 'expiresUtc']) && typeof patch.id === 'string' && typeof patch.path === 'string'
      && typeof patch.method === 'string' && (patch.expiresUtc == null || typeof patch.expiresUtc === 'string'));
  const block = value?.temporaryBlock;
  const numbers = ['strikes', 'windowSeconds', 'durationSeconds'];
  if (!valid || (block != null && !(keys(block, numbers) && numbers.every(key => Number.isInteger(block[key]))))) {
    throw new Error('The proxy returned incomplete or unsupported protection settings. The draft is unchanged.');
  }
  return value;
}

export function protectionSummary(value) {
  const block = value.temporaryBlock;
  return [
    ['Revision', value.revision || 'None'],
    ['Bot patterns', value.botAgents.length],
    ['Missing User-Agent', value.matchMissingAgent ? 'Match' : 'Ignore'],
    ['Threat networks', value.threatNetworks.length],
    ['Virtual patches', value.patches.length],
    ['Temporary IP blocks', block ? `${block.strikes} strikes in ${block.windowSeconds} s · Block for ${block.durationSeconds} s` : 'Off'],
  ];
}
