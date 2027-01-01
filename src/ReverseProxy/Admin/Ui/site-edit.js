// Edit rules and sites as a single change. Row identity survives removal and insertion.
const key = value => value.trim().toLowerCase();

// RuleValidation supplies canonical names. Only fall back for a mixed-case
// draft when the browser can resolve it to exactly one original site.
function siteLookup(sites) {
  const exact = new Map();
  const folded = new Map();
  for (const site of sites) {
    exact.set(site.name, site);
    const id = key(site.name);
    folded.set(id, folded.has(id) ? null : site);
  }
  return name => {
    const match = exact.get(name) ?? folded.get(key(name));
    if (match === null) throw new Error('Ambiguous site reference. Reopen the access editor and select the exact name.');
    if (!match) throw new Error('A selected site has changed. Reopen the access editor.');
    return match;
  };
}

// Like the settings validator, accept a missing scheme and ignore trailing
// slashes and default ports. Keep invalid input for field-level errors on save.
function serverKey(value) {
  const text = key(value);
  try {
    const full = text.includes('://') ? text : 'http://' + text;
    const url = new URL(full);
    // .NET keeps Unicode and punycode server names distinct. Only use the
    // browser's URL parser for the port and path, never to rewrite the host.
    const host = full.slice(url.protocol.length + 2).split('/', 1)[0].replace(/:\d+$/, '');
    return url.protocol + '//' + host + (url.port ? ':' + url.port : '') + url.pathname.toLowerCase().replace(/\/+$/, '');
  } catch {
    return text;
  }
}

// A rule can lose a site/server pair even when its own lists stay identical.
function coverage(rule, sites) {
  const names = new Set(rule.sites);
  const addresses = new Set(rule.servers.map(serverKey));
  const pairs = new Map();
  for (const site of sites) {
    if (names.size && !names.has(site.name)) continue;
    for (const { address, enabled } of site.servers) {
      if (enabled === false || !addresses.has(serverKey(address))) continue;
      pairs.set(JSON.stringify([site.name, serverKey(address)]), `${site.name.trim()} on ${address.trim()}`);
    }
  }
  return pairs;
}

export function changeSite(config, index, edited, originalAddresses = []) {
  const before = [...config.sites];
  const old = config.sites[index];
  const findSite = siteLookup(before);
  if (edited) {
    config.sites[index ?? config.sites.length] = edited;
  } else {
    config.sites.splice(index, 1);
  }
  const addresses = new Map(config.sites.flatMap(site => site.servers.map(server => [serverKey(server.address), server.address.trim()])));
  const renamed = new Map();
  originalAddresses.forEach((address, position) => {
    if (address) renamed.set(serverKey(address), edited.servers[position].address.trim());
  });

  const affected = [];
  config.rules = config.rules.flatMap(rule => {
    const originalSites = rule.sites.map(findSite);
    const sites = originalSites.map(site => site === old ? edited?.name.trim() : site.name).filter(Boolean);
    const servers = rule.servers.map(address => {
      // A rule scoped to the edited site follows its server. Global rules retain
      // a shared address while another site still uses it.
      const local = old && originalSites.length === 1 && originalSites[0] === old;
      const id = serverKey(address);
      return (local && renamed.get(id)) || addresses.get(id) || renamed.get(id);
    }).filter(Boolean);

    // Empty conditions mean "any". Never turn a restricted rule into an unrestricted one.
    if ((rule.sites.length && !sites.length) || (rule.servers.length && !servers.length)) {
      affected.push('Remove rule "' + rule.name + '"');
      return [];
    }
    const updated = { ...rule, sites, servers };
    const changes = [];
    if (rule.servers.length) {
      const was = coverage({ ...rule, sites: originalSites.map(site => site.name) }, before);
      const now = coverage(updated, config.sites);
      for (const [id, label] of was) if (!now.has(id)) changes.push('no longer covers ' + label);
      for (const [id, label] of now) if (!was.has(id)) changes.push('now covers ' + label);
    }
    if (changes.length) {
      affected.push(`The ${rule.action} rule "${rule.name}" ${changes.join(', ')}`);
    } else if (sites.length !== rule.sites.length || servers.length !== rule.servers.length ||
        servers.some((address, i) => serverKey(address) !== serverKey(rule.servers[i]))) {
      affected.push('Change rule "' + rule.name + '"');
    }
    return [updated];
  });
  return affected;
}

// Add targets to existing rules in place in the evaluation order. Check every
// destination first so a failed copy cannot leave a partially changed draft.
export function copySiteRules(config, sourceName, targetNames) {
  const findSite = siteLookup(config.sites);
  const source = findSite(sourceName);
  const targets = [...new Set(targetNames.map(findSite))];
  const updates = new Map();
  const changes = [];
  for (const rule of config.rules) {
    const current = new Set(rule.sites.map(findSite));
    if (!current.has(source)) continue;
    const added = targets.filter(site => !current.has(site));
    if (!added.length) continue;
    if (rule.servers.length) {
      const addresses = new Set(rule.servers.map(serverKey));
      const matches = site => site.servers.filter(server => addresses.has(serverKey(server.address)))
        .map(server => JSON.stringify([serverKey(server.address), server.enabled !== false])).sort();
      const expected = matches(source);
      const enabled = source.servers.some(server => server.enabled !== false && addresses.has(serverKey(server.address)));
      for (const target of added) {
        if (!enabled || JSON.stringify(matches(target)) !== JSON.stringify(expected)) {
          throw new Error(`Cannot copy “${rule.name}” to ${target.name}. Its server restrictions must match the same servers and include an enabled server on both sites.`);
        }
      }
    }
    const additions = added.map(site => site.name);
    updates.set(rule, [...rule.sites, ...additions]);
    changes.push(`Extend ${rule.action} rule “${rule.name}”${rule.enabled === false ? ' (off)' : ''} to ${additions.join(', ')}`);
  }
  for (const [rule, sites] of updates) rule.sites = sites;
  return changes;
}

export function parseHeaders(text) {
  const headers = Object.create(null);
  const used = new Set();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) throw new Error('Enter one header per line in the form Name: value.');
    const name = line.slice(0, colon).trim();
    if (used.has(key(name))) throw new Error('The header "' + name + '" is repeated.');
    used.add(key(name));
    headers[name] = line.slice(colon + 1).trim();
  }
  return headers;
}
