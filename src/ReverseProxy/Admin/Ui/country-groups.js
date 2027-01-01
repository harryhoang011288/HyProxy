// Country groups are shared by global and site access settings, even when a check is off.
import { h, fill, drawWhenChanged } from './dom.js';
import { ask, busy, openEditor, toast } from './form.js';
import { remember, save, state } from './state.js';
import { countryLabel, countryList, countrySettings, findGroup, getCountries } from './countries.js';

function assignments(config) {
  return {
    ...countrySettings(config),
    countryGroups: config.countryGroups ?? [],
    sites: config.sites.map(site => ({ name: site.name, ...countrySettings(site) })),
  };
}

function references(config) {
  const usedBy = new Map(config.countryGroups.map(group => [group, []]));
  for (const scope of [config, ...config.sites]) {
    const location = scope === config ? 'Global access' : scope.name;
    for (const name of scope.trustedCountryGroups ?? []) {
      const group = findGroup(config.countryGroups, name);
      usedBy.get(group)?.push(scope.requireTrustedCountry ? location : `${location} (off)`);
    }
  }
  return usedBy;
}

export function countryGroupsPanel() {
  const element = h('section');
  const draw = drawWhenChanged(([config, follower]) => {
    const groups = config.countryGroups;
    const usage = references(config);
    element.hidden = follower && !groups.length;
    fill(element,
      h('header', {}, h('h2', {}, 'Country groups'),
        !follower && h('button', { type: 'button', onclick: event => edit(event.currentTarget) }, 'Add country group')),
      h('p', { class: 'quiet-text' }, 'Reuse a list of countries in Trusted countries or on individual sites. Editing a group updates every list that uses it.'),
      groups.length > 0 && h('div', { class: 'country-groups' }, groups.map(group => {
        const usedBy = usage.get(group);
        return h('div', {},
          h('div', { class: 'stack wrap' },
            h('h3', {}, group.name),
            h('p', { class: 'country-summary' }, group.countries.map(countryLabel).sort().join(', ')),
            h('p', { class: 'hint' }, usedBy.length ? `Used by ${usedBy.join(', ')}. Remove these selections before deleting.` : 'Not in use.')),
          !follower && h('div', { class: 'buttons' },
            h('button', { type: 'button', 'aria-label': `Edit group ${group.name}`, onclick: event => edit(event.currentTarget, group.name) }, 'Edit'),
            h('button', { type: 'button', 'aria-label': `Delete group ${group.name}`, class: 'quiet', disabled: usedBy.length > 0,
              onclick: () => remove(group.name) }, 'Delete')));
      })));
  });
  return { element, update: () => draw([assignments(state.config), state.live.sync.role === 'follower']) };
}

async function edit(button, originalName) {
  try {
    const unchanged = remember(assignments);
    const { codes } = await busy(button, getCountries);
    if (!button.isConnected || !unchanged()) return;
    const groups = state.config.countryGroups ?? [];
    const index = originalName === undefined ? groups.length : groups.findIndex(item => item.name === originalName);
    if (index < 0) throw new Error('The country group has changed. Reopen the editor.');
    const group = groups[index];
    const usedBy = group ? references(state.config).get(group) : [];
    const name = h('input', { value: group?.name ?? '', maxlength: 60, placeholder: 'Oceania' });
    let countries = group?.countries ?? [];
    openEditor(group ? `Edit group ${group.name}` : 'Add country group', form => [
      form.field('name', 'Group name', name),
      usedBy.length > 0 && h('p', { class: 'wrap' }, 'Changes apply to ', usedBy.join(', '), '. Renaming updates these selections.'),
      countryList(form, codes, { initial: countries, field: 'countries', title: 'Countries' }, selected => { countries = selected; }),
    ], submit => {
      const updated = { name: name.value.trim(), countries };
      return submit(config => {
        config.countryGroups ??= [];
        if (group && group.name !== updated.name) {
          // Resolve references against the old names so a case-only rename is atomic too.
          for (const scope of [config, ...config.sites]) {
            if (!scope.trustedCountryGroups?.length) continue;
            scope.trustedCountryGroups = scope.trustedCountryGroups.map(ref =>
              findGroup(groups, ref) === group ? updated.name : ref);
          }
        }
        config.countryGroups[index] = updated;
      }, unchanged);
    }, () => `countryGroups[${index}].`);
  } catch (error) {
    if (button.isConnected) toast(error.message);
  }
}

async function remove(name) {
  const index = state.config.countryGroups.findIndex(item => item.name === name);
  if (index < 0) return;
  const group = state.config.countryGroups[index];
  if (references(state.config).get(group).length) return;
  const unchanged = remember(assignments);
  if (!await ask(`Delete group ${group.name}?`, 'This removes the saved list of countries.', 'Delete group')) return;
  try {
    await save(config => config.countryGroups.splice(index, 1), unchanged);
    toast(`${group.name} was deleted.`);
  } catch (error) {
    toast(error.message);
  }
}
