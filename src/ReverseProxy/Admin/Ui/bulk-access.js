// Prepare one reviewed change, including any additions to site-specific rules.
import { h, fill, icon, count } from './dom.js';
import { ask, busy, openEditor, toast } from './form.js';
import { remember, state } from './state.js';
import { copySiteRules } from './site-edit.js';
import { countryCodes, countryLabel, countryPicker, countrySettings, effectiveCountries, getCountries } from './countries.js';

function describe(scope) {
  const { requireTrustedCountry, trustedCountries, trustedCountryGroups } = countrySettings(scope);
  return [
    requireTrustedCountry ? 'On' : 'Off',
    trustedCountryGroups.length > 0 && 'Groups · ' + trustedCountryGroups.join(', '),
    trustedCountries.length > 0 && 'Individual countries · ' + trustedCountries.join(', '),
  ].filter(Boolean).join(' — ');
}

function effect(site, config) {
  const allowed = effectiveCountries(site, config);
  if (allowed === null) return h('p', { class: 'hint' }, 'No country restriction.');
  if (!allowed.length) return h('p', { class: 'with-icon' }, icon('warning'), 'No country passes both checks. This site will be inaccessible.');
  return h('p', { class: 'hint' }, 'Allowed by country checks · ', allowed.map(countryLabel).sort().join(', '));
}

function targetList(sites) {
  const choices = sites.map(site => ({ name: site.name, control: h('input', { type: 'checkbox' }) }));
  const selected = () => choices.filter(item => item.control.checked && !item.control.disabled).map(item => item.name);
  const total = h('span', { role: 'status', class: 'hint' });
  const update = () => { total.textContent = `${count(selected().length, 'site')} selected`; };
  const list = h('div', { class: 'country-choices', oninput: update },
    choices.map(item => h('label', { class: 'check' }, item.control, h('span', { class: 'wrap' }, item.name))));
  function selectAll(checked) {
    for (const { control } of choices) control.checked = checked && !control.disabled;
    list.dispatchEvent(new Event('input', { bubbles: true }));
  }
  function exclude(source) {
    for (const { name, control } of choices) {
      control.disabled = name === source;
      if (control.disabled) control.checked = false;
    }
    update();
  }
  const field = h('fieldset', {}, h('legend', {}, 'Apply to sites'), list,
    h('div', { class: 'buttons' },
      h('button', { type: 'button', class: 'quiet', onclick: () => selectAll(true) }, 'Select all'),
      h('button', { type: 'button', class: 'quiet', onclick: () => selectAll(false) }, 'Clear selection'), total));
  return { field, selected, exclude };
}

export async function applyAccess(button) {
  try {
    const catalogue = await busy(button, getCountries);
    if (!button.isConnected || button.hidden) return;
    edit(catalogue);
  } catch (error) {
    if (button.isConnected) toast(error.message);
  }
}

function edit(catalogue) {
  const config = state.config;
  const unchanged = remember(current => [
    current.sites, current.rules, current.allowedClients, countrySettings(current), current.countryGroups,
  ]);
  const targets = targetList(config.sites);
  const draft = countrySettings({ requireTrustedCountry: true });
  const source = h('select', { value: '' }, h('option', { value: '' }, 'Define settings'),
    config.sites.map(site => h('option', { value: site.name }, site.name)));
  const selectedSite = () => config.sites.find(site => site.name === source.value);
  let copyRules;

  openEditor('Apply access settings', form => {
    copyRules = form.check('copyRules', 'Also copy site rules', false);
    const summary = h('div', { class: 'stack wrap', role: 'status' });
    const copy = h('div', { class: 'stack' }, summary, copyRules.field,
      h('p', { class: 'hint' }, 'Add selected sites to the source’s site-specific rules. Existing rules stay in place. Server restrictions must match.'));
    const custom = h('div', { class: 'fields' }, countryPicker(form, draft, catalogue, { globalSettings: config, bulk: true }));
    function chooseSource() {
      const site = selectedSite();
      targets.exclude(source.value);
      custom.hidden = !!site;
      copy.hidden = !site;
      copyRules.control.checked = false;
      if (site) {
        fill(summary, h('p', {}, 'Copy the country check and all saved selections, including those switched off.'),
          h('strong', {}, describe(site)), effect(site, config),
          site.requireTrustedCountry && h('p', { class: 'with-icon' }, icon('warning'),
            'Selected sites will deny requests from other countries and unknown locations, including private and loopback IP addresses.'));
      }
    }
    source.addEventListener('input', chooseSource);
    chooseSource();
    return [
      h('p', {}, 'Choose sites and review the changes before replacing their country settings. Global settings still apply.'),
      form.field('source', 'Copy from site', source), targets.field, copy, custom,
    ];
  }, async submit => {
    if (!unchanged()) throw new Error('Sites or access settings changed. Reopen the access editor.');
    const names = targets.selected();
    if (!names.length) throw new Error('Select at least one site.');
    const site = selectedSite();
    const policy = site ? countrySettings(site) : draft;
    if (policy.requireTrustedCountry && !countryCodes(policy, config.countryGroups).length) {
      throw new Error('Select at least one trusted country or group.');
    }

    const prepared = structuredClone(config);
    const review = [];
    prepared.sites.forEach((target, index) => {
      if (!names.includes(target.name)) return;
      // Switching off a check in bulk keeps each site's own selection. Copying replaces it.
      if (!site && !policy.requireTrustedCountry) target.requireTrustedCountry = false;
      else Object.assign(target, structuredClone(policy));
      review.push(h('div', { class: 'stack' }, h('h3', {}, target.name),
        h('p', {}, 'Before · ', describe(config.sites[index])),
        h('p', {}, 'After · ', describe(target)), effect(target, prepared)));
    });
    const includeRules = site && copyRules.control.checked;
    const rules = includeRules ? copySiteRules(prepared, site.name, names) : [];
    const details = h('div', { class: 'access-review' },
      h('p', {}, site ? `Copy country settings from ${site.name}.` : 'Apply the selected country settings.'),
      review,
      h('div', { class: 'stack' }, h('h3', {}, 'Access rules'),
        rules.length ? rules.map(text => h('p', {}, text)) : h('p', {}, 'No changes to access rules.')));
    if (!await ask('Review site changes', details, 'Apply changes')) throw new Error('No changes were saved.');
    await submit(current => {
      current.sites = prepared.sites;
      if (includeRules) current.rules = prepared.rules;
    }, unchanged);
  }, () => '');
}
