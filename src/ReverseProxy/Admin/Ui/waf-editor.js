import { drawWhenChanged, fill, h, icon } from './dom.js';
import { lines, number, openEditor, select } from './form.js';
import { remember, save, state } from './state.js';
import { siteWafStatus, wafDraft, wafEntries, wafModes, wafStatus } from './waf.js';
import { advancedWaf } from './waf-advanced.js';
import { wafProtection } from './waf-protection.js';

const title = 'Web application firewall (WAF)';

export function globalWaf() {
  const edit = h('button', { type: 'button', onclick: editGlobal }, 'Edit global WAF');
  const status = h('strong');
  const scope = h('p', { class: 'quiet-text' });
  const element = h('section', {},
    h('header', {}, h('h2', {}, title), edit), status, scope,
    h('p', {}, 'Start with Detect only. ', h('a', { href: '#traffic' }, 'Review matches in Traffic'), ' before switching to Block.'));

  const draw = drawWhenChanged(([mode, inherited, total, follower]) => {
    edit.hidden = follower;
    status.textContent = `Global policy · ${mode}`;
    fill(scope, `Sites using this policy · ${inherited} of ${total}. `,
      h('a', { href: '#sites' }, 'Manage site overrides'), '.', follower && ' Edit shared settings on the publisher.');
  });
  function update() {
    const { waf, sites } = state.config;
    draw([wafStatus(waf), sites.filter(site => !site.waf).length, sites.length, state.live.sync.role === 'follower']);
  }

  return { element, update };
}

function editGlobal() {
  const isSame = remember(config => [config.waf, config.sites.filter(site => !site.waf).map(site => site.name)]);
  let editor;
  openEditor('Edit global WAF', form => {
    editor = policyFields(form, wafDraft(state.config.waf));
    return [h('p', { class: 'quiet-text' }, 'This policy applies to every site that inherits the global settings.'), editor.element];
  }, () => save(config => { config.waf = editor.read(); }, isSame), () => '');
}

export function siteWaf(form, policy, globalPolicy) {
  const source = select(policy ? 'site' : 'inherit', {
    inherit: `Inherit global policy · ${wafStatus(globalPolicy)}`,
    site: 'Use a site policy',
  });
  const editor = policyFields(form, wafDraft(policy, globalPolicy));
  const summary = h('summary');
  const help = h('span');
  const read = () => source.value === 'inherit' ? undefined : editor.read();
  function update() {
    const inherit = source.value === 'inherit';
    editor.element.hidden = editor.element.disabled = inherit;
    fill(summary, title, h('span', { class: 'quiet-text' }, ' · ', siteWafStatus(read(), globalPolicy)));
    help.textContent = inherit
      ? policy ? 'Saving removes this site’s policy and restores inheritance.' : 'This site follows changes to the global policy in Settings.'
      : 'This policy replaces all global WAF checks for this site. Off disables the WAF here. Other access controls still apply.';
  }

  const element = h('details', { class: 'more', oninput: update }, summary,
    h('div', { class: 'fields' }, form.field('waf', 'WAF policy', source, help), editor.element));
  update();
  return { element, read };
}

function policyFields(form, draft) {
  const mode = select(draft.mode, wafModes);
  const effect = h('p', { class: 'with-icon', role: 'status' });
  const methods = lines(draft.allowedMethods ?? [], 2);
  const paths = lines(draft.blockedPaths ?? [], 2);
  const queries = lines(draft.blockedQueryNames ?? [], 2);
  const headers = lines(draft.blockedHeaderNames ?? [], 2);
  const url = number(draft.maxUrlBytes ?? 0, 0, 16384);
  const header = number(draft.maxHeaderBytes ?? 0, 0, 65536);
  const body = number(draft.maxBodyBytes ?? 0, 0, 16777216);
  const advanced = advancedWaf(form, draft.advanced, mode);
  const protection = wafProtection(form, draft.protection);

  const read = () => ({
    ...draft, mode: mode.value,
    allowedMethods: wafEntries(methods.value),
    blockedPaths: wafEntries(paths.value, true),
    blockedQueryNames: wafEntries(queries.value),
    blockedHeaderNames: wafEntries(headers.value),
    maxUrlBytes: url.valueAsNumber || 0,
    maxHeaderBytes: header.valueAsNumber || 0,
    maxBodyBytes: body.valueAsNumber || 0,
    advanced: advanced.read(),
    protection: protection.read(),
  });

  function describe() {
    const all = wafEntries(paths.value, true).includes('/');
    const messages = {
      off: 'The WAF keeps these settings and skips all checks.',
      detect: 'Matches appear in Traffic. Requests continue to the server.',
      block: all ? 'The path / blocks every request in scope.' : 'The WAF stops requests that fail a basic or protection check or reach the advanced score threshold.',
    };
    fill(effect, icon(mode.value === 'block' ? 'warning' : 'info'), h('span', {}, messages[mode.value]));
  }

  const element = h('fieldset', { class: 'fields', 'aria-label': 'WAF checks' },
    h('div', { class: 'stack' }, form.field('waf.mode', 'WAF mode', mode), effect),
    h('p', { class: 'quiet-text' }, 'Enter up to 64 entries per list, one per line. An empty list skips that check.'),
    h('div', { class: 'side-by-side' },
      form.field('waf.allowedMethods', 'Allowed HTTP methods', methods, 'Only listed methods pass this check. Include HEAD and OPTIONS if needed.'),
      form.field('waf.blockedPaths', 'Blocked paths', paths, 'Use plain paths without wildcards. /admin includes its subfolders. / matches everything.')),
    h('div', { class: 'side-by-side' },
      form.field('waf.blockedQueryNames', 'Blocked query names', queries, 'Use letters A–Z, digits, dots, hyphens and underscores.'),
      form.field('waf.blockedHeaderNames', 'Blocked header names', headers, 'Use the header name alone, such as X-Debug. Leave out values.')),
    h('div', { class: 'stack' },
      h('h3', {}, 'Request size limits'),
      h('p', { class: 'hint' }, 'Enter bytes. Zero disables that WAF limit. A body limit checks size only.'),
      h('div', { class: 'side-by-side' },
        form.field('waf.maxUrlBytes', 'URL bytes', url, 'Up to 16,384'),
        form.field('waf.maxHeaderBytes', 'Header bytes', header, 'Up to 65,536'),
        form.field('waf.maxBodyBytes', 'Body bytes', body, 'Up to 16,777,216'))),
    advanced.element, protection.element);
  mode.addEventListener('input', describe);
  paths.addEventListener('input', describe);
  describe();
  return { element, read };
}
