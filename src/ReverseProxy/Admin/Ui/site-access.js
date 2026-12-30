// Check a proposed site and its remapped access rules without publishing the draft.
import { h, fill, icon } from './dom.js';
import { busy, readLines } from './form.js';
import { call } from './api.js';
import { state } from './state.js';
import { changeSite } from './site-edit.js';
import { countryLabel } from './countries.js';

function suggestedUrl(hosts, path) {
  const names = readLines(hosts);
  const pattern = names.find(name => !name.includes('*')) ?? names[0];
  if (!pattern) return '';
  const host = pattern === '*' ? 'example.com' : pattern.replace(/^\*\./, 'www.');
  return `https://${host}/${path.value.trim().replace(/^\/+|\/+$/g, '')}`;
}

export function siteAccessPreview(form, { index, read, originals, isSame, hosts, path }) {
  let suggestion = suggestedUrl(hosts, path);
  const client = h('input', { placeholder: '10.0.0.25', autocomplete: 'off' });
  const url = h('input', { value: suggestion, placeholder: 'https://example.com/', autocomplete: 'off' });
  const answer = h('div', { class: 'answer', role: 'status' });
  const button = h('button', { type: 'button', onclick: () => busy(button, test) }, 'Test access');
  let revision = 0;
  let testedVersion;

  function invalidate(event) {
    revision++;
    testedVersion = undefined;
    fill(answer);
    if (event?.target === hosts || event?.target === path) {
      // Keep a custom alias or deeper path that the operator wants to test.
      const next = suggestedUrl(hosts, path);
      if (!url.value || url.value === suggestion) url.value = next;
      suggestion = next;
    }
  }

  function checkVersion() {
    if (testedVersion !== undefined && testedVersion !== state.version) invalidate();
  }

  async function test() {
    const started = ++revision;
    const basedOn = state.version;
    const siteIndex = index ?? state.config.sites.length;
    testedVersion = basedOn;
    const current = () => {
      checkVersion();
      return started === revision && element.isConnected;
    };
    form.clear();
    fill(answer, 'Checking access…');
    try {
      if (!isSame()) throw new Error('Sites or access settings changed. Reopen this site before testing.');
      const config = structuredClone(state.config);
      changeSite(config, index, read(), originals());
      const { allowed, message, country } = await call('POST', '/api/test-site-access', {
        client: client.value, url: url.value, config, basedOn, siteIndex,
      });
      if (!current()) return;
      fill(answer, icon(allowed ? 'ok' : 'blocked'),
        h('span', {}, h('strong', {}, allowed ? 'Allowed. ' : 'Blocked. '), message,
          h('span', { class: 'hint' }, country ? countryLabel(country) : 'Country unknown')));
    } catch (error) {
      if (!current()) return;
      if (error.problems?.length) {
        fill(answer);
        form.showError(error, `sites[${siteIndex}].`);
      } else {
        fill(answer, icon('error'), h('span', {}, error.message));
      }
    }
  }

  const element = h('details', {
    class: 'more',
    oninput: event => {
      event.stopPropagation(); // The test inputs do not change any saved setting.
      invalidate();
    },
    onkeydown: event => {
      if (event.key === 'Enter' && (event.target === client || event.target === url)) {
        event.preventDefault();
        button.click();
      }
    },
  }, h('summary', {}, 'Test access with unsaved changes'),
  h('div', { class: 'fields' },
    h('p', { class: 'quiet-text' }, 'Check the client IP, country and access rules for this site without saving or contacting a server. This preview does not evaluate WAF checks.'),
    h('div', { class: 'side-by-side' },
      form.field('client', "Client's IP address", client),
      form.field('url', 'Site URL', url)),
    h('div', { class: 'buttons' }, button), answer));
  return { element, invalidate, checkVersion };
}
