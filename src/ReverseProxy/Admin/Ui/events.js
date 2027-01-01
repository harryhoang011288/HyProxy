// What the service itself reported: servers going down, changed settings, failed sign-ins and so on.
import { h, fill, icon, drawWhenChanged, formatTime } from './dom.js';
import { call, sessionSignal } from './api.js';
import { busy } from './form.js';

const levels = { error: 'Error', warning: 'Warning', info: 'Information' };

export const title = 'Events';

export function open(page, pageSignal) {
  const list = h('div', { class: 'table event-log', hidden: true });
  const status = h('p', { role: 'status', class: 'answer' }, 'Loading events…');
  const problem = h('p', { role: 'alert', class: 'problem' });
  const retry = h('button', { type: 'button', onclick: () => busy(retry, refresh) }, 'Retry');
  const warning = h('div', { class: 'buttons', hidden: true }, problem, retry);
  fill(page, h('header', {}, h('h1', {}, title)), h('section', {},
    h('p', { class: 'quiet-text' }, 'The latest messages since the service started. All of them are also in the Windows event log: open Event Viewer, then Windows Logs, Application, and look for the source ReverseProxy.'),
    status, warning, list));

  const draw = drawWhenChanged(events => fill(list, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Level'), h('th', {}, 'Message'), h('th', { class: 'number' }, 'Event ID'))),
    h('tbody', {}, events.map(event => h('tr', {},
      h('td', {}, formatTime(new Date(event.time))),
      h('td', {}, h('span', { class: 'with-icon' }, icon(event.level), levels[event.level])),
      h('td', { class: 'wrap' }, event.message),
      h('td', { class: 'number' }, event.id === 0 ? '' : event.id)))))));

  const session = sessionSignal();
  let started = 0;
  let received = 0;
  let updated;

  async function refresh() {
    const request = ++started;
    const events = await call('GET', '/api/events', undefined, pageSignal).catch(() => null);
    // The automatic poll can overtake a manual retry, or finish after leaving Events.
    if (session.aborted || pageSignal.aborted || !page.isConnected || request < received) return;
    received = request;

    if (!Array.isArray(events) || events.some(event => !Object.hasOwn(levels, event?.level)
      || !Number.isFinite(Date.parse(event.time)) || !Number.isInteger(event.id) || typeof event.message !== 'string')) {
      const message = updated ? `Events could not be refreshed. Last updated ${formatTime(updated)}.` : 'Events could not be loaded.';
      if (problem.textContent !== message) fill(problem, icon('warning'), message);
      warning.hidden = false;
      status.hidden = true;
      return;
    }

    updated = new Date();
    warning.hidden = true;
    status.hidden = events.length !== 0;
    if (!events.length && status.textContent !== 'No events yet.') status.textContent = 'No events yet.';
    list.hidden = !events.length;
    draw(events);
  }

  // A slow Events request can span several live polls. Retry stays independent.
  let polling = false;
  return async () => {
    if (polling) return;
    polling = true;
    try {
      await refresh();
    } finally {
      polling = false;
    }
  };
}
