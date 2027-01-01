// Forms, the editor at the side, questions and short messages.
import { h, fill, icon } from './dom.js';
import { save, state } from './state.js';
import { readTimeout, sessionSignal } from './api.js';

let ids = 0;

// A field can have a hint, page-specific guidance and several errors at once.
function describe(control, id, present) {
  const references = new Set(control.getAttribute('aria-describedby')?.match(/\S+/g));
  if (present) references.add(id);
  else references.delete(id);
  if (references.size) control.setAttribute('aria-describedby', [...references].join(' '));
  else control.removeAttribute('aria-describedby');
}

function fieldHint(control, hint) {
  if (!hint) return null;
  const id = `${control.id}-hint`;
  describe(control, id, true);
  return h('span', { class: 'hint', id }, hint);
}

/** Keeps track of fields, so that each problem the proxy reports can be shown where it belongs. */
export class Form {
  #fields = [];
  #general = h('div', { role: 'alert' });

  /** Compare the saved fields, including structural edits that don't fire input. */
  trackDraft(read) {
    // Capture the initial values after the editor has populated its rows.
    queueMicrotask(() => {
      const initial = JSON.stringify(read());
      this.hasChanges = () => {
        try {
          return JSON.stringify(read()) !== initial;
        } catch {
          // An unfinished draft (for example an invalid header) is still an edit.
          return true;
        }
      };
    });
  }

  /** The place for problems that belong to no field. */
  get general() {
    return this.#general;
  }

  /** @param name The field's name in the settings, such as "hosts", or a function for names that change. */
  field(name, label, control, hint) {
    control.id ||= `field-${++ids}`;
    const field = h('div', { class: 'field' }, h('label', { for: control.id }, label), control, fieldHint(control, hint));
    this.watch(name, control, field);
    return field;
  }

  check(name, label, checked, hint) {
    const id = `field-${++ids}`;
    const control = h('input', { type: 'checkbox', id, checked, 'aria-labelledby': id + '-label' });
    const field = h('label', { class: 'check' }, control,
      h('span', {}, h('span', { id: id + '-label' }, label), fieldHint(control, hint)));
    this.watch(name, control, field);
    return { field, control };
  }

  /** Shows problems with this control inside the given element, until something is typed or chosen there. */
  watch(name, control, place) {
    control.id ||= `field-${++ids}`;
    const field = { name: typeof name === 'function' ? name : () => name, control, place, errors: [] };
    this.#fields.push(field);
    control.addEventListener('input', () => clearField(field));
  }

  /** @param prefix The part of the settings this form edits, such as "sites[2]." */
  showError(error, prefix = '') {
    this.clear();
    const others = [];
    let first;
    for (const { field, message } of error.problems ?? []) {
      const name = field.startsWith(prefix) ? field.slice(prefix.length) : field;
      // "servers[0].address" belongs to the first server, and only without such a field to the whole list.
      const [target] = this.#fields
        .filter(item => item.control.isConnected && (name === item.name() || name.startsWith(`${item.name()}[`) || name.startsWith(`${item.name()}.`)))
        .sort((a, b) => b.name().length - a.name().length);
      if (target === undefined) {
        others.push(message);
        continue;
      }

      target.control.setAttribute('aria-invalid', 'true');
      const error = problem(message);
      error.id = `${target.control.id}-error-${target.errors.length}`;
      target.errors.push(error);
      target.place.append(error);
      describe(target.control, error.id, true);
      for (let group = target.control.closest('details'); group; group = group.parentElement?.closest('details')) {
        group.open = true;
      }
      first ??= target.control;
    }

    if (error.problems === undefined || error.problems.length === 0) {
      others.push(error.message);
    }

    fill(this.#general, others.map(problem));
    first?.focus();
  }

  clear() {
    fill(this.#general);
    this.#fields.forEach(clearField);
  }
}

function clearField({ control, errors }) {
  control.removeAttribute('aria-invalid');
  for (const error of errors) {
    describe(control, error.id, false);
    error.remove();
  }
  errors.length = 0;
}

function problem(message) {
  return h('div', { class: 'problem' }, icon('error'), h('span', {}, message));
}

export function select(value, options) {
  return h('select', { value }, Object.entries(options).map(([key, label]) => h('option', { value: key }, label)));
}

export function number(value, min, max) {
  return h('input', { type: 'number', value: value ?? '', min, max, step: 1 });
}

/** A text box with one entry per line. */
export function lines(entries, rows = 3) {
  return h('textarea', { value: entries.join('\n'), rows, spellcheck: 'false' });
}

export const readLines = (control, separator = /[\n,;]/) => control.value.split(separator).map(line => line.trim()).filter(Boolean);

/** Runs an action of a button and keeps the button from being pressed twice meanwhile. */
export async function busy(button, action) {
  button.disabled = true;
  try {
    return await action();
  } finally {
    button.disabled = false;
  }
}

/** Freeze the same draft the operator submitted, including controls added by an outstanding lookup. */
export async function saving(button, action) {
  const form = button.form;
  if (form.inert) return;
  form.inert = true;
  form.setAttribute('aria-busy', 'true');
  try {
    return await busy(button, action);
  } finally {
    form.inert = false;
    form.removeAttribute('aria-busy');
  }
}

// Keep the draft mounted across a role change, including while a review dialog is open.
export function updateEditorRole() {
  const follower = state.live.sync.role === 'follower';
  for (const dialog of document.querySelectorAll('dialog.shared-editor')) {
    dialog.querySelector('.editor-fields').disabled = follower;
    dialog.querySelector('.editor-role').hidden = !follower;
    dialog.querySelector('footer .primary').hidden = follower;
  }
}

// Keep the submitted fields frozen. These controls live outside the inert form.
async function monitorSave(dialog, write, readBack) {
  const attempt = new AbortController();
  const session = sessionSignal();
  const status = h('p', { role: 'status', id: `save-status-${++ids}` });
  const check = h('button', { type: 'button', 'aria-describedby': status.id }, 'Check saved settings');
  const leave = h('button', { type: 'button', 'aria-describedby': status.id }, 'Leave editor');
  const panel = h('div', { class: 'save-status' }, status, check, leave);
  const show = () => {
    if (panel.isConnected || !dialog.open || session.aborted) return;
    status.textContent = 'Save unconfirmed. It may still complete. Check the saved settings before trying again.';
    dialog.append(panel);
    check.focus();
  };
  const timer = setTimeout(show, readTimeout);
  try {
    return await new Promise((resolve, reject) => {
      const stop = () => reject(new Error('Stopped waiting for the save.'));
      session.addEventListener('abort', stop, { signal: attempt.signal });
      leave.onclick = () => {
        if (window.confirm('Leave without confirming the save? It may still complete.')) {
          dialog.close();
          stop();
        }
      };
      check.onclick = async () => {
        status.textContent = 'Checking saved settings…';
        try {
          resolve(await busy(check, () => readBack(attempt.signal)));
        } catch (error) {
          status.textContent = 'Save unconfirmed. ' + error.message;
          if (panel.isConnected && document.activeElement === document.body) check.focus();
        }
      };
      write(attempt.signal).then(resolve, error => {
        if (!error.notSaved && ([0, 200, 204, 408].includes(error.status) || error.status >= 500)) show();
        else reject(error);
      });
    });
  } finally {
    clearTimeout(timer);
    attempt.abort();
    panel.remove();
  }
}

/**
 * Opens an editor at the side of the page.
 * @param build Gets the form and returns its content.
 * @param onsave Receives the editor save function. Errors keep the draft open.
 * @param prefix Returns the part of the settings that is edited, such as "sites[2]."
 */
export function openEditor(title, build, onsave, prefix, { local = false } = {}) {
  const form = new Form();
  const saveButton = h('button', { class: 'primary' }, 'Save');
  let typed = false;
  const changed = () => form.hasChanges?.() ?? typed;
  const submit = (change, isSame) => save(change, isSame, (write, readBack) => monitorSave(dialog, write, readBack));
  const mayClose = () => !saveButton.disabled && (!changed() || window.confirm('Close without saving your changes?'));
  const dialog = h('dialog', { class: local ? 'editor' : 'editor shared-editor', 'aria-label': title, onclose: () => dialog.remove() },
    h('form', {
      oninput: () => { typed = true; },
      onsubmit: event => {
        event.preventDefault();
        if (saveButton.disabled || saveButton.hidden) return;
        form.clear();
        saving(saveButton, () => onsave(submit)).then(() => {
          dialog.close();
        }, error => {
          if (dialog.open && dialog.isConnected) form.showError(error, prefix());
        });
      },
    },
      h('header', {}, h('h2', {}, title)),
      h('div', { class: 'content fields' },
        h('p', { class: 'editor-role', role: 'status', hidden: true }, 'Read-only follower. Edit shared settings on the publisher.'),
        h('fieldset', { class: 'fields editor-fields' }, build(form))),
      h('footer', {},
        saveButton,
        h('button', { type: 'button', onclick: () => mayClose() && dialog.close() }, 'Cancel'),
        form.general)));
  dialog.addEventListener('cancel', event => mayClose() || event.preventDefault());
  if (!local) {
    const leaving = event => {
      if (dialog.open && (saveButton.disabled || changed())) event.preventDefault();
    };
    window.addEventListener('beforeunload', leaving, { signal: sessionSignal() });
    dialog.addEventListener('close', () => window.removeEventListener('beforeunload', leaving));
  }
  document.body.append(dialog);
  updateEditorRole();
  dialog.showModal();
}

/** Asks before doing something that can't be undone. Resolves to true or false. */
export function ask(title, text, action, cancel = 'Cancel') {
  return new Promise(resolve => {
    const dialog = h('dialog', {
      class: 'question', 'aria-label': title,
      onclose: () => {
        dialog.remove();
        resolve(dialog.returnValue === 'yes');
      },
    },
      h('form', { method: 'dialog' },
        h('header', {}, h('h2', {}, title)),
        h('div', { class: 'content' }, typeof text === 'string' ? h('p', {}, text) : text),
        h('footer', {},
          h('button', { class: 'danger', value: 'yes' }, action),
          h('button', { value: 'no', autofocus: true }, cancel))));
    document.body.append(dialog);
    dialog.showModal();
  });
}

const message = h('div', { class: 'toast', role: 'status' });
let hiding;

/** Shows a short message at the bottom of the page for a moment. */
export function toast(text) {
  document.body.append(message);
  message.textContent = text;
  clearTimeout(hiding);
  hiding = setTimeout(() => { message.textContent = ''; }, 5000);
}
