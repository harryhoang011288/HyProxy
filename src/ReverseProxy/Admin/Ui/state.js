// What this page knows about the proxy, kept up to date while the page is open.
import { ApiError, call, sessionSignal, useKey } from './api.js';

const requestsToKeep = 500;

export const state = {
  /** The settings, in the same form as in config.json, and the version they are. */
  config: null,
  version: '',
  /** The latest answer of /api/live. */
  live: null,
  /** Requests, newest first. */
  requests: [],
  /** Rows skipped between polls in this tab since opening the dashboard or a service restart. */
  skippedRequests: 0,
};

let whenConfigChanged = () => {};
let whenSaved = () => {};
let confirmAccess = async () => false;

// A conflict may replace the model even when the pending edit cannot be retried.
export function onConfigChanged(action) {
  whenConfigChanged = action;
}

function applyConfig(snapshot) {
  Object.assign(state, snapshot);
  whenConfigChanged();
}

export function onSaved(action, confirm = async () => false) {
  whenSaved = action;
  confirmAccess = confirm;
}

async function readLive(path) {
  const live = await call('GET', path);
  if (!live?.version || !Array.isArray(live.requests)) {
    throw new ApiError(200, { message: 'The proxy returned incomplete status information.' });
  }
  return live;
}

async function configRequest(method, path, body, signal) {
  const result = await call(method, path, body, signal);
  if (!result?.version || !result.config) {
    throw new ApiError(200, { message: 'The proxy returned incomplete settings.' });
  }
  return result;
}

/** Publish one complete update, or discard it if a save or sign-out overtakes it. */
export async function refresh() {
  const session = sessionSignal();
  const { version, live: previous, requests } = state;
  const stale = () => session.aborted || state.version !== version || state.live !== previous;
  try {
    const after = requests[0]?.id ?? 0;
    let live = await readLive(`/api/live?after=${after}`);
    if (stale()) return false;
    const restarted = previous !== null && live.started !== previous.started;
    if (restarted) {
      live = await readLive('/api/live');
      if (stale()) return false;
    }

    let fresh;
    if (live.version !== version) {
      fresh = await configRequest('GET', '/api/config');
      if (stale() || fresh.version !== live.version) return false;
    }
    // The server returns the newest window, oldest first. An initial snapshot is a
    // baseline, not evidence that this tab missed earlier requests.
    const first = live.requests[0]?.id;
    const gap = first > after ? first - after - 1 : 0;
    Object.assign(state, fresh, {
      live,
      skippedRequests: previous === null || restarted ? 0 : state.skippedRequests + gap,
      requests: [...live.requests.reverse(), ...(restarted ? [] : requests)].slice(0, requestsToKeep),
    });
    return true;
  } catch (error) {
    if (stale()) return false;
    throw error;
  }
}

export function forget() {
  useKey(null);
  Object.assign(state, { config: null, version: '', live: null, requests: [], skippedRequests: 0 });
}

/**
 * Remembers a part of the settings while the user edits it.
 * @param part Picks that part, such as config => config.log.
 * @returns A function that tells whether the part is still the same.
 */
export function remember(part) {
  const before = JSON.stringify(part(state.config));
  return () => state.config !== null && JSON.stringify(part(state.config)) === before;
}

// Property order may change when the API serializes a new site. Array order is significant.
function comparable(value) {
  return JSON.stringify(value, (_, item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
    return Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]]));
  });
}

// A lost PUT response does not tell us whether the server saved the settings.
// Compare a fresh snapshot with the submitted copy, never the current editor fields.
function put(body, monitor) {
  const write = signal => configRequest('PUT', '/api/config', body, signal);
  if (!monitor) return write();
  return monitor(write, async signal => {
    const version = state.version;
    const fresh = await configRequest('GET', '/api/config', undefined, signal);
    if (state.live?.sync.role === 'follower') {
      throw new Error('This server is now a follower. Check the settings on the publisher.');
    }
    if (state.version !== version && state.version !== fresh.version) {
      throw new Error('Settings changed while checking. Check again.');
    }
    if (fresh.version === body.basedOn) {
      throw new Error('The previous version is still active. The save may still complete.');
    }
    // Be conservative about normalization or intervening edits. A partial match is ambiguous.
    if ((body.reviewedVersion && fresh.version !== body.reviewedVersion) ||
        comparable(fresh.config) !== comparable(body.config)) {
      throw new Error('Settings changed and the saved version differs from this draft. Review the latest settings.');
    }
    return fresh;
  });
}

/**
 * Saves settings. Live status confirms when the corresponding routes are ready.
 * @param change Gets a copy of the settings and edits it.
 * @param isSame From remember(). If somebody else has changed the same part in the meantime, nothing is saved.
 */
export async function save(change, isSame = () => true, monitor) {
  const session = sessionSignal();
  for (let firstTry = true; ; firstTry = false) {
    if (state.live?.sync.role === 'follower') throw new Error('Edit these settings on the publisher.');
    if (session.aborted || !isSame()) {
      throw new ApiError(409, { message: 'This was changed somewhere else in the meantime. Open it again to see how it is now.' });
    }

    const basedOn = state.version;
    const config = structuredClone(state.config);
    change(config);
    let saved;
    try {
      saved = await put({ config, basedOn }, monitor);
    } catch (error) {
      if (error.status === 422 && error.review?.reviewedVersion && !session.aborted) {
        if (state.version !== basedOn) throw new ApiError(409, { message: 'Settings changed. Reopen the editor before saving.' });
        if (!await confirmAccess(error.review)) throw new Error('No changes were saved.');
        if (session.aborted || state.live.sync.role === 'follower' || state.version !== basedOn || !isSame()) {
          throw new ApiError(409, { message: 'Settings changed during review. Reopen the editor before saving.' });
        }
        // Never replay a confirmation against a different version or a new draft.
        const confirmed = await put({
          config, basedOn, reviewedVersion: error.review.reviewedVersion,
        }, monitor);
        return applySaved(session, basedOn, confirmed);
      }
      if (error.status !== 409 || !firstTry || session.aborted) {
        throw error;
      }

      // A poll or another save may already have fetched newer settings.
      if (state.version === basedOn) {
        const fresh = await configRequest('GET', '/api/config');
        if (!session.aborted && state.version === basedOn) applyConfig(fresh);
      }
      continue;
    }
    return applySaved(session, basedOn, saved);
  }
}

// A full replacement must never be retried against a version the operator hasn't reviewed.
export async function replaceConfig(operation, body, basedOn) {
  if (state.live.sync.role === 'follower') throw new Error('Edit these settings on the publisher.');
  const session = sessionSignal();
  const result = await configRequest('POST', '/api/config/' + operation, { ...body, basedOn });
  applySaved(session, basedOn, result);
}

// A delayed success must never overwrite newer settings or trigger a retry.
function applySaved(session, basedOn, saved) {
  if (session.aborted) throw new ApiError(401, { message: 'This session has ended.' });
  if (state.version !== basedOn && state.version !== saved.version) {
    throw new ApiError(409, { message: 'Saved, but the settings changed again. Reopen this page to review them.' });
  }
  applyConfig(saved);
  whenSaved();
}
