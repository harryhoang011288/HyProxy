// Talks to the proxy. The session key stays in this browser tab and is sent along with every request.

// Never send credentials to a new listener, even on a redirect.
const local = { mode: 'same-origin', redirect: 'error' };
const storage = 'reverse-proxy-key';
const accountStorage = 'reverse-proxy-account';
let key = sessionStorage.getItem(storage);
let whenSignedOut = () => {};
let session = new AbortController();
let activityUntil = 0;

export class ApiError extends Error {
  constructor(status, answer) {
    super(answer?.message ?? `The proxy answered with an unexpected error (${status}).`);
    this.status = status;
    /** What is wrong with the settings, as [{ field, message }]. */
    this.problems = answer?.problems ?? [];
    this.review = answer?.review;
    this.notSaved = answer?.notSaved === true;
  }
}

export const isSignedIn = () => key !== null;

export function onSignedOut(action) {
  whenSignedOut = action;
}

export const currentName = () => sessionStorage.getItem(accountStorage) ?? 'admin';
export const sessionSignal = () => session.signal;

// Report genuine input once, on the next request. An old event from a suspended tab
// must not renew the session when polling resumes. The server owns both deadlines.
export function noteActivity(event) {
  if (event.isTrusted && !event.repeat && !document.hidden && key !== null) {
    activityUntil = performance.now() + 5000;
  }
}

export function useKey(newKey, name = currentName()) {
  session.abort();
  session = new AbortController();
  activityUntil = 0;
  key = newKey;
  if (key === null) {
    sessionStorage.removeItem(storage);
    sessionStorage.removeItem(accountStorage);
  } else {
    sessionStorage.setItem(storage, key);
    sessionStorage.setItem(accountStorage, name);
  }
}

// Use only the current token. Local sign-out aborts normal requests immediately, and a
// late response (even a 401) must never affect a subsequent sign-in.
export async function revokeSession() {
  if (key === null) return;
  try {
    await fetch('/api/sign-out', {
      ...local, method: 'POST', headers: { Authorization: `Bearer ${key}` },
      signal: AbortSignal.timeout(5000), keepalive: true,
    });
  } catch {
    // The server's session deadlines still apply if it can't be reached.
  }
}

// Bound reads through the end of the response body. A write may already have committed.
export const readTimeout = 6000;

export async function call(method, path, body, pageSignal) {
  const headers = {};
  const owner = session.signal;
  const signal = method === 'GET'
    ? AbortSignal.any([owner, AbortSignal.timeout(readTimeout), ...(pageSignal ? [pageSignal] : [])])
    : pageSignal ? AbortSignal.any([owner, pageSignal]) : owner;
  if (key !== null) {
    headers.Authorization = `Bearer ${key}`;
    if (performance.now() < activityUntil) headers['X-HyProxy-Activity'] = '1';
    activityUntil = 0;
  }

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  let response;
  let answer = null;
  try {
    response = await fetch(path, { ...local, method, headers, body: JSON.stringify(body), signal });
    const text = await response.text();
    answer = text === '' ? null : JSON.parse(text);
  } catch {
    if (response === undefined && !signal.aborted) {
      throw new ApiError(0, { message: 'The proxy does not answer. Is the ReverseProxy service running?' });
    }
  }

  // Abort also invalidates answers that were already on their way.
  if (owner.aborted) throw new ApiError(401, { message: 'This session has ended.' });
  if (pageSignal?.aborted) throw new ApiError(0, { message: 'The page was closed.' });
  if (signal.aborted) throw new ApiError(408, { message: 'The proxy took too long to respond.' });
  if (response.status === 401 && key !== null) {
    useKey(null);
    whenSignedOut();
  }

  if (!response.ok) {
    throw new ApiError(response.status, answer);
  }

  // Sign-out may return an empty 200. The remaining successful responses
  // either explicitly have no content or must contain a complete JSON value.
  if (answer === null && response.status !== 204 && path !== '/api/sign-out') {
    throw new ApiError(response.status, { message: 'The proxy returned an incomplete or invalid response.' });
  }

  return answer;
}
