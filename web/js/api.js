// Requests to the panel's API, and the session token that authorises them. The token is kept in
// localStorage, so a reload stays logged in until the server forgets the token.

const TOKEN_KEY = 'exitwarden_token';
let token = null;                      // read from localStorage on first use
let unauthorized = () => {};

function readToken() {
  if (token === null) {
    try {
      token = localStorage.getItem(TOKEN_KEY) || '';
    } catch (e) {                      // storage switched off: the session lasts as long as the page
      token = '';
    }
  }
  return token;
}

function writeToken(value) {
  token = value;
  try {
    if (value) localStorage.setItem(TOKEN_KEY, value);
    else localStorage.removeItem(TOKEN_KEY);
  } catch (e) {
    // storage switched off: the token stays in memory only
  }
}

/** Whether a token from an earlier login is at hand. */
export function hasSession() {
  return Boolean(readToken());
}

/** Forgets the token. */
export function endSession() {
  writeToken('');
}

/** Sets what happens when the server answers 401: the token has expired or the server restarted. */
export function onUnauthorized(handler) {
  unauthorized = handler;
}

// The server requires X-Requested-With on a request that has neither Origin nor Referer, as a
// defence in depth against cross-site requests (see webui._guard_write); the panel sends it always.
const HEADERS = { 'X-Requested-With': 'exitwarden' };

/**
 * Sends a request to the API and returns the answer's JSON. It never throws: a network error
 * gives {ok: false, error}, and a 401 ends the session, calls the unauthorized handler and gives
 * {ok: false, unauthorized: true, error}. `body`, when given, is sent as JSON.
 */
export async function api(method, path, body) {
  const options = { method, headers: { ...HEADERS } };
  if (readToken()) options.headers.Authorization = 'Bearer ' + readToken();
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(path, options);
  } catch (e) {
    return { ok: false, error: '网络错误' };
  }
  if (response.status === 401) {
    endSession();
    unauthorized();
    return { ok: false, unauthorized: true, error: '未登录' };
  }
  return response.json().catch(() => ({}));
}

/** Whether the panel has a password, so that a login comes first. */
export async function loginRequired() {
  const info = await fetch('/api/authinfo').then((r) => r.json()).catch(() => ({ need_auth: false }));
  return Boolean(info.need_auth);
}

/** Exchanges the password for a token and keeps it; returns the server's answer. */
export async function logIn(password) {
  const answer = await fetch('/api/login', {
    method: 'POST',
    headers: { ...HEADERS, 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  }).then((r) => r.json()).catch(() => ({}));
  if (answer.ok) writeToken(answer.token);
  return answer;
}
