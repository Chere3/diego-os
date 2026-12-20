// Node helper for teams-session-refresh (launched ONLY by deploy/teams-ro/session_refresh.py, under Landlock:
// no TCP, no UDP, no listen(); writes only the working copy $HOME/.teams-mcp-server/session-state.json).
//
// Renews the Microsoft Teams session with msteams-mcp 0.33.2's code (same session format):
// 1. If the refresh token (RT) expires in < RT_RENEW_MARGIN (or no longer works): silent MSAL flow without a browser:
//    GET /authorize?prompt=none with Microsoft's SSO cookie (ESTSAUTHPERSISTENT) → code → POST /token with PKCE
//    → new RT (SPAs get RTs with a FIXED 24 h lifetime; this is the only way to get another one without Chrome).
// 2. msteams-mcp's refreshTokensViaHttp('core'): tokens for Substrate, Skype Spaces, chatsvcagg and skypetoken_asm.
//
// Network: NO TCP socket of its own. globalThis.fetch is replaced by a CONNECT tunnel over the launcher's UNIX socket
// ($TEAMS_REFRESH_EGRESS), which only lets through login.microsoftonline.com:443 and authsvc.teams.microsoft.com:443.
// TLS is verified here, end to end, against the real name.
//
// Output: ONE JSON line on stdout with times, classes and short codes. Never tokens, cookies, emails or error
// messages (Microsoft's can carry account data): only the AADSTS/OAuth code, if there is one.

import crypto from 'node:crypto';
import http from 'node:http';
import tls from 'node:tls';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';

const MSTEAMS = process.env.TEAMS_REFRESH_MSTEAMS_DIST || '/home/user/proyectos/msteams-mcp/dist';
const EGRESS = process.env.TEAMS_REFRESH_EGRESS || '';
const RT_RENEW_MARGIN_MS = 3 * 60 * 60 * 1000;
const TEAMS_CLIENT_ID = '5e3ce6c0-2b1f-4285-8d4b-75ee78787346';
const REDIRECT_URI = 'https://teams.microsoft.com/v2/authv2';
const LOGIN_HOST = 'login.microsoftonline.com';
const RENEW_SCOPE = 'https://api.spaces.skype.com/.default openid profile offline_access';
const HTTP_TIMEOUT_MS = 15000;
const MAX_BODY = 4 * 1024 * 1024;
const USER_AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const out = { ok: false, error_class: null, error_code: null, rt_renewed: false, rt_expires_at: null,
  session_expires_at: null, messaging_expires_at: null };

function emit() {
  process.stdout.write(JSON.stringify(out) + '\n');
}

function shortCode(text) {
  const m = /AADSTS\d{3,7}/.exec(String(text ?? ''));
  return m ? m[0] : null;
}

const iso = ms => (Number.isFinite(ms) && ms > 0 ? new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z') : null);

// ── fetch through a CONNECT tunnel over the launcher's UNIX socket ───────────────────────────────────────────────

function tunnel(host) {
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath: EGRESS, method: 'CONNECT', path: `${host}:443`, headers: { host: `${host}:443` } });
    req.once('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        const e = new Error('egress refused');
        e.name = 'EgressRefused';
        reject(e);
      } else resolve(socket);
    });
    req.once('error', reject);
    req.end();
  });
}

class ShimHeaders {
  constructor(raw) { this.raw = raw; }
  get(name) {
    const n = name.toLowerCase();
    const vals = [];
    for (let i = 0; i < this.raw.length; i += 2) if (this.raw[i].toLowerCase() === n) vals.push(this.raw[i + 1]);
    return vals.length ? vals.join(', ') : null;
  }
  getSetCookie() {
    const vals = [];
    for (let i = 0; i < this.raw.length; i += 2) if (this.raw[i].toLowerCase() === 'set-cookie') vals.push(this.raw[i + 1]);
    return vals;
  }
}

async function tunneledFetch(input, init = {}) {
  const url = new URL(String(input));
  if (url.protocol !== 'https:' || (url.port && url.port !== '443')) throw new TypeError('only https on 443');
  const signal = init.signal;
  const abortError = () => signal?.reason ?? Object.assign(new Error('aborted'), { name: 'AbortError' });
  if (signal?.aborted) throw abortError();
  const raw = await tunnel(url.hostname);
  const sock = tls.connect({ socket: raw, servername: url.hostname, ALPNProtocols: ['http/1.1'] });
  const onAbort = () => sock.destroy(abortError());
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    await once(sock, 'secureConnect');
    const headers = { ...(init.headers || {}), host: url.hostname, connection: 'close' };
    const body = init.body == null ? null : Buffer.from(String(init.body));
    if (body) headers['content-length'] = String(body.length);
    // No `agent`: with agent:false Node creates a new Agent and IGNORES createConnection (it would go to localhost:80).
    const req = http.request({ method: init.method || 'GET', path: url.pathname + url.search, headers,
      createConnection: () => sock });
    const resP = once(req, 'response');
    req.end(body ?? undefined);
    const [res] = await resP;
    const chunks = [];
    let size = 0;
    for await (const chunk of res) {
      size += chunk.length;
      if (size > MAX_BODY) throw Object.assign(new Error('response too large'), { name: 'UpstreamError' });
      chunks.push(chunk);
    }
    const buf = Buffer.concat(chunks);
    const status = res.statusCode ?? 0;
    return {
      status, ok: status >= 200 && status < 300, headers: new ShimHeaders(res.rawHeaders),
      text: async () => buf.toString('utf8'),
      json: async () => JSON.parse(buf.toString('utf8')),
    };
  } catch (e) {
    if (signal?.aborted) throw abortError();
    throw e;
  } finally {
    signal?.removeEventListener('abort', onAbort);
    sock.destroy();
  }
}

// ── silent refresh token renewal (code flow with prompt=none, like MSAL's iframe) ────────────────────────────

function b64urlJson(segment) {
  try { return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')); } catch { return {}; }
}

function cookieDomainMatches(domain) {
  const d = String(domain || '').replace(/^\./, '').toLowerCase();
  return d === LOGIN_HOST || d === 'microsoftonline.com';
}

function parseSetCookie(line) {
  const parts = line.split(';').map(s => s.trim());
  const [nv, ...attrs] = parts;
  const eq = nv.indexOf('=');
  if (eq <= 0) return null;
  const cookie = { name: nv.slice(0, eq), value: nv.slice(eq + 1), domain: LOGIN_HOST, path: '/', expires: -1,
    httpOnly: false, secure: false, sameSite: 'None' };
  for (const a of attrs) {
    const i = a.indexOf('=');
    const k = (i < 0 ? a : a.slice(0, i)).toLowerCase();
    const v = i < 0 ? '' : a.slice(i + 1);
    if (k === 'domain' && v) cookie.domain = v.startsWith('.') ? v : `.${v}`;
    else if (k === 'path' && v) cookie.path = v;
    else if (k === 'expires') { const t = Date.parse(v); if (Number.isFinite(t)) cookie.expires = t / 1000; }
    else if (k === 'max-age') { const n = Number(v); if (Number.isFinite(n)) cookie.expires = Date.now() / 1000 + n; }
    else if (k === 'httponly') cookie.httpOnly = true;
    else if (k === 'secure') cookie.secure = true;
    else if (k === 'samesite' && /^(strict|lax|none)$/i.test(v)) cookie.sameSite = v[0].toUpperCase() + v.slice(1).toLowerCase();
  }
  return cookieDomainMatches(cookie.domain) ? cookie : null;
}

function mergeLoginCookies(state, setCookies) {
  const nowSec = Date.now() / 1000;
  for (const line of setCookies) {
    const c = parseSetCookie(line);
    if (!c) continue;
    const idx = state.cookies.findIndex(x => x.name === c.name && x.domain === c.domain);
    const expired = c.expires > 0 && c.expires <= nowSec;
    if (expired) { if (idx >= 0) state.cookies.splice(idx, 1); continue; }
    if (idx >= 0) state.cookies[idx] = c; else state.cookies.push(c);
  }
}

class RenewError extends Error {
  constructor(kind, code) { super(kind); this.kind = kind; this.code = code; }
}

function findMsal(origin) {
  let rt = null, rtKey = null, tenant = null, idClaims = {};
  for (const item of origin.localStorage) {
    let e;
    try { e = JSON.parse(item.value); } catch { continue; }
    if (!e || typeof e !== 'object') continue;
    if (e.credentialType === 'RefreshToken' && e.secret && e.clientId) { rt = e; rtKey = item.name; }
    else if (e.credentialType === 'AccessToken' && e.realm && !tenant) tenant = e.realm;
    else if (e.credentialType === 'IdToken' && typeof e.secret === 'string') {
      idClaims = b64urlJson(e.secret.split('.')[1] || '');
      if (!tenant && e.realm) tenant = e.realm;
    }
  }
  if (!tenant && typeof idClaims.tid === 'string') tenant = idClaims.tid;
  return { rt, rtKey, tenant, idClaims };
}

function rtExpiryMs(rt) {
  const n = Number(rt?.expiresOn);
  return Number.isFinite(n) && n > 0 ? n * 1000 : null;
}

async function renewRefreshToken(ss) {
  const state = ss.readSessionState();
  if (!state) throw new RenewError('auth', 'no_session');
  const origin = ss.getTeamsOrigin(state);
  if (!origin) throw new RenewError('auth', 'no_teams_origin');
  const { rt, rtKey, tenant, idClaims } = findMsal(origin);
  if (!tenant || !/^[0-9a-fA-F-]{36}$/.test(tenant)) throw new RenewError('auth', 'no_tenant');
  const nowSec = Date.now() / 1000;
  const cookies = state.cookies.filter(c => cookieDomainMatches(c.domain) && !(c.expires > 0 && c.expires <= nowSec));
  if (!cookies.some(c => c.name === 'ESTSAUTHPERSISTENT' || c.name === 'ESTSAUTH')) throw new RenewError('auth', 'no_sso_cookie');

  const verifier = crypto.randomBytes(32).toString('base64url');
  const stateParam = crypto.randomUUID();
  const q = new URLSearchParams({
    client_id: TEAMS_CLIENT_ID, redirect_uri: REDIRECT_URI, response_type: 'code', response_mode: 'fragment',
    prompt: 'none', scope: RENEW_SCOPE, code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256', state: stateParam, nonce: crypto.randomUUID(), client_info: '1',
  });
  const hint = typeof idClaims.login_hint === 'string' ? idClaims.login_hint
    : (typeof idClaims.preferred_username === 'string' ? idClaims.preferred_username : null);
  if (hint) q.set('login_hint', hint);

  let res;
  try {
    res = await fetch(`https://${LOGIN_HOST}/${tenant}/oauth2/v2.0/authorize?${q}`, {
      method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      headers: { Cookie: cookies.map(c => `${c.name}=${c.value}`).join('; '), 'User-Agent': USER_AGENT, Accept: 'text/html' },
    });
  } catch (e) {
    throw new RenewError('transient', e?.name === 'TimeoutError' ? 'timeout' : (e?.name === 'EgressRefused' ? 'egress_refused' : 'network'));
  }
  if (res.status >= 500 || res.status === 429) throw new RenewError('transient', `HTTP_${res.status}`);
  if (res.status !== 302) {
    const body = await res.text().catch(() => '');
    throw new RenewError('unexpected', shortCode(body) || `HTTP_${res.status}`);
  }
  let frag;
  try {
    const loc = new URL(res.headers.get('location') || '');
    if (`${loc.origin}${loc.pathname}` !== REDIRECT_URI) throw new Error('redirect');
    frag = new URLSearchParams(loc.hash.slice(1));
  } catch {
    throw new RenewError('unexpected', 'bad_redirect');
  }
  if (frag.get('state') !== stateParam) throw new RenewError('unexpected', 'state_mismatch');
  const oauthError = frag.get('error');
  if (oauthError) {
    // login_required / interaction_required / consent_required…: Microsoft no longer gives silent SSO.
    throw new RenewError('auth', shortCode(frag.get('error_description')) || (/^[a-z_]{1,40}$/.test(oauthError) ? oauthError : 'oauth_error'));
  }
  const code = frag.get('code');
  if (!code) throw new RenewError('unexpected', 'no_code');
  const setCookies = res.headers.getSetCookie();

  let tok;
  try {
    tok = await fetch(`https://${LOGIN_HOST}/${tenant}/oauth2/v2.0/token`, {
      method: 'POST', signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://teams.microsoft.com' },
      body: new URLSearchParams({ grant_type: 'authorization_code', client_id: TEAMS_CLIENT_ID, code,
        redirect_uri: REDIRECT_URI, code_verifier: verifier, scope: RENEW_SCOPE, client_info: '1' }).toString(),
    });
  } catch (e) {
    throw new RenewError('transient', e?.name === 'TimeoutError' ? 'timeout' : 'network');
  }
  const text = await tok.text().catch(() => '');
  if (tok.status >= 500 || tok.status === 429) throw new RenewError('transient', `HTTP_${tok.status}`);
  let data = null;
  try { data = JSON.parse(text); } catch { /* abajo */ }
  if (!tok.ok || !data) {
    const err = data && typeof data.error === 'string' && /^[a-z_]{1,40}$/.test(data.error) ? data.error : null;
    throw new RenewError(tok.status === 400 || tok.status === 401 ? 'auth' : 'unexpected', shortCode(text) || err || `HTTP_${tok.status}`);
  }
  if (typeof data.refresh_token !== 'string' || !data.refresh_token) throw new RenewError('unexpected', 'no_refresh_token');

  // Reads again (nobody else writes the working copy) and changes ONLY the RT entry and the login cookies.
  const fresh = ss.readSessionState();
  const freshOrigin = fresh && ss.getTeamsOrigin(fresh);
  if (!freshOrigin) throw new RenewError('unexpected', 'session_vanished');
  const lifetime = Number(data.refresh_token_expires_in) > 0 ? Number(data.refresh_token_expires_in) : 86400;
  const now = Date.now();
  const base = rt ?? { credentialType: 'RefreshToken', clientId: TEAMS_CLIENT_ID, environment: LOGIN_HOST,
    homeAccountId: typeof data.client_info === 'string' ? (() => { const ci = b64urlJson(data.client_info); return `${ci.uid}.${ci.utid}`; })() : '' };
  const key = rtKey ?? `${base.homeAccountId}-${base.environment}-refreshtoken-${TEAMS_CLIENT_ID}----`;
  const entry = { ...base, secret: data.refresh_token, expiresOn: String(Math.floor(now / 1000 + lifetime)), lastUpdatedAt: String(now) };
  const ls = freshOrigin.localStorage;
  const idx = ls.findIndex(item => item.name === key);
  if (idx >= 0) ls[idx].value = JSON.stringify(entry); else ls.push({ name: key, value: JSON.stringify(entry) });
  mergeLoginCookies(fresh, setCookies);
  ss.writeSessionState(fresh);
}

// ── run ──────────────────────────────────────────────────────────────────────────────────────────────────────

function classifyRefresh(error) {
  const code = error?.code;
  if (code === 'AUTH_EXPIRED' || code === 'AUTH_REQUIRED') return 'auth';
  if (code === 'NETWORK_ERROR' || code === 'TIMEOUT') return 'transient';
  // "N of N scopes failed" made only of network errors arrives as UNKNOWN: the message is only used to classify.
  if (code === 'UNKNOWN' && /network error|timed out|egress refused/i.test(String(error?.message ?? ''))) return 'transient';
  return 'unexpected';
}

async function main() {
  if (!EGRESS) { out.error_class = 'HelperFailed'; out.error_code = 'no_egress'; return; }
  globalThis.fetch = tunneledFetch;
  const imp = rel => import(pathToFileURL(`${MSTEAMS}/${rel}`).href);
  const ss = await imp('auth/session-store.js');
  const http_ = await imp('auth/token-refresh-http.js');
  const te = await imp('auth/token-extractor.js');

  if (!ss.hasSessionState()) { out.error_class = 'SessionMissing'; out.error_code = 'no_session'; return; }
  const state = ss.readSessionState();
  if (!state) { out.error_class = 'SessionUnreadable'; return; }
  const origin = ss.getTeamsOrigin(state);
  const { rt } = origin ? findMsal(origin) : { rt: null };
  const rtExp = rtExpiryMs(rt);

  let renewError = null;
  const tryRenew = async () => {
    try { await renewRefreshToken(ss); out.rt_renewed = true; renewError = null; }
    catch (e) { renewError = e instanceof RenewError ? e : new RenewError('unexpected', e?.name || 'Error'); }
  };
  if (!rt || rtExp === null || rtExp - Date.now() < RT_RENEW_MARGIN_MS) await tryRenew();

  let refresh = await http_.refreshTokensViaHttp('core');
  if (!refresh.ok && classifyRefresh(refresh.error) === 'auth' && !out.rt_renewed && !renewError) {
    await tryRenew();
    if (out.rt_renewed) refresh = await http_.refreshTokensViaHttp('core');
  }

  const after = ss.readSessionState();
  const afterOrigin = after && ss.getTeamsOrigin(after);
  out.rt_expires_at = iso(rtExpiryMs(afterOrigin ? findMsal(afterOrigin).rt : null));
  const substrate = after ? te.extractSubstrateToken(after) : null;
  const messaging = te.getMessageAuthStatus();
  const messagingMs = messaging?.hasToken && messaging.expiresAt ? Date.parse(messaging.expiresAt) : NaN;
  out.messaging_expires_at = iso(messagingMs);
  const candidates = [substrate?.expiry?.getTime(), messagingMs].filter(n => Number.isFinite(n));
  out.session_expires_at = candidates.length === 2 ? iso(Math.min(...candidates)) : null;

  if (refresh.ok && out.session_expires_at) {
    out.ok = true;
    if (renewError) out.error_code = renewError.code;   // RT still valid, but the renewal failed: retried
    return;
  }
  const kind = refresh.ok ? 'unexpected' : classifyRefresh(refresh.error);
  if (kind === 'auth' && (!renewError || renewError.kind !== 'transient')) {
    out.error_class = 'ReloginRequired';
    out.error_code = renewError?.code || shortCode(refresh.error?.message) || refresh.error?.code || null;
  } else if (kind === 'transient' || renewError?.kind === 'transient') {
    out.error_class = refresh.error?.code === 'TIMEOUT' || renewError?.code === 'timeout' ? 'Timeout' : 'NetworkError';
    out.error_code = renewError?.code || refresh.error?.code || null;
  } else {
    out.error_class = 'UpstreamError';
    out.error_code = refresh.ok ? 'no_core_tokens' : (shortCode(refresh.error?.message) || refresh.error?.code || null);
  }
}

// Copy for the read-only proxy: WITHOUT the refresh token and WITHOUT Microsoft login cookies (ESTSAUTH*, the 90-day
// SSO one). The proxy's child, which processes third-party content, only has ~1 h access tokens.
async function writeProxyCopy(imp) {
  const target = process.env.TEAMS_REFRESH_PROXY_COPY;
  if (!target) return;
  const ss = await imp('auth/session-store.js');
  const { encrypt } = await imp('auth/crypto.js');
  const fs = await import('node:fs');
  const state = ss.readSessionState();
  if (!state) return;
  const loginDomain = d => /(^|\.)(microsoftonline\.com|login\.live\.com)$/i.test(String(d || '').replace(/^\./, ''));
  const stripped = {
    ...state,
    cookies: state.cookies.filter(c => !loginDomain(c.domain)),
    origins: state.origins.map(o => ({
      ...o,
      localStorage: o.localStorage.filter(item => {
        if (/-refreshtoken-/i.test(item.name)) return false;
        try { return JSON.parse(item.value)?.credentialType !== 'RefreshToken'; } catch { return true; }
      }),
    })),
  };
  // Same encrypted format as writeSessionState; the file already exists (the launcher created it 0600 and Landlock
  // only allows writing THAT file): it is truncated and rewritten; the launcher publishes it later with an atomic rename.
  fs.writeFileSync(target, JSON.stringify(encrypt(JSON.stringify(stripped)), null, 2), { mode: 0o600 });
}

try {
  await main();
  if (out.ok || out.rt_renewed) {
    const imp = rel => import(pathToFileURL(`${MSTEAMS}/${rel}`).href);
    await writeProxyCopy(imp);
  }
} catch (e) {
  out.ok = false;
  out.error_class = e?.name === 'EgressRefused' ? 'EgressRefused' : 'HelperFailed';
  out.error_code = /^[A-Za-z]{1,40}$/.test(e?.name || '') ? e.name : null;
}
emit();
