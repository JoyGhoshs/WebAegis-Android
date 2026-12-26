// WebAegis UI login: cookie sessions backed by credentials from the environment.
//
// Credentials come from WEBAEGIS_UI_USER / WEBAEGIS_UI_PASSWORD. When the process
// environment does not define them (e.g. `npm start` outside Docker), they are read
// from the repository's .env file (or harness/.env). Only these two keys are loaded
// from .env, so no other harness setting changes behaviour.
//
// Login is required only when both values are non-empty. Sessions live in memory,
// so restarting the harness signs everyone out.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const LOGIN_ENV_KEYS = ['WEBAEGIS_UI_USER', 'WEBAEGIS_UI_PASSWORD'];
const COOKIE_NAME = 'webaegis_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;      // 12 hours
const FAIL_WINDOW_MS = 15 * 60 * 1000;            // 15 minutes
const MAX_FAILS_PER_WINDOW = 8;

function parseEnvFile(file) {
  const out = {};
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch { return out; }
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let value = m[2];
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    } else {
      value = value.replace(/\s+#.*$/, '').trim();
    }
    out[m[1]] = value;
  }
  return out;
}

/** Fill the login keys from .env files, never overriding a value already in process.env. */
export function loadLoginEnv(harnessRoot) {
  const candidates = [path.join(harnessRoot, '.env'), path.join(harnessRoot, '..', '.env')];
  for (const file of candidates) {
    const parsed = parseEnvFile(file);
    for (const key of LOGIN_ENV_KEYS) {
      if (process.env[key] === undefined && parsed[key] !== undefined) process.env[key] = parsed[key];
    }
  }
}

function sha256(v) {
  return crypto.createHash('sha256').update(String(v)).digest();
}

function safeEqual(a, b) {
  try { return crypto.timingSafeEqual(sha256(a), sha256(b)); } catch { return false; }
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    if (!k) continue;
    try { out[k] = decodeURIComponent(part.slice(idx + 1).trim()); } catch { out[k] = part.slice(idx + 1).trim(); }
  }
  return out;
}

function clientIp(req) {
  return String(req.socket?.remoteAddress || 'unknown');
}

function isHttps(req) {
  return Boolean(req.socket?.encrypted) || String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}

export function createAuth() {
  const user = String(process.env.WEBAEGIS_UI_USER || '').trim();
  const pass = String(process.env.WEBAEGIS_UI_PASSWORD || '');
  const required = Boolean(user && pass);
  const sessions = new Map();   // token -> { user, expiresAt }
  const failures = new Map();   // ip -> [timestamps]

  function pruneSessions(now = Date.now()) {
    for (const [token, s] of sessions) if (s.expiresAt <= now) sessions.delete(token);
  }

  function credentialsOk(u, p) {
    // Evaluate both comparisons so timing does not reveal which field was wrong.
    const userOk = safeEqual(String(u ?? ''), user);
    const passOk = safeEqual(String(p ?? ''), pass);
    return required && userOk && passOk;
  }

  function sessionFor(req) {
    const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
    if (!token) return null;
    const s = sessions.get(token);
    if (!s) return null;
    if (s.expiresAt <= Date.now()) { sessions.delete(token); return null; }
    return { token, ...s };
  }

  // HTTP Basic stays accepted so scripts and API clients keep working.
  function basicOk(req) {
    const header = String(req.headers.authorization || '');
    if (!/^Basic /i.test(header)) return false;
    let decoded = '';
    try { decoded = Buffer.from(header.slice(6).trim(), 'base64').toString('utf8'); } catch { return false; }
    const idx = decoded.indexOf(':');
    if (idx < 0) return false;
    return credentialsOk(decoded.slice(0, idx), decoded.slice(idx + 1));
  }

  function isAuthenticated(req) {
    if (!required) return true;
    return Boolean(sessionFor(req)) || basicOk(req);
  }

  function cookieHeader(req, token, maxAgeSec) {
    const parts = [`${COOKIE_NAME}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAgeSec}`];
    if (isHttps(req)) parts.push('Secure');
    return parts.join('; ');
  }

  function tooManyFailures(req) {
    const now = Date.now();
    const list = (failures.get(clientIp(req)) || []).filter((t) => now - t < FAIL_WINDOW_MS);
    failures.set(clientIp(req), list);
    if (list.length < MAX_FAILS_PER_WINDOW) return 0;
    return Math.max(1, Math.ceil((FAIL_WINDOW_MS - (now - list[0])) / 1000));
  }

  function recordFailure(req) {
    const list = failures.get(clientIp(req)) || [];
    list.push(Date.now());
    failures.set(clientIp(req), list);
  }

  /** Returns { status, body, headers } for POST /api/auth/login. */
  function login(req, body) {
    if (!required) return { status: 200, body: { ok: true, required: false } };
    const retryAfter = tooManyFailures(req);
    if (retryAfter) {
      return { status: 429, body: { error: `Too many failed sign-in attempts. Try again in ${Math.ceil(retryAfter / 60)} minute(s).` }, headers: { 'retry-after': String(retryAfter) } };
    }
    const username = typeof body?.username === 'string' ? body.username.trim() : '';
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!credentialsOk(username, password)) {
      recordFailure(req);
      return { status: 401, body: { error: 'Invalid username or password.' } };
    }
    failures.delete(clientIp(req));
    pruneSessions();
    const token = crypto.randomBytes(32).toString('base64url');
    sessions.set(token, { user, expiresAt: Date.now() + SESSION_TTL_MS });
    return {
      status: 200,
      body: { ok: true, user },
      headers: { 'set-cookie': cookieHeader(req, token, Math.floor(SESSION_TTL_MS / 1000)) },
    };
  }

  /** Destroys the caller's session; returns the Set-Cookie header that clears it. */
  function logout(req) {
    const s = sessionFor(req);
    if (s) sessions.delete(s.token);
    return { 'set-cookie': cookieHeader(req, '', 0) };
  }

  function status(req) {
    const s = required ? sessionFor(req) : null;
    return { required, authenticated: isAuthenticated(req), user: s?.user || (required && basicOk(req) ? user : '') };
  }

  return { required, user, isAuthenticated, login, logout, status };
}
