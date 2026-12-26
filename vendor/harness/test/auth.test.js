import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const USER = 'admin';
const PASS = 'test-pass@1234';
let base;
let child;
let stderr = '';

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => resolve(p)); });
  });
}
async function waitForHealth(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { const res = await fetch(`${base}/api/health`); if (res.ok) return; } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Server did not become healthy. stderr: ${stderr.slice(-800)}`);
}
const get = (p, headers = {}) => fetch(`${base}${p}`, { redirect: 'manual', headers });
const login = (username, password) => fetch(`${base}/api/auth/login`, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username, password }),
});

before(async () => {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ['src/server.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', KALI_TOOL_URL: '', WEBAEGIS_UI_USER: USER, WEBAEGIS_UI_PASSWORD: PASS },
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  });
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  await waitForHealth();
});
after(() => { try { child.kill(); } catch { } });

test('auth: signed-out requests go to the login page; open paths stay open', async () => {
  const root = await get('/');
  assert.equal(root.status, 302);
  assert.equal(root.headers.get('location'), '/login');

  const api = await get('/api/config');
  assert.equal(api.status, 401);
  assert.equal((await api.json()).login, '/login');

  const page = await get('/login');
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(html.includes('id="loginForm"'));
  assert.ok(html.includes('System00 Security'));

  assert.equal((await get('/api/health')).status, 200);
  assert.equal((await (await get('/api/auth/session')).json()).authenticated, false);
  const demo = await get('/demo/');
  assert.notEqual(demo.status, 302);
  assert.notEqual(demo.status, 401);
});

test('auth: wrong credentials are rejected without a session cookie', async () => {
  const bad = await login(USER, 'wrong');
  assert.equal(bad.status, 401);
  assert.equal(bad.headers.get('set-cookie'), null);
  assert.match((await bad.json()).error, /invalid/i);
  const malformed = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{not json' });
  assert.equal(malformed.status, 401);
});

test('auth: login, use the app, sign out', async () => {
  const ok = await login(USER, PASS);
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).user, USER);
  const setCookie = ok.headers.get('set-cookie') || '';
  assert.match(setCookie, /webaegis_session=/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /SameSite=Strict/);
  const cookie = setCookie.split(';')[0];

  const cfg = await get('/api/config', { cookie });
  assert.equal(cfg.status, 200);
  assert.equal((await cfg.json()).uiAuth.required, true);
  assert.equal((await get('/', { cookie })).status, 200);
  const loginWhileIn = await get('/login', { cookie });
  assert.equal(loginWhileIn.status, 302);
  assert.equal(loginWhileIn.headers.get('location'), '/');
  assert.equal((await (await get('/api/auth/session', { cookie })).json()).authenticated, true);

  const out = await get('/logout', { cookie });
  assert.equal(out.status, 302);
  assert.equal(out.headers.get('location'), '/login');
  assert.match(out.headers.get('set-cookie') || '', /Max-Age=0/);
  assert.equal((await get('/api/config', { cookie })).status, 401);
});

test('auth: HTTP Basic with the same credentials still works for API clients', async () => {
  const basic = 'Basic ' + Buffer.from(`${USER}:${PASS}`).toString('base64');
  assert.equal((await get('/api/config', { authorization: basic })).status, 200);
  const wrong = 'Basic ' + Buffer.from(`${USER}:nope`).toString('base64');
  assert.equal((await get('/api/config', { authorization: wrong })).status, 401);
});

test('auth: repeated failures are rate limited', async () => {
  let last;
  for (let i = 0; i < 10; i++) last = await login(USER, `wrong-${i}`);
  assert.equal(last.status, 429);
  assert.ok(Number(last.headers.get('retry-after')) > 0);
  // Even the right password is refused while limited.
  assert.equal((await login(USER, PASS)).status, 429);
});
