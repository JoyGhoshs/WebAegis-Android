import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { analyzeWebLogic } from '../src/analyzers/logic.js';
import { createProbeClient, runAuthzProbes } from '../src/probe.js';
import { runSwarm } from '../src/swarm.js';
import { normalizeProvider } from '../src/providers.js';
import { analyzeStatic } from '../src/analyze.js';

const BASE_CRAWL = {
  origin: 'https://app.example.com', target: 'https://app.example.com/',
  network: [], sourceMaps: [], cookies: [], headers: { 'x-powered-by': 'Express' },
  storage: { localStorage: [], sessionStorage: [] },
  authStatus: { configured: false, ok: false, mode: 'none' },
};

test('web/logic analyzer extracts access-control & business-logic leads and observed data-exposure findings', () => {
  const script = (id, url, content) => ({ id, url, kind: 'external', content });
  const accountScript = `
    async function load(me) {
      if (me.role === 'admin') { showAdminPanel(); }
      if (me.plan === 'enterprise') { loadPremium(); }
      const price = Number(document.getElementById('price').value);
      const coupon = document.getElementById('coupon').value;
      fetch('/api/account/' + me.id + '/upgrade', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ plan: 'enterprise', price: price, coupon: coupon })
      });
    }
  `;
  const crawl = {
    ...BASE_CRAWL,
    scripts: [script('s1', 'https://app.example.com/account.js', accountScript)],
    pages: [{ url: 'https://app.example.com/account', finalUrl: 'https://app.example.com/account', html: '<html><body><a href="/api/admin/users/export">admin export</a></body></html>' }],
    forms: [
      { action: 'https://app.example.com/api/login', method: 'POST', hasPassword: true, pageUrl: 'https://app.example.com/login', inputs: [{ name: 'username', type: 'email' }, { name: 'password', type: 'password' }] },
      { action: 'https://app.example.com/checkout', method: 'POST', hasPassword: false, pageUrl: 'https://app.example.com/cart', inputs: [{ name: 'price', type: 'hidden', hidden: true }, { name: 'role', type: 'hidden', hidden: true }] },
    ],
    endpoints: [
      { method: 'GET', url: 'https://app.example.com/api/users/1042', path: '/api/users/1042', raw: '/api/users/1042', kind: 'api', interesting: true, tags: ['interesting', 'parameterized', 'numeric-id'], sources: [{ file: 'https://app.example.com/account.js', line: 2 }] },
      { method: 'POST', url: 'https://app.example.com/api/v1/admin/export', path: '/api/v1/admin/export', raw: '/api/v1/admin/export', kind: 'api', interesting: true, tags: ['interesting', 'sensitive'], sources: [{ file: 'https://app.example.com/account.js', line: 3 }] },
    ],
    apiSamples: [
      { id: 'api1', url: 'https://app.example.com/api/account/1042', method: 'GET', status: 200, contentType: 'application/json', responsePreview: JSON.stringify({ id: 1042, name: 'Ada', email: 'ada@example.local', billingEmail: 'billing@example.local', internalNotes: 'VIP account' }), responseSize: 110, requestBodyPreview: '', sameOrigin: true },
    ],
  };
  const { leads, findings, appMap } = analyzeWebLogic(crawl);
  const kinds = new Set(leads.map((l) => l.kind));
  for (const k of ['authz-client-gate', 'feature-gate-bypass', 'price-tampering', 'mass-assignment', 'login-form', 'hidden-field-tampering', 'privileged-route', 'idor-candidate']) {
    assert.ok(kinds.has(k), `expected lead kind ${k}; got ${[...kinds].join(', ')}`);
  }
  assert.ok(leads.every((l) => l.id && l.title && l.priority && l.suggestedTest && l.evidence));
  for (const l of leads.slice(0, Math.max(1, leads.length - 2))) assert.equal(l.priority, 'high');

  const priceLead = leads.find((l) => l.kind === 'price-tampering');
  assert.match(priceLead.title, /price, coupon/i);
  assert.ok(priceLead.description.includes('/upgrade') || priceLead.description.includes('/api/account'));
  const privLead = leads.find((l) => l.kind === 'privileged-route' && /\/api\/admin\/users\/export/.test(l.evidence.endpoint || ''));
  assert.ok(privLead, 'admin route referenced in HTML becomes a privileged-route lead');
  const idorLead = leads.find((l) => l.kind === 'idor-candidate');
  assert.match(idorLead.title, /\/api\/users\/\{id\}/);

  // Observed sensitive API response becomes a finding citing field names only
  const exposure = findings.find((f) => f.type === 'excessive-data-exposure');
  assert.ok(exposure);
  assert.equal(exposure.category, 'api');
  assert.equal(exposure.severity, 'medium');
  assert.equal(exposure.confidence, 'high');
  assert.match(exposure.title, /billingEmail|internalNotes/);
  assert.ok(exposure.evidence.snippet.includes('billingEmail') && exposure.evidence.snippet.includes('internalNotes'));
  assert.ok(!JSON.stringify(exposure).includes('billing@example.local'));
  assert.ok(!exposure.evidence.snippet.includes('VIP account'), 'values must be withheld');

  // app map
  assert.ok(appMap.roleGuards.length >= 1);
  assert.ok(appMap.featureGates.length >= 1);
  assert.ok(appMap.loginForms.length >= 1);
  assert.ok(appMap.technologies.some((t) => /Express/.test(t.name)));
  assert.equal(appMap.counts.objectEndpoints >= 1, true);
  assert.ok(appMap.privilegedRoutes.some((r) => r.path.includes('/admin/export')));
});

test('logic analyzer flags hardcoded credential pairs with the password masked', () => {
  const crawl = {
    ...BASE_CRAWL,
    scripts: [{ id: 's1', url: 'https://app.example.com/config.js', kind: 'external', content: "const credentials = { username: 'admin', password: 'S3cretPass!23' };" }],
    pages: [], forms: [], endpoints: [], apiSamples: [],
  };
  const { findings } = analyzeWebLogic(crawl);
  const f = findings.find((x) => x.type === 'hardcoded-credentials');
  assert.ok(f, 'hardcoded credentials finding produced');
  assert.equal(f.category, 'auth');
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 'medium');
  assert.ok(!f.evidence.snippet.includes('S3cretPass!23'), 'raw password not in snippet');
  assert.equal(f.evidence.value, 'admin:S3cretPass!23');
  assert.ok(f.evidence.masked.includes('…'));
});

test('probe client enforces opt-in, auth, same-origin, safe-method/path and budget limits', async () => {
  const seen = [];
  const srv = http.createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization || '', cookie: req.headers.cookie || '' });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const disabled = createProbeClient({ target: base, allow: false, authenticated: true });
    await assert.rejects(() => disabled.get('/api/ok'), /disabled/i);

    const unauth = createProbeClient({ target: base, allow: true, authenticated: false });
    await assert.rejects(() => unauth.get('/api/ok'), /authenticated/i);

    const client = createProbeClient({
      target: base, allow: true, authenticated: true, maxProbes: 2,
      session: { headers: { Authorization: 'Bearer probe-token' }, cookie: 'sid=abc' },
    });
    await assert.rejects(() => client.get('https://evil.example/steal'), /same-origin/i);
    await assert.rejects(() => client.get('/api/logout'), /state-changing/i);
    await assert.rejects(() => client.get('/api/delete/user/1'), /state-changing/i);
    await assert.rejects(() => client.get('/api/account/1042/refund'), /state-changing/i);
    assert.equal(seen.length, 0, 'no network calls for rejected probes');

    const r1 = await client.get('/api/ok?x=1', 'verify ownership');
    assert.equal(r1.status, 200);
    assert.equal(r1.method, 'GET');
    assert.equal(r1.reason, 'verify ownership');
    assert.match(r1.bodyPreview, /"ok":true/);
    assert.equal(seen[0].auth, 'Bearer probe-token');
    assert.equal(seen[0].cookie, 'sid=abc');

    const r2 = await client.get('/api/ok2', 'second');
    assert.equal(r2.status, 200);
    await assert.rejects(() => client.get('/api/ok3', 'third'), /budget/i);
    assert.equal(client.probes.length, 2);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test('runAuthzProbes verifies BOLA behaviorally with one neighbour GET and stays passive when disabled', async () => {
  const crawlData = {
    origin: 'https://app.example.com',
    apiSamples: [{
      id: 'api1', url: 'https://app.example.com/api/account/1042', method: 'GET', status: 200,
      contentType: 'application/json', requestBodyPreview: '', sameOrigin: true,
      responsePreview: JSON.stringify({ id: 1042, name: 'Ada', email: 'ada@app.example.com', role: 'admin' }),
    }],
  };
  const calls = [];
  const probeGet = async (url, reason) => {
    calls.push({ url, reason });
    if (url.endsWith('/1043')) {
      return { id: 'probe_1', url, status: 200, contentType: 'application/json', length: 92, reason, at: new Date().toISOString(), bodyPreview: JSON.stringify({ id: 1043, name: 'Grace', email: 'grace@app.example.com', role: 'user' }) };
    }
    return { id: 'probe_2', url, status: 404, contentType: 'application/json', length: 20, reason, at: new Date().toISOString(), bodyPreview: '{"error":"not_found"}' };
  };
  const added = [];
  const addFinding = (f) => { added.push(f); return { finding: f, merged: false }; };

  // Disabled -> no probes, no findings
  const off = await runAuthzProbes({ scan: { config: { auth: { allowProbes: false } }, authStatus: { ok: true }, probes: [] }, crawlData, probeGet, addFinding, log: () => {} });
  assert.equal(off.length, 0);
  assert.equal(calls.length, 0);

  // Enabled but unauthenticated -> no probes
  const noAuth = await runAuthzProbes({ scan: { config: { auth: { allowProbes: true } }, authStatus: { ok: false }, probes: [] }, crawlData, probeGet, addFinding, log: () => {} });
  assert.equal(noAuth.length, 0);
  assert.equal(calls.length, 0);

  // Enabled + authenticated -> one neighbour probe confirms BOLA
  const scan = { config: { auth: { allowProbes: true } }, authStatus: { ok: true }, probes: [] };
  const logs = [];
  const found = await runAuthzProbes({ scan, crawlData, probeGet, addFinding, log: (level, msg) => logs.push(`${level}:${msg}`) });
  assert.equal(found.length, 1);
  const f = found[0];
  assert.equal(f.type, 'bola-idor');
  assert.equal(f.category, 'access-control');
  assert.equal(f.severity, 'high');
  assert.equal(f.confidence, 'confirmed');
  assert.equal(f.verified, true);
  assert.equal(f.cwe, 'CWE-639');
  assert.ok(f.evidence.endpoint.endsWith('/api/account/1043'));
  assert.ok(f.evidence.snippet.includes('/api/account/1042') && f.evidence.snippet.includes('/api/account/1043'));
  assert.ok(f.evidence.snippet.includes('Shared fields:'));
  assert.ok(!JSON.stringify(f).includes('Grace') && !JSON.stringify(f).includes('grace@app.example.com'), 'other user values withheld');
  assert.equal(calls.length, 1, 'confirmation stops after the first successful neighbour probe');
  assert.match(logs.join(' | '), /Verified BOLA\/IDOR/);

  // A neighbour that returns the same object (id mismatch) must NOT be reported as BOLA
  const calls2 = [];
  const probeSame = async (url, reason) => {
    calls2.push(url);
    return { id: 'p', url, status: 200, contentType: 'application/json', length: 80, reason, at: new Date().toISOString(), bodyPreview: JSON.stringify({ id: 1042, name: 'Ada', email: 'ada@app.example.com', role: 'admin' }) };
  };
  const notFound = await runAuthzProbes({ scan: { config: { auth: { allowProbes: true } }, authStatus: { ok: true }, probes: [] }, crawlData, probeGet: probeSame, addFinding: () => ({ merged: false }), log: () => {} });
  assert.equal(notFound.length, 0);
  assert.equal(calls2.length, 2, 'both neighbours checked when neither matches');
});

test('logic analyzer surfaces registration, file upload and API documentation leads with manipulation guidance', () => {
  const crawl = {
    ...BASE_CRAWL,
    authStatus: { configured: false, ok: false, mode: 'none' },
    scripts: [{ id: 's1', url: 'https://app.example.com/app.js', kind: 'external', content: "fetch('/api/register', { method: 'POST', body: JSON.stringify({ email, password, role: 'user' }) });" }],
    pages: [{ url: 'https://app.example.com/', finalUrl: 'https://app.example.com/', html: '<a href="/register">Sign up</a> <a href="/swagger/index.html">API docs</a>' }],
    forms: [
      { action: 'https://app.example.com/register', method: 'POST', pageUrl: 'https://app.example.com/register', hasPassword: true, inputs: [{ name: 'email', type: 'email' }, { name: 'password', type: 'password' }, { name: 'role', type: 'hidden', hidden: true }] },
      { action: 'https://app.example.com/upload', method: 'POST', pageUrl: 'https://app.example.com/upload', hasPassword: false, inputs: [{ name: 'avatar', type: 'file' }] },
    ],
    endpoints: [{ method: 'GET', url: 'https://app.example.com/swagger/index.html', path: '/swagger/index.html', raw: '/swagger/index.html', kind: 'api', interesting: true, tags: [], sources: [] }],
    apiSamples: [],
  };
  const { leads, appMap } = analyzeWebLogic(crawl);
  const kinds = new Set(leads.map((l) => l.kind));
  assert.ok(kinds.has('registration-flow'), `kinds: ${[...kinds].join(', ')}`);
  assert.ok(kinds.has('api-docs'));
  assert.ok(kinds.has('file-upload'));
  assert.ok(appMap.registrationFlows.length >= 1);
  assert.ok(appMap.fileUploadForms.length >= 1);
  const reg = leads.find((l) => l.kind === 'registration-flow');
  assert.match(reg.suggestedTest, /temp_mail|disposable/i);
  assert.match(reg.suggestedTest, /mass assignment|role=admin/i);
  const docs = leads.find((l) => l.kind === 'api-docs');
  assert.match(docs.suggestedTest, /auth|mass assignment/i);
});
