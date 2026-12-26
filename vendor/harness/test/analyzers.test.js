import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSecrets } from '../src/analyzers/secrets.js';
import { analyzeEndpoints, extractEndpoints } from '../src/analyzers/endpoints.js';
import { analyzeSinks } from '../src/analyzers/sinks.js';
import { analyzeStatic, dedupeFindings } from '../src/analyze.js';
import { buildTechProfile } from '../src/tech.js';

const s = (content, extra = {}) => ({ id: 's1', url: 'https://app.example.com/app.js', kind: 'external', content, ...extra });

test('secret detector finds provider-specific credentials, filters placeholders, and masks snippets', () => {
  const content = [
    'const cfg = {',
    "  awsAccessKeyId: 'AKIAZ7Q2XK4M9PLM3V6T',",
    "  awsSecretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYzq9Xk2Lm',",
    "  stripeSecretKey: 'sk_live_51QzR7vT2mKpX9dLw3nBc8fGhJkLmN0pQrS',",
    "  githubToken: 'ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',",
    "  sendgridKey: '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',",
    "  googleKey: 'AIzaSyD4k9Qm2Xr7Tv1Lp8Wn3Bc6Zf0Jh5Gs2Km',",
    "  db: 'postgres://admin:S3cur3Passw0rd!@db.internal:5432/prod',",
    "  analytics_token: 'ana_live_8f3Kx9Qp2Lm7Vz4Rt6Wn1Bc5',",
    "  basic: 'https://svc:s3cr3tPass@internal.acme.local/api',",
    "  jwt: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEwNDIiLCJyb2xlIjoiYWRtaW4ifQ.ZGVtb3NpZ25hdHVyZQ',",
    "  key: '-----BEGIN RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEAsecretkeybody\\n-----END RSA PRIVATE KEY-----',",
    '};',
  ].join('\n');
  const findings = analyzeSecrets([s(content)]);
  const types = new Set(findings.map((f) => f.type));
  for (const t of ['aws-key', 'aws-secret', 'stripe-secret', 'github-token', 'sendgrid-key', 'google-api-key', 'db-connection', 'basic-auth-url', 'hardcoded-jwt', 'private-key', 'generic-secret']) {
    assert.ok(types.has(t), `expected finding type ${t}; got ${[...types].join(', ')}`);
  }
  const aws = findings.find((f) => f.type === 'aws-key');
  assert.equal(aws.severity, 'critical');
  assert.equal(aws.cwe, 'CWE-798');
  assert.equal(aws.evidence.value, 'AKIAZ7Q2XK4M9PLM3V6T');
  assert.ok(aws.evidence.masked.includes('…'));
  assert.ok(!aws.evidence.snippet.includes('AKIAZ7Q2XK4M9PLM3V6T'), 'raw secret must not remain in snippet');
  assert.ok(aws.evidence.snippet.includes(aws.evidence.masked));
  const pk = findings.find((f) => f.type === 'private-key');
  assert.ok(pk.evidence.snippet.includes('redacted'), 'private key body should be redacted');
  assert.ok(!pk.evidence.snippet.includes('MIIEpAIBAAKCAQEAsecretkeybody'));
  assert.equal(new Set(findings.map((f) => f.id)).size, findings.length, 'finding ids are unique');
});

test('secret detector ignores placeholder values and unrelated strings', () => {
  const content = [
    "const aws = 'AKIAIOSFODNN7EXAMPLE';",
    "const api_key = 'your_api_key_here_1234567890';",
    "const secret = 'changeme_please_1234567890';",
    "const token = 'abcdefghijklmnopqrstuvwxyz';",
    "console.log('this is not a secret value at all');",
  ].join('\n');
  const findings = analyzeSecrets([s(content)]);
  assert.equal(findings.length, 0, `unexpected findings: ${findings.map((f) => f.title).join('; ')}`);
});

test('different secret types with boilerplate titles are not merged by dedupe', () => {
  const content = "const a = 'AKIAZ7Q2XK4M9PLM3V6T';\nconst b = 'ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';\nconst c = 'sk_live_51QzR7vT2mKpX9dLw3nBc8fGhJkLmN0pQrS';";
  const findings = analyzeSecrets([s(content)]);
  const deduped = dedupeFindings(findings);
  assert.equal(deduped.length, 3);
  assert.equal(new Set(deduped.map((f) => f.category)).size, 1);
  assert.equal(new Set(deduped.map((f) => f.type)).size, 3);
});

test('endpoint extractor classifies APIs, GraphQL, WebSockets, storage and resolves URLs', () => {
  const content = [
    "fetch('/api/v1/users');",
    "axios.post('/api/v1/admin/export', { ids });",
    "const gql = '/api/graphql'; const q = '{ __schema { queryType { name } } }';",
    "const ws = 'wss://ws.example.com/socket';",
    "const bucket = 'https://acme-internal.s3.amazonaws.com/uploads/';",
    "const invoice = '/api/v1/invoices/' + id;",
    "const noisy = ['/assets/app.css', '/static/logo.png', '/favicon.ico'];",
  ].join('\n');
  const scripts = [s(content)];
  const eps = extractEndpoints(scripts, { origin: 'https://app.example.com' });
  const byUrl = new Map(eps.map((e) => [e.url, e]));
  const users = eps.find((e) => e.path === '/api/v1/users');
  assert.ok(users, 'users endpoint extracted');
  assert.equal(users.kind, 'api');
  assert.equal(users.method, 'GET');
  const admin = eps.find((e) => e.path === '/api/v1/admin/export');
  assert.ok(admin);
  assert.equal(admin.method, 'POST');
  assert.ok(admin.interesting);
  assert.ok(admin.tags.includes('sensitive'));
  const gql = eps.find((e) => e.kind === 'graphql');
  assert.ok(gql);
  const ws = eps.find((e) => e.kind === 'websocket');
  assert.ok(ws);
  assert.equal(ws.method, 'WS');
  const storage = eps.find((e) => e.kind === 'storage');
  assert.ok(storage);
  assert.ok(storage.url.includes('acme-internal.s3.amazonaws.com'));
  assert.ok(!byUrl.has('https://app.example.com/assets/app.css'));
  assert.ok(![...byUrl.values()].some((e) => e.url.endsWith('.png')));

  const { findings } = analyzeEndpoints(scripts, { origin: 'https://app.example.com' });
  assert.ok(findings.some((f) => f.type === 'graphql-introspection'));
  assert.ok(findings.some((f) => f.type === 'cloud-storage-reference'));
});

test('AST sink analyzer detects DOM XSS, postMessage, open redirect, eval and prototype pollution', () => {
  const content = `
    const params = new URLSearchParams(location.search);
    const q = params.get('q');
    document.getElementById('results').innerHTML = '<p>' + q + '</p>';
    const tab = decodeURIComponent(location.hash.slice(1));
    document.getElementById('tab').innerHTML = tab;
    const redirect = params.get('redirect');
    if (redirect) location.href = redirect;
    const code = params.get('code');
    if (code) eval(code);
    window.addEventListener('message', function (event) {
      document.getElementById('inbox').innerHTML = event.data;
    });
    const merged = deepMerge({}, JSON.parse(location.hash.slice(1) || '{}'));
    window.postMessage(location.href, '*');
  `;
  const findings = analyzeSinks([s(content)], { storageTokens: 0 });
  const types = findings.map((f) => f.type);
  assert.ok(types.filter((t) => t === 'dom-xss').length >= 2, `expected DOM XSS flows, got ${types.join(', ')}`);
  assert.ok(types.includes('open-redirect'));
  assert.ok(types.includes('dom-xss-eval'));
  assert.ok(types.includes('postmessage-no-origin'));
  assert.ok(types.includes('postmessage-wildcard'));
  assert.ok(types.includes('prototype-pollution'));
  const xss = findings.find((f) => f.type === 'dom-xss' && /hash/i.test(f.evidence.source));
  assert.ok(xss && xss.evidence.sink.includes('innerHTML'), 'hash source flows into innerHTML');
  assert.equal(xss.evidence.param, '#', 'hash source parameter resolved for PoC URL generation');
  assert.equal(xss.cwe, 'CWE-79');
  const pm = findings.find((f) => f.type === 'postmessage-no-origin');
  assert.equal(pm.severity, 'high');
  assert.ok(pm.evidence.snippet.includes('addEventListener') || pm.evidence.snippet.includes('innerHTML'));
});

test('AST sink analyzer stays quiet on constant HTML and origin-checked messages', () => {
  const content = `
    document.getElementById('x').innerHTML = '<b>static</b>';
    window.addEventListener('message', function (event) {
      if (event.origin !== 'https://trusted.example') return;
      document.getElementById('y').innerHTML = event.data;
    });
    const cfg = { theme: location.hash };
  `;
  const findings = analyzeSinks([s(content)], { storageTokens: 0 });
  assert.equal(findings.length, 0, `unexpected findings: ${findings.map((f) => f.title).join('; ')}`);
});

test('AST sink analyzer suppresses sanitized, encoded and safe-context sources', () => {
  const content = `
    const p = new URLSearchParams(location.search);
    const safe1 = DOMPurify.sanitize(p.get('html'));
    document.getElementById('a').innerHTML = safe1;
    document.getElementById('b').innerHTML = escapeHtml(p.get('name'));
    document.getElementById('c').innerHTML = encodeURIComponent(location.hash.slice(1));
    document.getElementById('d').innerHTML = Number(p.get('count'));
    document.getElementById('e').innerHTML = location.origin;
    document.getElementById('f').innerHTML = p.get('x').replace(/[<>&"']/g, '&lt;');
    const safe2 = new URLSearchParams();
    document.getElementById('g').innerHTML = safe2.get('not-from-url');
    window.addEventListener('message', function (e) {
      document.getElementById('safe').textContent = e.data;
    });
    const merged = deepMerge({}, JSON.parse('{}'));
  `;
  const findings = analyzeSinks([s(content)], { storageTokens: 0 });
  assert.equal(findings.length, 0, `unexpected findings: ${findings.map((f) => `${f.type}:${f.title}`).join(' | ')}`);
});

test('AST sink analyzer does not treat mere origin reads as postMessage validation', () => {
  const content = `
    window.addEventListener('message', function (event) {
      const origin = event.origin;
      document.getElementById('inbox').innerHTML = event.data;
    });
  `;
  const findings = analyzeSinks([s(content)], { storageTokens: 0 });
  assert.ok(findings.some((f) => f.type === 'postmessage-no-origin'), 'unvalidated origin read should not suppress finding');
});

test('AST sink analyzer recognizes allowlist origin checks in postMessage handlers', () => {
  const content = `
    const allowedOrigins = ['https://trusted.example'];
    window.addEventListener('message', function (event) {
      if (!allowedOrigins.includes(event.origin)) return;
      document.getElementById('inbox').innerHTML = event.data;
    });
  `;
  const findings = analyzeSinks([s(content)], { storageTokens: 0 });
  assert.ok(!findings.some((f) => f.type === 'postmessage-no-origin'), `unexpected findings: ${findings.map((f) => f.title).join('; ')}`);
});

test('distinct DOM XSS flows in one script are kept as separate findings', () => {
  const content = [
    "const p = new URLSearchParams(location.search);",
    "document.getElementById('a').innerHTML = p.get('x');",
    "document.getElementById('b').innerHTML = decodeURIComponent(location.hash.slice(1));",
  ].join('\n');
  const crawl = {
    target: 'https://app.example.com/', origin: 'https://app.example.com',
    scripts: [s(content)], pages: [], network: [], sourceMaps: [], cookies: [], headers: {},
    storage: { localStorage: [], sessionStorage: [] },
  };
  const result = analyzeStatic(crawl, { target: crawl.target });
  const flows = result.findings.filter((f) => f.type === 'dom-xss');
  assert.equal(flows.length, 2, `expected two distinct DOM XSS flows, got: ${flows.map((f) => `${f.title} [${f.evidence.source} → ${f.evidence.sink}]`).join(' | ')}`);
  assert.ok(flows.some((f) => /parameter 'x'/.test(f.evidence.source)));
  assert.ok(flows.some((f) => /hash/i.test(f.evidence.source)));
  assert.equal(new Set(flows.map((f) => f.id)).size, 2);
});

test('analyzeStatic escalates DOM XSS + token in storage and keeps distinct secrets', () => {
  const content = [
    "const cfg = { awsAccessKeyId: 'AKIAZ7Q2XK4M9PLM3V6T' };",
    "const tab = decodeURIComponent(location.hash.slice(1));",
    "document.getElementById('tab').innerHTML = tab;",
    "localStorage.setItem('auth_token', token);",
  ].join('\n');
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEwNDIiLCJyb2xlIjoiYWRtaW4ifQ.ZGVtb3NpZ25hdHVyZQ';
  const crawl = {
    target: 'https://app.example.com/', origin: 'https://app.example.com',
    scripts: [s(content)],
    pages: [{ url: 'https://app.example.com/', title: 'Home', status: 200, depth: 0 }],
    network: [], sourceMaps: [], cookies: [], headers: {},
    storage: { localStorage: [{ key: 'auth_token', value: jwt, origin: 'https://app.example.com' }], sessionStorage: [] },
  };
  const result = analyzeStatic(crawl, { target: crawl.target });
  assert.ok(result.findings.some((f) => f.type === 'aws-key' && f.severity === 'critical'));
  assert.ok(result.findings.some((f) => f.type === 'token-in-storage' && f.severity === 'high'));
  const xss = result.findings.find((f) => f.type === 'dom-xss');
  assert.ok(xss && xss.severity === 'high', 'DOM XSS should escalate when a token lives in storage');
  assert.ok(xss.tags.includes('chain:token-storage') || xss.tags.includes('escalation:token-storage') || xss.tags.some((t) => t.startsWith('chain:')));
  assert.equal(result.stats.bySeverity.critical, 1);
});

test('technology profile detects server, Java/JSP, jQuery version, auth hints and research queries', () => {
  const profile = buildTechProfile({
    target: 'https://app.example.com/',
    headers: { server: 'Apache-Coyote/1.1', 'x-powered-by': 'Servlet/3.1' },
    pages: [{ url: 'https://app.example.com/register.jsp', html: '<a href="/register.jsp">Sign up</a><a href="/swagger/index.html">API</a>' }],
    scripts: [{ url: 'https://app.example.com/js/jquery-3.5.1.min.js', content: '' }],
    cookies: [{ name: 'JSESSIONID' }],
    forms: [{ action: '/register.jsp', method: 'POST', pageUrl: '/register.jsp', inputs: [{ name: 'email', type: 'email' }, { name: 'password', type: 'password' }] }],
    endpoints: [{ method: 'GET', url: 'https://app.example.com/swagger/index.html', path: '/swagger/index.html' }],
    appMap: { technologies: [], privilegedRoutes: [] },
    storage: { localStorage: [{ key: 'auth_token' }], sessionStorage: [] },
    authStatus: { configured: false, ok: false },
  });
  const names = profile.technologies.map((t) => `${t.name} ${t.version}`).join(' | ');
  assert.match(names, /Java \/ JSP/i);
  assert.match(names, /Apache-Coyote/i);
  const jq = profile.technologies.find((t) => t.name === 'jQuery');
  assert.ok(jq);
  assert.equal(jq.version, '3.5.1');
  assert.ok(profile.apiDocs.some((u) => /swagger/.test(u)));
  assert.ok(profile.authHints.some((a) => /JSESSIONID/.test(a)));
  assert.ok(profile.authHints.some((a) => /storage\.auth_token|authenticated|registration/i.test(a)));
  assert.equal(profile.registrationLikely, true);
  assert.ok(profile.researchQueries.some((q) => /jQuery 3\.5\.1/.test(q)));
  assert.ok(profile.summary.length >= 3);
});
