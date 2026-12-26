import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { findBrowser } from '../src/crawl.js';
import { AgentBrowserSession } from '../src/agent-browser.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const browserFound = Boolean(findBrowser());
let port;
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
    try { const res = await fetch(`${base}/api/health`); if (res.ok) return await res.json(); } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Server did not become healthy. stderr: ${stderr.slice(-800)}`);
}
async function createScan(payload) {
  const res = await fetch(`${base}/api/scans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
  return { status: res.status, body: await res.json() };
}
async function pollScan(id, timeoutMs = 150000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    const { scan } = await (await fetch(`${base}/api/scans/${id}`)).json();
    last = scan;
    if (scan.status === 'complete' || scan.status === 'error' || scan.status === 'cancelled') return scan;
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Scan ${id} timed out; last status=${last?.status} stage=${last?.stage} error=${last?.error}`);
}
const createdIds = [];

before(async () => {
  port = await freePort();
  base = `http://127.0.0.1:${port}`;
  // Login disabled explicitly so the repo .env credentials do not apply here (auth is covered by auth.test.js).
  child = spawn(process.execPath, ['src/server.js'], { cwd: ROOT, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', KALI_TOOL_URL: '', WEBAEGIS_UI_USER: '', WEBAEGIS_UI_PASSWORD: '' }, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  await waitForHealth();
});
after(async () => {
  for (const id of createdIds) { try { await fetch(`${base}/api/scans/${id}`, { method: 'DELETE' }); } catch { } }
  try { child.kill(); } catch { }
});

test('e2e: health, config (KB + tools), validation guards, KB search', async () => {
  const health = await (await fetch(`${base}/api/health`)).json();
  assert.equal(health.ok, true);
  assert.equal(health.browser, browserFound ? path.basename(findBrowser()) : null);

  const cfg = await (await fetch(`${base}/api/config`)).json();
  assert.equal(cfg.roles.length, 9);
  assert.deepEqual(cfg.roles.map((r) => r.id).sort(), ['assessor', 'coordinator', 'developer', 'exploiter', 'judge', 'observer', 'reviewer', 'static-analyst', 'validator']);
  assert.ok(cfg.providers.some((p) => p.id === 'openai' && p.wire === 'openai'));
  assert.ok(cfg.providers.some((p) => p.id === 'anthropic' && p.wire === 'anthropic'));
  assert.equal(cfg.kb.available, true);
  assert.ok(cfg.kb.documents >= 100);
  assert.ok(Array.isArray(cfg.tools.catalog) && cfg.tools.catalog.length >= 8);
  assert.ok(cfg.tools.catalog.some((t) => t.id === 'nuclei' && t.risk === 'active'));
  assert.equal(cfg.defaults.deepScan, true);
  assert.equal(cfg.defaults.activeTools, true);

  const kb = await (await fetch(`${base}/api/kb/status`)).json();
  assert.equal(kb.available, true);
  assert.ok(kb.sources.howtohunt > 20 && kb.sources.hacktricks > 50 && kb.sources.webaegis >= 1);
  const search = await (await fetch(`${base}/api/kb/search?q=IDOR%20broken%20object%20level%20authorization&limit=3`)).json();
  assert.ok(Array.isArray(search.results) && search.results.length >= 1);
  assert.ok(search.results.some((r) => /idor/i.test(r.title) || /idor/i.test(r.path)));
  const badKb = await fetch(`${base}/api/kb/search`);
  assert.equal(badKb.status, 400);

  const chatA = await (await fetch(`${base}/api/workspace/chats`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: 'e2e chat A' }) })).json();
  const chatB = await (await fetch(`${base}/api/workspace/chats`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: 'e2e chat B' }) })).json();
  assert.ok(chatA.chat?.id && chatB.chat?.id && chatA.chat.id !== chatB.chat.id);
  const chatsList = await (await fetch(`${base}/api/workspace/chats`)).json();
  assert.ok(chatsList.chats.some((c) => c.id === chatA.chat.id) && chatsList.chats.some((c) => c.id === chatB.chat.id));
  const chatLoad = await (await fetch(`${base}/api/workspace/chat?chatId=${encodeURIComponent(chatA.chat.id)}`)).json();
  assert.equal(chatLoad.chatId, chatA.chat.id);
  assert.deepEqual(chatLoad.messages, []);
  for (const id of [chatA.chat.id, chatB.chat.id]) {
    const del = await fetch(`${base}/api/workspace/chats/${encodeURIComponent(id)}`, { method: 'DELETE' });
    assert.equal(del.status, 200);
  }

  const metrics = await (await fetch(`${base}/api/metrics`)).json();
  assert.equal(metrics.ok, true);
  assert.ok(typeof metrics.running === 'number' && typeof metrics.queued === 'number');
  const lessons = await (await fetch(`${base}/api/lessons`)).json();
  assert.ok(Array.isArray(lessons.lessons) && lessons.stats && typeof lessons.stats.total === 'number');
  const plugins = await (await fetch(`${base}/api/plugins`)).json();
  assert.equal(plugins.ok, true);
  assert.ok(Array.isArray(plugins.plugins));
  assert.ok(plugins.plugins.some((p) => p.id === 'example-jwt-inspect'));
  assert.ok(plugins.toolNames.includes('custom_jwt_inspect'));

  const tools = await (await fetch(`${base}/api/tools`)).json();
  assert.equal(tools.configured, false);
  assert.ok(Array.isArray(tools.catalog) && tools.catalog.length >= 8);

  const noAuth = await createScan({ target: `${base}/demo/`, mode: 'offline' });
  assert.equal(noAuth.status, 400);
  assert.match(noAuth.body.error, /Authorization confirmation is required/i);
  const badProto = await createScan({ target: 'ftp://example.com/', authorized: true, mode: 'offline' });
  assert.equal(badProto.status, 400);
  const badProvider = await createScan({ target: `${base}/demo/`, authorized: true, mode: 'swarm', provider: { wire: 'openai', baseUrl: '', model: '' } });
  assert.equal(badProvider.status, 400);
  assert.match(badProvider.body.error, /base URL|model/i);
  const badAuth = await createScan({ target: `${base}/demo/`, authorized: true, mode: 'offline', auth: { mode: 'api-json' } });
  assert.equal(badAuth.status, 400);
  assert.match(badAuth.body.error, /username and password|manual auth/i);
  const badAuthHalf = await createScan({ target: `${base}/demo/`, authorized: true, mode: 'offline', auth: { mode: 'api-json', username: 'analyst' } });
  assert.equal(badAuthHalf.status, 400);
  assert.match(badAuthHalf.body.error, /username and password/i);
  const missing = await fetch(`${base}/api/scans/does_not_exist`);
  assert.equal(missing.status, 404);
});

test('e2e: unauthenticated demo scan — browser PoC proofs confirm XSS/postMessage/redirect/pollution; unprovable statics become candidates', async () => {
  const { status, body } = await createScan({
    target: `${base}/demo/`, authorized: true, mode: 'offline',
    useBrowser: true, headless: true, sourceMaps: true, deepScan: false, maxPages: 4, maxDepth: 1, maxSteps: 3,
  });
  assert.equal(status, 201);
  const id = body.scan.id;
  createdIds.push(id);

  const controller = new AbortController();
  const streamRes = await fetch(`${base}/api/scans/${id}/stream`, { signal: controller.signal });
  assert.equal(streamRes.headers.get('content-type'), 'text/event-stream; charset=utf-8');
  const reader = streamRes.body.getReader();
  const decoder = new TextDecoder();
  let firstChunk = '';
  const dl = Date.now() + 8000;
  while (!firstChunk.includes('event: snapshot') && Date.now() < dl) {
    const { value, done } = await reader.read();
    if (done) break;
    firstChunk += decoder.decode(value, { stream: true });
  }
  assert.match(firstChunk, /event: snapshot/);
  controller.abort();
  try { await reader.cancel(); } catch { }

  const scan = await pollScan(id);
  assert.equal(scan.status, 'complete', `scan error: ${scan.error}`);
  assert.equal(scan.crawlerMode, browserFound ? 'browser' : 'static');
  assert.ok(scan.stats.findings >= (browserFound ? 5 : 0) && scan.stats.candidates >= 1, `valid=${scan.stats.findings} candidates=${scan.stats.candidates}`);
  assert.equal(scan.findings.length, scan.stats.findings);
  assert.equal(scan.candidates.length, scan.stats.candidates);
  assert.equal(scan.findings.length, Object.values(scan.stats.bySeverity).reduce((a, b) => a + b, 0));

  // Valid findings are ONLY confirmed + verified items (agent/probe/browser proof with impact).
  for (const f of scan.findings) {
    const st = f.validation?.state;
    assert.equal(st, 'confirmed', `valid finding ${f.id} has validation state ${st}`);
    assert.equal(f.verified, true);
    for (const key of ['id', 'title', 'category', 'severity', 'confidence', 'summary', 'poc', 'remediation', 'evidence', 'cvss', 'bounty', 'validation']) {
      assert.ok(f[key] !== undefined && f[key] !== null && f[key] !== '', `finding ${f.id} missing ${key}`);
    }
  }
  // Unproven static hypotheses are excluded from valid findings and listed as candidates.
  for (const c of scan.candidates) {
    assert.ok(['unproven', 'failed', 'failed'].includes(c.validation?.state) || c.validation?.state === 'unproven', `candidate ${c.id} state ${c.validation?.state}`);
    assert.equal(c.verified, false);
  }
  const validTypes = new Set(scan.findings.map((f) => f.type));
  const candTypes = new Set(scan.candidates.map((f) => f.type));
  assert.ok((scan.hardening || []).some((f) => f.type === 'missing-security-headers'), 'header hygiene is kept as hardening, not a valid finding');
  // Heuristic/static detections are candidates only — never valid findings without agent/proof confirmation.
  for (const t of ['aws-key', 'aws-secret', 'stripe-secret', 'github-token', 'sendgrid-key', 'google-api-key', 'hardcoded-jwt', 'source-map-exposed', 'vulnerable-dependency', 'firebase-config', 'graphql-introspection', 'cloud-storage-reference']) {
    assert.ok(candTypes.has(t), `expected candidate type '${t}'. Candidates: ${[...candTypes].sort().join(', ')}`);
    assert.ok(!validTypes.has(t), `heuristic type '${t}' must not be a valid finding without agent confirmation`);
  }

  if (scan.crawlerMode === 'browser') {
    assert.ok(candTypes.has('cors-misconfig'));
    assert.ok(candTypes.has('token-in-storage'));
    // Browser PoC proof stage confirmed the client-side flow hypotheses with executed markers.
    for (const t of ['dom-xss', 'dom-xss-eval', 'postmessage-no-origin', 'open-redirect', 'prototype-pollution']) {
      assert.ok(validTypes.has(t), `expected PoC-confirmed type '${t}'. Valid: ${[...validTypes].sort().join(', ')} | Candidates: ${[...candTypes].sort().join(', ')}`);
    }
    const xss = scan.findings.find((f) => f.type === 'dom-xss' && f.validation?.method === 'browser-poc-dom-xss');
    assert.ok(xss && xss.verified && xss.confidence === 'confirmed');
    assert.ok(/[?#]/.test(xss.validation.pocUrl || ''));
    assert.ok(xss.validation.payload && xss.validation.payload.includes('__webaegis_xss'));
    const pm = scan.findings.find((f) => f.type === 'postmessage-no-origin');
    assert.equal(pm.validation.method, 'browser-poc-postmessage');
    assert.ok(pm.validation.payload && pm.validation.payload.includes('__webaegis_pm'));
    const redir = scan.findings.find((f) => f.type === 'open-redirect');
    assert.equal(redir.validation.method, 'browser-poc-open-redirect');
    assert.match(redir.validation.canary || '', /^https:\/\/webaegis\.invalid/);
    const pp = scan.findings.find((f) => f.type === 'prototype-pollution');
    assert.equal(pp.validation.method, 'browser-poc-prototype-pollution');
    assert.ok(pp.validation.marker);
    assert.ok(scan.proofSummary && scan.proofSummary.confirmed >= 5, `proofSummary=${JSON.stringify(scan.proofSummary)}`);
    assert.ok(scan.findings.some((f) => f.type === 'dom-xss' && f.severity === 'high'), 'XSS escalates with token in storage');
    assert.ok(scan.candidates.some((f) => f.type === 'token-in-storage'), 'unverified token-in-storage remains a candidate');
  } else {
    // Static mode cannot execute browser proofs: XSS flows remain candidates, never valid.
    assert.ok(!validTypes.has('dom-xss'));
    assert.ok(candTypes.has('dom-xss'));
    assert.ok(scan.proofSummary && scan.proofSummary.skipped >= 4);
    assert.ok(scan.candidates.some((c) => c.type === 'dom-xss' && c.validation?.note?.includes('browser')));
  }

  // Secret masking + reports include candidates separately.
  for (const f of scan.candidates.filter((x) => x.category === 'secrets' && x.evidence.value)) {
    assert.ok(f.evidence.masked && f.evidence.masked.length >= 3 && !f.evidence.masked.includes(f.evidence.value), `secret candidate ${f.id}/${f.type} masked=${JSON.stringify(f.evidence.masked)}`);
    assert.ok(!String(f.evidence.snippet).includes(f.evidence.value));
  }
  const aws = [...scan.findings, ...scan.candidates].find((f) => f.type === 'aws-key');
  assert.ok(aws);
  const mdRes = await fetch(`${base}/api/scans/${id}/export?format=md`);
  assert.equal(mdRes.status, 200);
  const md = await mdRes.text();
  assert.match(md, /## Valid|## Findings/);
  assert.match(md, /## Candidates — unproven \(NOT valid findings\)/);
  assert.match(md, /## Methodology/);
  assert.ok(!md.includes(aws.evidence.value), 'report masks raw AWS key');
  assert.match(md, /Dynamic assessment plan|PoC proof|PoC proof gate/);
  const json = await (await fetch(`${base}/api/scans/${id}/export?format=json`)).json();
  assert.equal(json.findings.length, scan.findings.length);
  assert.equal(json.candidates.length, scan.candidates.length);
  assert.ok(json.candidates.every((c) => c.validation && ['unproven', 'failed'].includes(c.validation.state)));
  assert.ok(!JSON.stringify(json.config).includes('apiKey'));

  // Synthesis / agents / blackboard (offline heuristic pipeline)
  assert.ok(scan.synthesis && scan.synthesis.executiveSummary.length > 40);
  assert.equal(scan.synthesis.generatedBy, 'heuristic');
  assert.ok(scan.synthesis.chains.every((c) => (c.findingIds || []).every((fid) => scan.findings.some((f) => f.id === fid))), 'chains only reference valid findings');
  assert.equal(scan.agents.length, 5);
  assert.deepEqual(scan.agents.map((a) => a.id).sort(), ['assessor', 'coordinator', 'judge', 'observer', 'validator']);
  assert.ok(scan.agents.every((a) => a.mode === 'heuristic' && a.status === 'done'));
  assert.ok(scan.plan && scan.plan.source === 'heuristic' && scan.plan.steps.length === 3);
  assert.ok(scan.plan.steps.every((s) => s.status === 'done' && s.resultSummary));
  assert.ok(scan.blackboard.length > 0);
  assert.ok(scan.kbReferences.length > 0);

  // Triage a valid finding
  const target = scan.findings[0];
  const triRes = await fetch(`${base}/api/scans/${id}/findings/${encodeURIComponent(target.id)}/triage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ status: 'confirmed' }) });
  assert.equal(triRes.status, 200);
  const after1 = await (await fetch(`${base}/api/scans/${id}`)).json();
  assert.equal(after1.scan.findings.find((f) => f.id === target.id).status, 'confirmed');
  const badTriage = await fetch(`${base}/api/scans/${id}/findings/${encodeURIComponent(target.id)}/triage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ status: 'nonsense' }) });
  assert.equal(badTriage.status, 400);

  const list = await (await fetch(`${base}/api/scans`)).json();
  const summary = list.scans.find((s) => s.id === id);
  assert.ok(summary && summary.status === 'complete' && summary.stats.findings === scan.stats.findings && summary.stats.candidates === scan.stats.candidates);
});

test('e2e: static crawler path — no browser proofs, hypotheses stay candidates', async () => {
  const { status, body } = await createScan({ target: `${base}/demo/`, authorized: true, mode: 'offline', useBrowser: false, maxPages: 6, maxDepth: 2, deepScan: false });
  assert.equal(status, 201);
  const id = body.scan.id;
  createdIds.push(id);
  const scan = await pollScan(id, 60000);
  assert.equal(scan.status, 'complete', `scan error: ${scan.error}`);
  assert.equal(scan.crawlerMode, 'static');
  const validTypes = new Set(scan.findings.map((f) => f.type));
  const candTypes = new Set(scan.candidates.map((f) => f.type));
  assert.equal(scan.findings.length, 0, 'no proof/probe in static mode => no valid findings');
  assert.ok(candTypes.has('aws-key'), `missing aws-key candidate — scripts: ${scan.scripts.map((x) => x.url).join(' , ')}`);
  assert.ok(candTypes.has('source-map-exposed'));
  assert.ok(scan.candidates.some((c) => c.type === 'dom-xss'), 'DOM XSS candidate retained without browser proof');
  assert.ok(scan.candidates.some((c) => c.type === 'postmessage-no-origin'));
  assert.ok(!validTypes.has('dom-xss'), 'no DOM XSS is valid without PoC');
  assert.ok(!validTypes.has('postmessage-no-origin'));
  assert.ok(scan.stats.scripts >= 2);
  assert.equal(scan.authStatus.ok, false);
  const leadKinds = new Set(scan.leads.map((l) => l.kind));
  assert.ok(leadKinds.has('privileged-route'));
  assert.ok(leadKinds.has('login-form'));
});

test('e2e: authenticated crawl + read-only probes verify BOLA; valid vs candidates split; credentials/PII scrub', async () => {
  const { status, body } = await createScan({
    target: `${base}/demo/`, authorized: true, mode: 'offline',
    useBrowser: true, headless: true, sourceMaps: true, deepScan: false, maxPages: 8, maxDepth: 2, maxSteps: 3,
    auth: { mode: 'api-json', loginUrl: '/demo/api/login', username: 'analyst', password: 'analyst123', usernameField: 'username', passwordField: 'password', allowProbes: true },
  });
  assert.equal(status, 201);
  const id = body.scan.id;
  createdIds.push(id);
  const scan = await pollScan(id);
  assert.equal(scan.status, 'complete', `scan error: ${scan.error}`);
  assert.equal(scan.authStatus.ok, true);
  assert.equal(scan.authStatus.mode, 'api-json');
  assert.ok(scan.pages.some((p) => /\/demo\/account$/.test(new URL(p.url).pathname)), 'account page crawled');
  assert.ok(scan.scripts.some((s) => /\/demo\/account\.js$/.test(s.url)), 'account.js captured');
  assert.ok(scan.apiSamples.some((s) => /\/demo\/api\/account\/1042$/.test(s.url) && s.status === 200));
  assert.ok(!scan.pages[0].html, 'public API strips page HTML');
  assert.ok(scan.forms.some((f) => f.hasPassword));

  // verified BOLA via read-only probe
  const bola = scan.findings.find((f) => f.type === 'bola-idor');
  assert.ok(bola, `expected verified BOLA; valid=${[...new Set(scan.findings.map((f) => f.type))].join(',')} candidates=${[...new Set(scan.candidates.map((f) => f.type))].join(',')}`);
  assert.equal(bola.category, 'access-control');
  assert.equal(bola.severity, 'high');
  assert.equal(bola.confidence, 'confirmed');
  assert.equal(bola.verified, true);
  assert.equal(bola.validation.state, 'confirmed');
  assert.equal(bola.validation.method, 'read-only-probe');
  assert.ok(bola.evidence.endpoint.includes('/demo/api/account/1043'));
  assert.ok(bola.evidence.snippet.includes('Shared fields'));
  assert.equal(scan.probes.length, 1);
  assert.equal(scan.probes[0].status, 200);
  assert.ok(scan.probes[0].url.includes('1043'));
  assert.ok(scan.probes.every((p) => p.preview === undefined && p.bodyPreview === undefined));

  // excessive data exposure heuristic is a CANDIDATE until an agent verifies impact live
  const exposure = scan.candidates.find((f) => f.type === 'excessive-data-exposure');
  assert.ok(exposure);
  assert.equal(exposure.category, 'api');
  assert.equal(exposure.severity, 'medium');
  assert.equal(exposure.validation.state, 'unproven');
  assert.equal(exposure.verified, false);
  assert.match(exposure.title, /internalNotes|billingEmail/);
  assert.ok(!exposure.evidence.snippet.includes('VIP account'));

  // candidates remain separate: unproven statics are not valid findings
  assert.ok(scan.candidates.some((c) => c.type === 'graphql-introspection'));
  assert.ok(scan.candidates.some((c) => c.type === 'cloud-storage-reference'));
  assert.ok(scan.findings.every((f) => f.type !== 'graphql-introspection'));

  // leads & plan & agents
  const kinds = new Set(scan.leads.map((l) => l.kind));
  for (const k of ['price-tampering', 'mass-assignment', 'feature-gate-bypass', 'authz-client-gate', 'idor-candidate']) assert.ok(kinds.has(k), `expected lead kind ${k}; got ${[...kinds].join(', ')}`);
  assert.ok(scan.agents.length === 5 && scan.agents.every((a) => a.status === 'done'));
  assert.ok(scan.plan && scan.plan.steps.length === 3);

  // synthesis highlights verified bypass; summary mentions valid + candidates/leads
  assert.ok(scan.synthesis.chains.some((c) => /Verified authorization bypass/i.test(c.title)));
  assert.ok(scan.synthesis.chains.some((c) => /Impact leads/i.test(c.title)));
  assert.match(scan.synthesis.executiveSummary, /confirmed with impact/);
  assert.ok(scan.synthesis.chains.every((c) => (c.findingIds || []).every((fid) => scan.findings.some((f) => f.id === fid))));

  // credential / PII hygiene
  const publicJson = JSON.stringify(scan);
  for (const secret of ['analyst123', 'demo-session-token', 'grace@acme-demo.local', 'grace.billing@acme-demo.local', 'Grace Hopper']) assert.ok(!publicJson.includes(secret), `public scan leaked '${secret}'`);
  const findingAndLeadText = JSON.stringify({ findings: scan.findings, candidates: scan.candidates, leads: scan.leads, synthesis: scan.synthesis, blackboard: scan.blackboard, probes: scan.probes });
  assert.ok(!findingAndLeadText.includes('VIP account') && !findingAndLeadText.includes('Trial account'), 'response field values not copied into findings/leads');
  assert.equal(scan.config.auth.password, undefined);
  assert.equal(scan.config.auth.username, undefined);
  assert.equal(scan.config.auth.cookies, undefined);
  assert.equal(scan.config.auth.allowProbes, true);

  const md = await (await fetch(`${base}/api/scans/${id}/export?format=md`)).text();
  assert.match(md, /## Web & logic leads/);
  assert.match(md, /## Candidates — unproven/);
  assert.match(md, /BOLA\/IDOR/);
  assert.match(md, /behaviorally verified/);
  assert.match(md, /Read-only verification probes/);
  assert.match(md, /Dynamic assessment plan/);
  assert.match(md, /Knowledge base references used/);
  assert.ok(!md.includes('analyst123') && !md.includes('Grace Hopper') && !md.includes('grace@acme-demo.local') && !md.includes('VIP account') && !md.includes('demo-session-token'));

  const json = await (await fetch(`${base}/api/scans/${id}/export?format=json`)).json();
  assert.ok(json.leads.length > 0);
  assert.ok(json.candidates.length > 0);
  assert.equal(json.authStatus.ok, true);
  assert.ok(json.findings.some((f) => f.verified === true && f.type === 'bola-idor'));
  assert.ok(json.findings.every((f) => f.validation?.state === 'confirmed' && f.verified === true));
  assert.ok(!JSON.stringify(json).includes('analyst123'));
  assert.ok(json.apiSamples.every((s) => s.responsePreview === undefined && s.bodyPreview === undefined));
  assert.ok(json.probes.length >= 1 && json.probes.every((p) => p.bodyPreview === undefined && p.preview === undefined));
  assert.ok(json.plan && json.plan.steps.length === 3);
});

test('e2e: static login + browser-form login reach the protected surface (no probes → no auto-verified IDOR)', async () => {
  {
    const { status, body } = await createScan({
      target: `${base}/demo/`, authorized: true, mode: 'offline', useBrowser: false, maxPages: 8, maxDepth: 2, deepScan: false,
      auth: { mode: 'api-json', username: 'analyst', password: 'analyst123', allowProbes: false },
    });
    assert.equal(status, 201);
    createdIds.push(body.scan.id);
    const scan = await pollScan(body.scan.id, 60000);
    assert.equal(scan.status, 'complete', `scan error: ${scan.error}`);
    assert.equal(scan.crawlerMode, 'static');
    assert.equal(scan.authStatus.ok, true);
    assert.ok(scan.scripts.some((s) => /\/demo\/account\.js$/.test(s.url)));
    assert.ok(scan.leads.some((l) => l.kind === 'price-tampering'));
    assert.ok(!scan.findings.some((f) => f.type === 'bola-idor'));
    assert.ok(!scan.candidates.some((f) => f.type === 'bola-idor'), 'no probe attempted in static mode');
  }
  if (browserFound) {
    const { status, body } = await createScan({
      target: `${base}/demo/`, authorized: true, mode: 'offline', useBrowser: true, maxPages: 8, maxDepth: 2, deepScan: false,
      auth: { mode: 'browser-form', username: 'analyst', password: 'analyst123', allowProbes: false },
    });
    assert.equal(status, 201);
    createdIds.push(body.scan.id);
    const scan = await pollScan(body.scan.id);
    assert.equal(scan.status, 'complete', `scan error: ${scan.error}`);
    assert.equal(scan.authStatus.ok, true, `auth note: ${scan.authStatus.note}`);
    assert.ok(scan.pages.some((p) => /\/demo\/account$/.test(new URL(p.url).pathname)));
    assert.ok(scan.scripts.some((s) => /\/demo\/account\.js$/.test(s.url)));
    assert.ok(scan.apiSamples.some((s) => /\/demo\/api\/account\/1042$/.test(s.url)));
    assert.ok(!scan.findings.some((f) => f.type === 'bola-idor'));
    assert.ok(!scan.candidates.some((f) => f.type === 'bola-idor'));
    assert.ok(scan.leads.some((l) => l.kind === 'idor-candidate'));
    assert.ok(scan.storage.localStorage.some((it) => it.key === 'demo_token'));
  }
});

test('e2e: deep scan safe interactions reveal lazy script/API; non-deep scan does not', async () => {
  if (!browserFound) return;
  const deep = await createScan({ target: `${base}/demo/`, authorized: true, mode: 'offline', useBrowser: true, deepScan: true, maxInteractions: 8, maxPages: 3, maxDepth: 1, maxSteps: 2 });
  assert.equal(deep.status, 201);
  createdIds.push(deep.body.scan.id);
  const scan = await pollScan(deep.body.scan.id);
  assert.equal(scan.status, 'complete', `scan error: ${scan.error}`);
  assert.ok(scan.interactions.length >= 1, 'safe UI interactions executed');
  assert.ok(scan.interactions.some((it) => /show insights/i.test(it.text || '')), `interaction texts: ${scan.interactions.map((i) => i.text).join(' | ')}`);
  assert.ok(scan.interactions.some((it) => it.newScripts >= 1 || it.newApiCalls >= 1), 'interaction revealed lazy script/API');
  assert.ok(scan.scripts.some((s) => /\/demo\/deep\.js$/.test(s.url)), 'lazy deep.js captured after tab click');
  assert.ok(scan.apiSamples.some((s) => /\/demo\/api\/insights$/.test(s.url)), 'lazy /demo/api/insights call captured');

  const shallow = await createScan({ target: `${base}/demo/`, authorized: true, mode: 'offline', useBrowser: true, deepScan: false, maxPages: 2, maxDepth: 1, maxSteps: 2 });
  assert.equal(shallow.status, 201);
  createdIds.push(shallow.body.scan.id);
  const s2 = await pollScan(shallow.body.scan.id);
  assert.equal(s2.status, 'complete', `scan error: ${s2.error}`);
  assert.equal((s2.interactions || []).length, 0);
  assert.ok(!s2.scripts.some((s) => /\/demo\/deep\.js$/.test(s.url)), 'lazy chunk not loaded when deep scan is off');
});

test('e2e: agent browser session interacts with demo and refuses out-of-scope actions', async () => {
  if (!browserFound) return;
  const bs = new AgentBrowserSession({ target: `${base}/demo/`, headless: true, maxActions: 5, timeoutMs: 15000 });
  try {
    const home = await bs.open(`${base}/demo/`, 'test snapshot');
    assert.match(home, /URL: .*\/demo\//);
    assert.match(home, /Show insights/);
    const m = /- (jsr\d+) \| <button> Show insights/.exec(home);
    assert.ok(m, 'clickable ref for insights tab present');
    const after = await bs.click({ ref: m[1], reason: 'reveal lazy insights panel' });
    assert.match(after, /New network calls|Recent network/i);
    await new Promise((r) => setTimeout(r, 400));
    const net = await bs.network({ limit: 20 });
    assert.match(net, /\/demo\/api\/insights/);
    await assert.rejects(() => bs.open('https://evil.example/steal', 'cross origin'), /same-origin/i);
    assert.ok(bs.actions.length >= 3);
    assert.ok(bs.actions.some((a) => a.ok));
    assert.ok(bs.actions.some((a) => !a.ok), 'refused actions are audited');
    // Unrestricted in-scope browser interaction: JS evaluation and typing are available.
    const js = await bs.eval({ expression: 'document.title', reason: 'verify eval capability' });
    assert.match(js, /RESULT/);
    assert.match(js, /WebAegis|Demo|Home|Account/i);
    const snap = await bs.snapshot();
    const field = /- (jsr\d+) \| <input>/.exec(snap);
    if (field) {
      const typed = await bs.type({ ref: field[1], text: 'webaegis', reason: 'verify typing capability' });
      assert.match(typed, /Typed into/);
    }
  } finally {
    await bs.close();
  }
});
