import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { runAgentReconAnalysis } from '../src/swarm.js';
import { normalizeProvider } from '../src/providers.js';
import { analyzeGfUrls, filterGfLines, listGfCategories } from '../src/gf.js';
import { detectWappalyzer, classifyWaf } from '../src/wappalyzer.js';
import { buildTechProfile } from '../src/tech.js';
import { stealthHeaders, randomUserAgent, mergeHeaders, isBlockedResponse } from '../src/stealth.js';
import { analyzeWebLogic } from '../src/analyzers/logic.js';
import { createToolContext, TOOL_SCHEMAS, ALLOWED_TOOLS } from '../src/agent-tools.js';
// KB tools are always available to every working agent role.
for (const role of ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'developer', 'reviewer', 'static-analyst']) {
  if (!ALLOWED_TOOLS[role]?.includes('kb_search') || !ALLOWED_TOOLS[role]?.includes('kb_read')) throw new Error(`KB tools missing for role ${role}`);
}
if (!TOOL_SCHEMAS.some((t) => t.name === 'kb_read')) throw new Error('kb_read schema missing');
import { generateSafeHarbor, safeCopyPath, detectLanguage } from '../src/safeharbor.js';
import { cpeForTech, parseCveIds, parsePocLinks, requirementsFromTechProfile, runCveAnalysis } from '../src/cve.js';
import { extractApiKeySignals, getApiKeyPatterns } from '../src/api-signals.js';

const BASE_CRAWL = {
  origin: 'https://app.example.com', target: 'https://app.example.com/',
  network: [], sourceMaps: [], cookies: [], headers: { 'x-powered-by': 'Express' },
  storage: { localStorage: [], sessionStorage: [] },
  authStatus: { configured: false, ok: false, mode: 'none' },
};

test('GF-Patterns load and filter URLs/parameters by vulnerability and attack-surface categories', () => {
  const cats = listGfCategories();
  for (const cat of ['sqli', 'xss', 'ssrf', 'lfi', 'rce', 'redirect', 'idor', 'interestingparams']) assert.ok(cats.includes(cat), `missing GF category ${cat}`);
  const urls = [
    'https://app.example.com/product.php?id=1%27',
    'https://app.example.com/search?q=test&redirect=https://evil.test',
    'https://app.example.com/api/user/1234?next=/home',
    'https://app.example.com/static/app.js',
  ];
  const res = analyzeGfUrls(urls);
  assert.ok(res.totalUrls === 4);
  assert.ok(res.categories['sqli']?.count >= 1, 'sqli should match quote-id URL');
  assert.ok(res.categories['redirect']?.count >= 1, 'redirect should match redirect/next param');
  assert.ok(res.categories['idor']?.count >= 1, 'idor should match object-id URL');
  assert.ok(res.categories['interestingparams']?.count >= 1, 'interestingparams should match parameterized URLs');
  assert.ok(res.byUrl[urls[0]].includes('sqli'));

  const grouped = filterGfLines(['https://app.example.com/api/user?id=1 union select password from users', 'https://app.example.com/home'], 'sqli');
  assert.ok(grouped.sqli?.length === 1);
  assert.ok(grouped.xss === undefined);
  const all = filterGfLines(['https://app.example.com/search?next=//evil.test']);
  assert.ok(Object.keys(all).length >= 1);
});

test('web/logic analyzer annotates endpoints and emits GF-pattern leads', () => {
  const crawl = {
    ...BASE_CRAWL,
    pages: [{ url: 'https://app.example.com/search?q=test', finalUrl: 'https://app.example.com/search?q=test', html: '<html><body><a href="/product.php?id=7&redirect=/dashboard">p</a></body></html>' }],
    endpoints: [
      { method: 'GET', url: 'https://app.example.com/product.php?id=7&redirect=/dashboard', path: '/product.php', raw: '/product.php?id=7&redirect=/dashboard', kind: 'api', interesting: true, tags: ['parameterized'], sources: [] },
      { method: 'GET', url: 'https://app.example.com/api/users/1042', path: '/api/users/1042', raw: '/api/users/1042', kind: 'api', interesting: true, tags: ['numeric-id'], sources: [] },
    ],
    forms: [],
    apiSamples: [],
  };
  const { leads, appMap } = analyzeWebLogic(crawl);
  assert.ok(appMap.gfMatches && Object.keys(appMap.gfMatches).length >= 1, 'appMap should store GF matches');
  assert.ok(leads.some((l) => l.kind.startsWith('gf-')), 'GF matches should create leads');
  const gfLead = leads.find((l) => l.kind.startsWith('gf-'));
  assert.ok(gfLead.suggestedTest.length > 20);
  const annotated = crawl.endpoints.find((e) => /product\.php/.test(e.url));
  assert.ok(Array.isArray(annotated.gfCategories) && annotated.gfCategories.length >= 1);
});

test('Wappalyzer fingerprints plus WAF classification enrich the technology profile', () => {
  const wapp = detectWappalyzer({
    headers: { server: 'nginx/1.24.0', 'x-powered-by': 'PHP/8.1.2', 'cf-ray': 'abc123' },
    html: '<html><head><meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/themes/x/style.css"></head><body>Just a moment... cf-chl-</body></html>',
    scriptContent: 'var bootstrapVersion = "5.3.0";',
    scriptUrls: ['https://cdn.example.test/bootstrap@5.3.0/dist/js/bootstrap.min.js', 'https://cdn.example.test/jquery-3.7.1.min.js'],
    cookies: {},
    meta: { generator: ['WordPress 6.4.2'] },
  });
  const names = wapp.map((w) => `${w.name} ${w.version}`.trim()).join(' | ');
  assert.match(names, /Nginx 1\.24\.0/i);
  assert.match(names, /PHP 8\.1\.2/i);
  assert.match(names, /WordPress/i);
  assert.match(names, /Bootstrap 5\.3\.0/i);
  assert.ok(wapp.some((w) => w.name === 'Cloudflare'));
  const waf = classifyWaf(wapp, { headers: { 'cf-ray': 'abc123' }, html: 'Just a moment... cf-chl-', cookies: [] });
  assert.equal(waf.detected, true);
  assert.ok(waf.providers.includes('Cloudflare'));
  assert.equal(waf.challenge, true);

  const profile = buildTechProfile({
    target: 'https://wp.example.com/',
    headers: { server: 'nginx/1.24.0', 'x-powered-by': 'PHP/8.1.2', 'cf-ray': 'abc' },
    pages: [{ url: 'https://wp.example.com/', html: '<html><head><meta name="generator" content="WordPress 6.4.2"></head><body><a href="/wp-content/x">x</a> Just a moment... cf-chl-</body></html>' }],
    scripts: [], cookies: [], storage: {}, forms: [], endpoints: [], appMap: null, authStatus: null,
  });
  assert.ok(profile.technologies.some((t) => /WordPress/i.test(t.name)));
  assert.ok(profile.technologies.some((t) => /Cloudflare/i.test(t.name)));
  assert.ok(profile.waf?.detected && profile.waf.providers.includes('Cloudflare'));
  assert.equal(profile.waf.challenge, true);
  assert.ok(profile.wappalyzerMatches >= 2);
  assert.ok(profile.researchQueries.some((q) => /Cloudflare WAF bypass/i.test(q)));
});

test('stealth headers randomize realistic UA/header sets, merge overrides case-insensitively and detect blocks', () => {
  const uas = new Set();
  for (let i = 0; i < 30; i++) uas.add(randomUserAgent());
  assert.ok(uas.size > 1, 'user agents should vary');
  for (const ua of uas) assert.ok(!/WebAegis/i.test(ua), 'UA must not leak harness identity');

  const h = stealthHeaders({ accept: '*/*' });
  assert.ok(/^Mozilla\/5\.0/.test(h['user-agent']));
  assert.equal(h.accept, '*/*');
  assert.ok(h['accept-language'].includes('en'));
  const merged = mergeHeaders(h, { 'User-Agent': 'Custom/1.0', 'X-Test': 'yes' });
  assert.equal(merged['user-agent'], undefined);
  assert.equal(merged['User-Agent'], 'Custom/1.0');
  assert.equal(merged['X-Test'], 'yes');
  assert.ok(stealthHeaders({ userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36' })['sec-ch-ua']);

  assert.equal(isBlockedResponse({ status: 403, headers: { 'cf-ray': 'x' }, body: 'denied' }).blocked, true);
  assert.equal(isBlockedResponse({ status: 429, headers: {}, body: '' }).kind, 'rate-limit');
  assert.equal(isBlockedResponse({ status: 200, headers: {}, body: 'Welcome' }).blocked, false);
  assert.equal(isBlockedResponse({ status: 200, headers: {}, body: 'Just a moment... cf-chl-' }).kind, 'challenge');
});

test('safe harbor rewrite and CVE helpers protect destructive PoC operations and map versions to CPE/CVE', () => {
  assert.equal(detectLanguage('pocs/exploit.py', ''), 'python');
  assert.equal(detectLanguage('pocs/exploit.sh', ''), 'shell');
  assert.equal(safeCopyPath('pocs/exploit.py'), 'pocs/exploit.safe.py');
  const py = generateSafeHarbor('pocs/exploit.py', 'import os\nos.remove("/tmp/x")\nprint("probe")\n');
  assert.equal(py.language, 'python');
  assert.equal(py.strategy, 'runtime-monkeypatch-hook');
  assert.equal(py.supported, true);
  assert.ok(py.safeContent.includes('SAFE HARBOR MODE'));
  assert.ok(py.safeContent.includes('os.remove'));
  assert.ok(py.blockedPatterns.some((h) => /local delete/i.test(h.label)));
  const sh = generateSafeHarbor('pocs/run.sh', 'echo start\nrm -rf /tmp/data\ncurl -X DELETE http://target/api/delete\n');
  assert.equal(sh.language, 'shell');
  assert.equal(/^\s*rm\s+-rf/m.test(sh.safeContent), false);
  assert.ok(sh.safeContent.includes('[safe-harbor] blocked destructive line'));
  assert.ok(sh.safeContent.includes('blocked destructive line: curl -X DELETE'));
  assert.equal(cpeForTech({ name: 'Server: nginx/1.24.0', version: '1.24.0' }), 'cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*');
  assert.equal(cpeForTech({ name: 'jQuery', version: '3.5.1' }), 'cpe:2.3:a:jquery:jquery:3.5.1:*:*:*:*:*:*:*');
  assert.equal(cpeForTech({ name: 'Express', version: '' }), null);
  const ids = parseCveIds('\u001b[32mCVE-2021-41773\u001b[0m\nCVE-2021-42013\nCVE-2021-41773');
  assert.deepEqual(ids, ['CVE-2021-41773', 'CVE-2021-42013']);
  assert.ok(parsePocLinks('repo https://github.com/example/poc-cve\n').includes('https://github.com/example/poc-cve'));
  const reqs = requirementsFromTechProfile({ techProfile: { technologies: [{ name: 'nginx', version: '1.24.0' }, { name: 'PHP', version: '8.1.2' }] } });
  assert.equal(reqs.length, 2);
  assert.ok(reqs[0].cpe.startsWith('cpe:2.3:a:nginx:nginx:1.24.0'));
});

test('curated API-Key-regex extractor finds masked key signals without leaking raw values', () => {
  assert.ok(getApiKeyPatterns().length >= 15);
  const aws = 'AKIAZ7Q2XK4M9PLM3V6T';
  const slack = 'https://hooks.slack.com/services/T12345678/B12345678/abcdefghijklmnopqrstuvwx';
  const script = `const cfg = { aws: "${aws}" };\nconst hook = "${slack}";\n// no secret here`;
  const signals = extractApiKeySignals({ scripts: [{ url: 'app.js', content: script }] });
  const ids = signals.map((s) => s.patternId);
  assert.ok(ids.includes('aws-access-key-id'));
  assert.ok(ids.includes('slack-webhook'));
  const sig = signals.find((s) => s.patternId === 'aws-access-key-id');
  assert.equal(sig.source, 'app.js');
  assert.equal(sig.line, 1);
  assert.equal(sig.status, 'raw_signal_unverified');
  assert.ok(!JSON.stringify(signals).includes(aws), 'raw AWS key must be masked');
  assert.ok(sig.masked !== aws && sig.masked.length < aws.length);
  assert.ok(sig.hash && sig.hash.length === 12);
});

test('CVE analysis engine maps versions to CPE, queries CVE2PoC and produces cve-candidate leads', async () => {
  const runner = {
    async runBinary(binary, args) {
      assert.equal(binary, 'cve2poc');
      if (args[0] === '--cpe2cve') return { ok: true, output: 'CVE-2021-41773\nCVE-2021-42013\n', exitCode: 0, durationMs: 5 };
      return { ok: true, output: 'PoC https://github.com/example/CVE-2021-41773-poc\nCVE-2021-41773 path traversal description\n', exitCode: 0, durationMs: 5 };
    },
  };
  const scan = { id: 'scan_cve', techProfile: { technologies: [{ name: 'Server: Apache/2.4.49', version: '2.4.49' }, { name: 'jQuery', version: '3.4.1' }] }, leads: [] };
  const res = await runCveAnalysis(scan, { runner, log: () => {} });
  assert.equal(res.ran, true);
  assert.equal(scan.cveAnalysis.requirements.length, 2);
  assert.ok(scan.cveAnalysis.cves.some((c) => c.cve === 'CVE-2021-41773' && c.pocs.includes('https://github.com/example/CVE-2021-41773-poc')));
  assert.ok(res.leads.some((l) => l.kind === 'cve-candidate' && /CVE-2021-41773/.test(l.title) && /safe_harbor_prepare/.test(l.suggestedTest)));
  assert.ok(res.leads.every((l) => l.tags.includes('poc-workflow')));
});

test('CVE2PoC, workspace file tools and safe-harbor developer -> reviewer -> assessor workflow', async () => {
  const files = new Map();
  const sha = (s) => `sha-${s.length}`;
  const fs = {
    async list(path = '.') { return { path, entries: [...files.keys()].map((k) => ({ name: k.split('/').pop(), path: k, type: 'file', size: files.get(k).length, mtime: 0 })) }; },
    async read(path) { if (!files.has(path)) throw new Error('not_found'); const c = files.get(path); return { path, content: c, size: c.length, lines: c.split('\n').length, sha256: sha(c), binary: false, truncated: false, offset: 0, readBytes: c.length }; },
    async write(path, content) { files.set(path, String(content)); const c = String(content); return { path, bytes: c.length, size: c.length, sha256: sha(c) }; },
    async patch(path, find, replace) { if (!files.has(path)) throw new Error('not_found'); const c = files.get(path); if (!c.includes(find)) throw new Error('find_not_found'); const n = c.replaceAll(find, replace); files.set(path, n); return { path, replacements: 1, size: n.length, sha256: sha(n) }; },
    async delete(path) { files.delete(path); return { path, deleted: true }; },
    async mkdir(path) { return { path }; },
    async move(a, b) { files.set(b, files.get(a)); files.delete(a); return { from: a, to: b }; },
    async copy(a, b) { files.set(b, files.get(a)); return { from: a, to: b }; },
    async fetchUrl(url, path) { files.set(path, 'downloaded'); return { path, url, final_url: url, bytes: 10, content_type: 'text/plain', sha256: 'dl' }; },
    async gitClone(url, dest) { return { ok: true, path: dest, url, output: 'cloned' }; },
    async exec(path, opts = {}) { if (!files.has(path)) throw new Error('script_not_found'); return { ok: true, exitCode: 0, output: 'SAFE TEST OUTPUT marker', runner: opts.runner || 'python3', durationMs: 5 }; },
    async runBinary(binary, args) { return { ok: true, exitCode: 0, output: binary === 'cve2poc' && args[0] === '--cpe2cve' ? 'CVE-2021-41773\nCVE-2021-42013' : 'https://github.com/example/poc-cve\nDescription for CVE-2021-41773', durationMs: 10 }; },
  };
  const scan = {
    id: 'scan_poc', config: { target: 'https://app.example.com/', mode: 'solo' }, scripts: [], pages: [], endpoints: [], forms: [], apiSamples: [],
    findings: [], candidates: [], leads: [], blackboard: [], kbReferences: [], fileOps: [], pocs: [], pocReviews: [], pocTests: [], pocRequirements: [], cveIntel: [],
  };
  const devCtx = createToolContext(scan, { id: 'developer', name: 'Developer' }, null, () => {}, scan.blackboard, { kaliFs: fs, log: () => {} });
  const cveRes = await devCtx.run('cve_intel', { action: 'pocs', cve: 'CVE-2021-41773' });
  assert.match(cveRes, /CVE2PoC pocs CVE-2021-41773/);
  assert.ok(scan.cveIntel.length === 1);
  const reqRes = await devCtx.run('poc_requirements', { title: 'Apache path traversal CVE-2021-41773', cve: 'CVE-2021-41773', target: 'https://app.example.com/', requirements: 'Demonstrate traversal to read a harmless file; no deletion or edits.' });
  assert.match(reqRes, /requirements\.md/);
  await devCtx.run('file_create', { path: 'pocs/cve.py', content: 'import os\nos.remove("/tmp/x")\nprint("probe")\n' });
  const patchRes = await devCtx.run('file_patch', { path: 'pocs/cve.py', find: 'print("probe")', replace: 'print("probe-v2")' });
  assert.match(patchRes, /Patched/);
  const prepRes = await devCtx.run('safe_harbor_prepare', { path: 'pocs/cve.py' });
  assert.match(prepRes, /SAFE HARBOR PREPARED/);
  assert.ok(files.has('pocs/cve.safe.py'));
  const devTest = await devCtx.run('poc_test', { path: 'pocs/cve.py' });
  assert.match(devTest, /SAFE TEST OUTPUT marker/);
  const assCtx = createToolContext(scan, { id: 'assessor', name: 'Assessor' }, null, () => {}, scan.blackboard, { kaliFs: fs, log: () => {} });
  const blocked = await assCtx.run('poc_test', { path: 'pocs/cve.py' });
  assert.match(blocked, /Code Reviewer approval is required/);
  const revCtx = createToolContext(scan, { id: 'reviewer', name: 'Code Reviewer' }, null, () => {}, scan.blackboard, { kaliFs: fs, log: () => {} });
  const rev = await revCtx.run('poc_review', { path: 'pocs/cve.py', verdict: 'approved', vulnerability: 'CVE-2021-41773', match: 'Path traversal trigger matches advisory', requirements: 'Meets requirements', safe_harbor_ok: true });
  assert.match(rev, /REVIEW RECORDED \(approved\)/);
  assert.equal(scan.pocs[0].approved, true);
  const assRun = await assCtx.run('poc_test', { path: 'pocs/cve.py' });
  assert.match(assRun, /SAFE TEST OUTPUT marker/);
  assert.equal(scan.pocTests.length, 2);
  assert.ok(scan.fileOps.length >= 5);
});

test('candidate submission and CVE/API-key supervision tools keep quality gates and remove wrong CVE leads', async () => {
  const scan = {
    id: 'scan_sup', config: { target: 'https://app.example.com/' }, scripts: [], pages: [], endpoints: [], forms: [], apiSamples: [],
    findings: [], candidates: [], leads: [
      { id: 'lead_cve_1', kind: 'cve-candidate', title: 'CVE candidate: CVE-2020-11023 matched to jQuery 3.4.1', priority: 'high', description: 'x', evidence: { key: 'cve:CVE-2020-11023' }, tags: ['cve', 'CVE-2020-11023'] },
      { id: 'lead_cve_2', kind: 'cve-candidate', title: 'CVE candidate: CVE-1999-0001 matched to nginx 1.24.0', priority: 'medium', description: 'y', evidence: { key: 'cve:CVE-1999-0001' }, tags: ['cve'] },
    ],
    blackboard: [], kbReferences: [], cveAnalysis: { requirements: [], candidates: [], cves: [{ cve: 'CVE-2020-11023', product: 'jQuery', version: '3.4.1' }, { cve: 'CVE-1999-0001', product: 'nginx', version: '1.24.0' }] },
    apiKeySignals: [{ id: 'aks_1', provider: 'AWS', patternId: 'aws-access-key-id', severity: 'critical', source: 'app.js', line: 2, masked: 'AKIA…3V6T', snippet: 'x' }],
    cveReviews: [], fileOps: [],
  };
  const added = [];
  const ctx = createToolContext(scan, { id: 'static-analyst', name: 'Static Analyst' }, null, (f) => { scan.findings.push(f); added.push(f); return { finding: f, merged: false }; }, scan.blackboard, { log: () => {} });
  const bad = await ctx.run('verify_cve', { cve: 'CVE-1999-0001', verdict: 'incorrect', reason: 'nginx 1.24.0 is not in the affected version range for this historical CVE' });
  assert.match(bad, /"verdict":"incorrect"/);
  assert.equal(scan.leads.some((l) => l.id === 'lead_cve_2'), false, 'incorrect CVE lead removed');
  const good = await ctx.run('verify_cve', { cve: 'CVE-2020-11023', verdict: 'accurate', reason: 'jQuery 3.4.1 is below fixed 3.5.0 and CVE2PoC PoCs match the HTML-selector XSS', affected_range: '< 3.5.0' });
  assert.match(good, /"verdict":"accurate"/);
  assert.equal(scan.cveReviews.length, 2);
  assert.ok(scan.cveAnalysis.cves.find((c) => c.cve === 'CVE-2020-11023').verification.verdict === 'accurate');
  const sub = await ctx.run('submit_candidate', { title: 'API key exposed in client bundle', category: 'secrets', type: 'aws-key-literal', severity: 'critical', confidence: 'high', summary: 'AWS key-like literal embedded in app.js config.', suggestedTest: 'Verify key validity with read-only STS identity check in an isolated environment; confirm source context.', evidence: { file: 'app.js', line: 2, snippet: 'AKIA…3V6T', key: 'aws-access-key-id' }, tags: ['api-key-regex'] });
  assert.match(sub, /candidate_submitted/);
  assert.equal(scan.findings.length, 1);
  assert.equal(scan.findings[0].verified, false);
  assert.equal(scan.findings[0].validation.state, 'unproven');
  assert.ok(scan.findings[0].tags.includes('agent-candidate'));
  const list = await ctx.run('list_candidates', { state: 'unproven' });
  assert.match(list, /API key exposed in client bundle/);
  const sigs = await ctx.run('api_key_signals', {});
  assert.match(sigs, /API KEY REGEX SIGNALS/);
  assert.match(sigs, /AKIA…3V6T/);
});

test('agent-led dynamic recon and analysis phase runs Observer then Assessor and merges live discoveries', async () => {
  const calls = [];
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = JSON.parse(raw || '{}');
    const system = body.messages?.[0]?.content || '';
    const role = /You are Observer/.test(system) ? 'observer' : /You are Assessor/.test(system) ? 'assessor' : 'other';
    const toolMsgs = (body.messages || []).filter((m) => m.role === 'tool').length;
    calls.push({ role, toolMsgs, task: String((body.messages || []).find((m) => m.role === 'user')?.content || '').slice(0, 6000) });
    const usage = { prompt_tokens: 5, completion_tokens: 3, total_tokens: 8 };
    const send = (obj) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    if (role === 'observer' && toolMsgs === 0) {
      return send({ choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 'r1', type: 'function', function: { name: 'post_blackboard', arguments: JSON.stringify({ kind: 'lead', text: 'Dynamic recon found /api/secret?id=1 and registration flow' }) } }] } }], usage });
    }
    if (role === 'observer') return send({ choices: [{ message: { role: 'assistant', content: 'Recon summary: live routes and API parameters mapped.' } }], usage });
    if (role === 'assessor') return send({ choices: [{ message: { role: 'assistant', content: 'Analysis summary: reviewed recon evidence and prioritized BOLA test.' } }], usage });
    return send({ choices: [{ message: { role: 'assistant', content: 'ok' } }], usage });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/v1`;
  const scan = {
    id: 'scan_recon_phase', status: 'running',
    config: { target: 'http://target.test/', mode: 'solo', authorized: true, deepScan: true, useBrowser: true, maxSteps: 4, maxLlmCalls: 12 },
    pages: [], scripts: [], endpoints: [], apiSamples: [], forms: [], interactions: [], browserActions: [],
    toolRuns: [], shellRuns: [], requests: [], probes: [], research: [], kbReferences: [], leads: [], findings: [], candidates: [],
    headers: {}, cookies: [], storage: { localStorage: [], sessionStorage: [] }, appMap: null, sourceMaps: [],
    authStatus: { configured: false, ok: false, mode: 'none' }, warnings: [], blackboard: [], agents: [],
    usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 }, analysis: null, synthesis: null, plan: null,
  };
  const provider = normalizeProvider({ wire: 'openai', baseUrl: url, model: 'mock-recon', apiKey: 'k' });
  const browserSession = { networkLog: [{ seq: 1, sameOrigin: true, method: 'GET', url: 'http://target.test/api/secret?id=1', status: 200, contentType: 'application/json', requestBodyPreview: '', responsePreview: '{"id":1}', responseSize: 8 }] };
  const res = await runAgentReconAnalysis(scan, { mode: 'solo', provider, maxLlmCalls: 10, maxSteps: 3, browserSession, log: () => {}, emit: () => {} });
  await new Promise((r) => srv.close(r));
  assert.equal(res.ran, true);
  assert.match(scan.reconAnalysis.reconSummary, /Recon summary/i);
  assert.match(scan.reconAnalysis.analysisSummary, /Analysis summary/i);
  assert.equal(scan.reconAnalysis.llmCalls, calls.length);
  assert.equal(scan.usage.llmCalls, calls.length);
  assert.ok(calls.some((c) => c.role === 'observer' && /AGENT-LED DYNAMIC RECON PHASE/.test(c.task)));
  assert.ok(calls.some((c) => c.role === 'assessor' && /AGENT-LED ANALYSIS PHASE/.test(c.task)));
  assert.ok(scan.endpoints.some((e) => e.url.includes('/api/secret?id=1') && e.tags.includes('agent-recon')));
  assert.ok(scan.apiSamples.some((s) => s.url.includes('/api/secret?id=1') && s.source === 'agent-browser'));
  const obs = scan.agents.find((a) => a.id === 'observer');
  const ass = scan.agents.find((a) => a.id === 'assessor');
  assert.equal(obs.status, 'done');
  assert.equal(ass.status, 'done');
  const off = await runAgentReconAnalysis(scan, { mode: 'offline', provider: null, log: () => {} });
  assert.equal(off.ran, false);
});

test('gf_filter and tech_profile tools are exposed to agents and return structured results', async () => {
  assert.ok(TOOL_SCHEMAS.some((t) => t.name === 'gf_filter'));
  assert.ok(TOOL_SCHEMAS.some((t) => t.name === 'tech_profile'));
  for (const role of ['observer', 'assessor', 'validator']) {
    assert.ok(ALLOWED_TOOLS[role].includes('gf_filter'));
    assert.ok(ALLOWED_TOOLS[role].includes('tech_profile'));
  }
  assert.ok(ALLOWED_TOOLS.coordinator.includes('gf_filter'));
  assert.ok(ALLOWED_TOOLS.coordinator.includes('tech_profile'));

  const scan = {
    scripts: [], headers: {}, endpoints: [], forms: [], pages: [],
    scriptsList: [],
    techProfile: {
      target: 'wp.example.com', technologies: [{ name: 'WordPress', version: '6.4.2', category: 'cms', source: 'wappalyzer' }],
      waf: { detected: true, providers: ['Cloudflare'], challenge: false }, apiDocs: [], authHints: ['login form present'],
      registrationLikely: false, researchQueries: ['WordPress 6.4.2 known vulnerabilities CVE exploit'], wappalyzerMatches: 4,
    },
  };
  const ctx = createToolContext(scan, { id: 'observer' }, null, () => {}, null, {});
  const gf = await ctx.run('gf_filter', { input: 'https://app.example.com/api/user?id=1\nhttps://app.example.com/home' });
  assert.match(gf, /GF|sqli|idor|interestingparams/i);
  assert.match(gf, /untrusted_data/);
  const bad = await ctx.run('gf_filter', { input: 'x', category: 'not-a-cat' });
  assert.match(bad, /Unknown GF category/);
  const tech = await ctx.run('tech_profile', {});
  assert.match(tech, /WordPress 6\.4\.2/);
  assert.match(tech, /WAF\/CDN detected: Cloudflare/);
  assert.match(tech, /Research queries/);
});
