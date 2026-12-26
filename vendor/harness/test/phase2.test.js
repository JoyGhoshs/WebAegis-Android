import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { ensureExplorationGraph } from '../src/graph.js';
import { createToolContext } from '../src/agent-tools.js';
import { AgentBrowserSession } from '../src/agent-browser.js';
import { selectProofMatch } from '../src/proof-gate.js';
import { makeAddFinding } from '../src/swarm.js';
import { findBrowser } from '../src/crawl.js';

test('persistent exploration graph builds nodes/edges and serves exploration_graph tool', async () => {
  const scan = {
    id: 'graph_scan', config: { target: 'https://target.test/' },
    findings: [{ id: 'f1', title: 'SSRF proof', severity: 'high', category: 'injection', type: 'agent-assessor', validation: { state: 'confirmed' }, evidence: { endpoint: 'https://target.test/api/fetch' } }],
    candidates: [], leads: [{ id: 'l1', kind: 'nuclei-finding', title: 'Nuclei match', evidence: { endpoint: 'https://target.test/.env' } }],
    endpoints: [{ method: 'GET', url: 'https://target.test/api/fetch', host: 'target.test', tags: ['interesting'] }],
    ssrfTests: [{ id: 's1', endpoint: 'https://target.test/api/fetch', method: 'GET', result: 'confirmed', payload_host: 'x.oast.pro', interaction: { fullId: 'x.oast.pro', protocol: 'http', remoteAddress: '203.0.113.1' } }],
    toolRuns: [{ id: 'tr1', tool: 'ffuf', target: 'https://target.test/', ok: true }],
  };
  const g = ensureExplorationGraph(scan, true);
  assert.equal(g.version, 2);
  assert.ok(g.stats.nodes > 4 && g.stats.edges > 3);
  assert.ok(g.nodes.some((n) => n.type === 'finding' && n.label === 'SSRF proof'));
  assert.ok(g.edges.some((e) => e.type === 'confirmed_by'));
  const ctx = createToolContext(scan, { id: 'coordinator', name: 'Coordinator' }, () => {}, () => ({ merged: false }), [], { log: () => {} });
  const out = await ctx.run('exploration_graph', { type: 'endpoint' });
  assert.match(out, /endpoint/);
  assert.match(out, /api\/fetch/);
});

test('invalidate_candidate removes candidate permanently and exploit_playbook provides ladders', async () => {
  const scan = {
    id: 'inv_scan', config: { target: 'https://target.test/' },
    findings: [
      { id: 'cand1', title: 'Potential SQL injection in id parameter', category: 'injection', type: 'heuristic-sqli', severity: 'high', summary: 'SQLi signal', validation: { state: 'unproven' }, evidence: { file: 'https://target.test/api/item?id=1', line: 0 }, tags: [] },
    ],
    candidates: [], invalidatedCandidates: [],
  };
  const ctx = createToolContext(scan, { id: 'exploiter', name: 'Exploiter' }, () => {}, () => ({ merged: false }), [], { log: () => {} });
  const r = await ctx.run('invalidate_candidate', { id: 'cand1', reason: 'Parameterized query confirmed; boolean probes identical for true/false.' });
  const res = JSON.parse(r);
  assert.equal(res.status, 'invalidated');
  assert.equal(scan.findings.length, 0);
  assert.equal(scan.candidates.length, 0);
  assert.equal(scan.invalidatedCandidates.length, 1);
  assert.match(scan.invalidatedCandidates[0].reason, /Parameterized/);
  const pb = await ctx.run('exploit_playbook', { class: 'sql-injection' });
  assert.match(pb, /boolean pair/i);
  assert.match(pb, /sqlmap/i);
  const rce = await ctx.run('exploit_playbook', { class: 'rce' });
  assert.match(rce, /harmless marker/i);
  const cve = await ctx.run('exploit_playbook', { class: 'cve' });
  assert.match(cve, /safe_harbor_prepare/);
  assert.match(cve, /poc_review/);
});

test('proof gate binds exact cited endpoint/method and root-cause dedupe merges duplicate findings', () => {
  const scan = {
    requests: [
      { id: 'r1', method: 'POST', url: 'https://target.test/rest/user/login', status: 200, at: '2026-01-01T00:00:02Z' },
      { id: 'r2', method: 'POST', url: 'https://target.test/api/Users', status: 201, at: '2026-01-01T00:00:01Z' },
      { id: 'r3', method: 'GET', url: 'https://target.test/api/Users', status: 401, at: '2026-01-01T00:00:00Z' },
    ],
  };
  const agentEvidence = [
    { source: 'http_request', method: 'POST', path: '/rest/user/login', url: 'https://target.test/rest/user/login', status: 200 },
    { source: 'http_request', method: 'POST', path: '/api/Users', url: 'https://target.test/api/Users', status: 201 },
  ];
  const bind = selectProofMatch({ scan, agentEvidence, evidence: { endpoint: '/api/Users' }, requestEvidence: { method: 'POST' } });
  assert.equal(bind.matched.method, 'POST');
  assert.equal(bind.matched.path, '/api/Users');
  assert.equal(bind.matched.status, 201);
  const wrongMethod = selectProofMatch({ scan, agentEvidence, evidence: { endpoint: '/api/Users' }, requestEvidence: { method: 'DELETE' } });
  assert.equal(wrongMethod.matched, null);
  const wrongPath = selectProofMatch({ scan, agentEvidence, evidence: { endpoint: '/api/Other' }, requestEvidence: { method: 'POST' } });
  assert.equal(wrongPath.matched, null);

  const findingScan = { findings: [] };
  const add = makeAddFinding(findingScan, () => {});
  const base = { category: 'access-control', severity: 'critical', verified: true, validation: { state: 'confirmed' }, evidence: { endpoint: '/api/Users', file: '/api/Users' } };
  add({ ...base, id: 'f1', title: 'Mass Assignment at Registration role admin', type: 'agent-assessor', summary: 'role admin accepted' });
  add({ ...base, id: 'f2', title: 'Mass Assignment Privilege Escalation self registration', type: 'agent-validator', summary: 'privilege escalation via role admin' });
  assert.equal(findingScan.findings.length, 1, 'same endpoint + root cause should merge into one finding');
});

test('two-account browser contexts isolate cookies and default session', async () => {
  if (!findBrowser()) return;
  const srv = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<title>test</title><h1>ok</h1>'); });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  const bs = new AgentBrowserSession({ target: `http://127.0.0.1:${port}/`, maxActions: 10 });
  try {
    await bs.defineAccount({ label: 'accountA', cookies: 'sid=AAA', role: 'user-a' });
    await bs.defineAccount({ label: 'accountB', cookies: 'sid=BBB', role: 'user-b' });
    let info = await bs.useAccount('accountA');
    assert.equal(info.activeAccount, 'accountA');
    let sess = await bs.requestSessionForAccount('accountA');
    assert.match(sess.cookie, /sid=AAA/);
    await bs.useAccount('accountB');
    sess = await bs.requestSessionForAccount('accountB');
    assert.match(sess.cookie, /sid=BBB/);
    await bs.useAccount('default');
    sess = await bs.requestSessionForAccount('default');
    assert.ok(!/sid=AAA|sid=BBB/.test(sess.cookie));
    info = bs.accountList();
    assert.ok(info.accounts.some((a) => a.name === 'accountA' && a.contextOpen));
    assert.ok(info.accounts.some((a) => a.name === 'accountB' && a.contextOpen));
  } finally {
    await bs.close();
    await new Promise((resolve) => srv.close(resolve));
  }
});
