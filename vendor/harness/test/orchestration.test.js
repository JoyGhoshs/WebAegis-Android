import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { runSwarm } from '../src/swarm.js';
import { normalizeProvider } from '../src/providers.js';
import { createToolContext } from '../src/agent-tools.js';
import { ShellRunner } from '../src/shell.js';
import { ToolRunner } from '../src/tools.js';
import { createProbeClient, createRequestClient } from '../src/probe.js';
import { AgentBrowserSession } from '../src/agent-browser.js';

function baseScan(overrides = {}) {
  return {
    id: 'scan_orch', status: 'running',
    config: {
      target: 'http://target.example/', mode: 'swarm', authorized: true, deepScan: false, useBrowser: false,
      auth: { mode: 'none', allowProbes: false }, maxSteps: 2, maxLlmCalls: 30, activeTools: false, maxToolRuns: 2,
      scopeInclude: [], scopeExclude: [], probeLimit: 5, maxBrowserActions: 5, maxShellRuns: 10, maxRequests: 10,
      ...overrides.config,
    },
    scripts: [], pages: [], endpoints: [], forms: [], apiSamples: [], interactions: [], browserActions: [], toolRuns: [], shellRuns: [], research: [], requests: [], kbReferences: [],
    findings: [], candidates: [], leads: [], appMap: null, sourceMaps: [], storage: { localStorage: [], sessionStorage: [] }, cookies: [], headers: {},
    authStatus: { configured: false, ok: false, mode: 'none' }, warnings: [], blackboard: [], agents: [], capacityAdjustments: [],
    usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 }, synthesis: null, plan: null, judge: null, probes: [],
    ...overrides,
  };
}

function startMock(handler) {
  const calls = [];
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = JSON.parse(raw || '{}');
    const system = body.messages?.[0]?.content || '';
    const userText = (body.messages || []).filter((m) => m.role === 'user').map((m) => (typeof m.content === 'string' ? m.content : '')).join('\n');
    let role = 'unknown';
    if (/You are Coordinator/.test(system)) role = 'coordinator';
    else if (/You are Observer/.test(system)) role = 'observer';
    else if (/You are Assessor/.test(system)) role = 'assessor';
    else if (/You are Validator/.test(system)) role = 'validator';
    else if (/You are (the )?Judge/.test(system)) role = 'judge';
    const info = { role, body, userText, hasTools: Array.isArray(body.tools) && body.tools.length > 0, count: calls.filter((c) => c.role === role).length + 1 };
    calls.push(info);
    const send = (status, obj) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
    const usage = { prompt_tokens: 2, completion_tokens: 2, total_tokens: 4 };
    const text = (t) => send(200, { choices: [{ message: { role: 'assistant', content: t } }], usage });
    const toolCall = (id, name, args) => send(200, { choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id, type: 'function', function: { name, arguments: JSON.stringify(args) } }] } }], usage });
    Promise.resolve(handler({ role, info, userText, text, toolCall, calls })).catch((e) => send(500, { error: { message: String(e.message || e) } }));
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ srv, calls, url: `http://127.0.0.1:${srv.address().port}/v1`, close: () => new Promise((r) => srv.close(r)) })));
}

test('coordinator JSON repair finalizes without tools and keeps an LLM plan instead of heuristic fallback', async () => {
  const mock = await startMock(({ role, info, userText, text }) => {
    if (role === 'coordinator') {
      if (/REPLAN REQUEST/.test(userText)) return text(JSON.stringify({ done: true, reason: 'Plan completed.', add_steps: [] }));
      if (info.count === 1) return text('I will start by investigating the target, but this is prose without a JSON plan.');
      if (info.count === 2) return text('Still not valid JSON {broken');
      return text(JSON.stringify({ objective: 'Assess the target', methodology_notes: 'Repaired plan.', steps: [{ id: 's1', title: 'Assess evidence', agent: 'assessor', instructions: 'Review evidence and submit any proven findings.', kb_queries: [], priority: 'high' }] }));
    }
    if (role === 'assessor') return text('Reviewed captured evidence; no additional findings.');
    if (role === 'judge') return text(JSON.stringify({ executiveSummary: 'Judge summary after repaired Coordinator plan.', verdicts: [], rejectedCandidates: [], chains: [], priorities: [], coverageGaps: [], recommendations: [] }));
    return text('ok');
  });
  try {
    const scan = baseScan();
    await runSwarm(scan, { mode: 'swarm', provider: normalizeProvider({ wire: 'openai', baseUrl: mock.url, model: 'mock', apiKey: 'k' }), emit: () => {}, log: () => {}, maxSteps: 2, maxLlmCalls: 30 });
    assert.equal(scan.plan.source, 'llm');
    assert.equal(scan.plan.steps.length, 1);
    const coord = mock.calls.filter((c) => c.role === 'coordinator');
    assert.ok(coord.length >= 4, `expected initial + finalize + repair + replan, got ${coord.length}`);
    const noToolCalls = coord.filter((c) => !c.hasTools);
    assert.ok(noToolCalls.length >= 2, 'finalization and repair calls must be sent without tools');
    assert.match(String(noToolCalls[0].userText), /FINALIZATION|Repair/i);
    assert.match(String(noToolCalls[1].userText), /Repair/i);
    assert.match(scan.agents.find((a) => a.id === 'assessor').summary, /Reviewed captured evidence/);
  } finally { await mock.close(); }
});

test('shared proof ledger and Coordinator replan recover a proven-but-unsubmitted finding; wrap-up phase runs at step limit', async () => {
  const observed = { wrapReminder: false, replans: 0 };
  const mock = await startMock(({ role, info, userText, text, toolCall }) => {
    if (role === 'coordinator') {
      if (/REPLAN REQUEST/.test(userText)) {
        observed.replans++;
        if (observed.replans === 1) return text(JSON.stringify({ done: false, reason: 'Observer proved IDOR on /api/account/800000 but did not submit it.', add_steps: [{ title: 'Submit proven IDOR', agent: 'validator', instructions: 'Submit the proven IDOR on /api/account/800000 citing the shared proof ledger.', kb_queries: [], priority: 'high' }] }));
        return text(JSON.stringify({ done: true, reason: 'Validator submitted the proven IDOR; planned work is complete.', add_steps: [] }));
      }
      return text(JSON.stringify({ objective: 'Prove IDOR', methodology_notes: 'Plan.', steps: [{ title: 'Probe IDOR', agent: 'observer', instructions: 'Request /api/account/800000 and submit if another account is returned.', kb_queries: [], priority: 'high' }, { title: 'Assess', agent: 'assessor', instructions: 'Review evidence.', kb_queries: [], priority: 'medium' }] }));
    }
    if (role === 'observer') {
      if (/TOOL-STEP LIMIT REACHED/.test(userText)) {
        observed.wrapReminder = true;
        return text('Found that GET /api/account/800000 returned another account record, but I did not submit it.');
      }
      if (info.count === 1) return toolCall('o1', 'http_request', { method: 'GET', url: '/api/account/800000', reason: 'Check IDOR on account object' });
      return toolCall('o2', 'read_blackboard', { limit: 5 });
    }
    if (role === 'assessor') return text('Reviewed the plan and blackboard; nothing new to submit in this step.');
    if (role === 'validator') {
      if (info.count === 1) return toolCall('v1', 'submit_finding', { title: 'IDOR/BOLA: GET /api/account/800000 returns another account', category: 'access-control', severity: 'high', confidence: 'confirmed', verified: true, summary: 'Authenticated request returned account 800000 not in the session-owned account list.', impact: 'Cross-account data exposure.', evidence: { file: 'http://target.example/api/account/800000', endpoint: 'http://target.example/api/account/800000', snippet: 'HTTP 200 JSON accountId 800000 returned' }, poc: 'GET /api/account/800000 with the session token.', remediation: 'Enforce ownership checks.', priority: 'P1' });
      return text('Submitted the verified IDOR finding.');
    }
    if (role === 'judge') return text(JSON.stringify({ executiveSummary: 'Confirmed IDOR was submitted by the Validator using the Observer proof.', verdicts: [], rejectedCandidates: [], chains: [], priorities: ['Report the IDOR'], coverageGaps: [], recommendations: ['Enforce authZ'] }));
    return text('ok');
  });
  try {
    const scan = baseScan();
    const httpRequest = async (req) => {
      const url = new URL(req.url, 'http://target.example').href;
      if (/\/api\/account\/800000$/.test(url)) return { id: 'req_1', url, method: 'GET', status: 200, ok: true, contentType: 'application/json', length: 58, location: '', bodyPreview: '{"accountId":"800000","balance":"-$1"}', at: new Date().toISOString(), reason: req.reason };
      return { id: 'req_2', url, method: 'GET', status: 404, ok: false, contentType: 'application/json', length: 15, location: '', bodyPreview: '{"error":"no"}', at: new Date().toISOString(), reason: req.reason };
    };
    await runSwarm(scan, { mode: 'swarm', provider: normalizeProvider({ wire: 'openai', baseUrl: mock.url, model: 'mock', apiKey: 'k' }), httpRequest, emit: () => {}, log: () => {}, maxSteps: 2, maxLlmCalls: 40 });
    assert.equal(observed.wrapReminder, true, 'Observer received wrap-up reminder at step limit');
    const valid = scan.findings.filter((f) => f.title.includes('IDOR/BOLA'));
    assert.equal(valid.length, 1);
    assert.equal(valid[0].validation.state, 'confirmed');
    assert.equal(valid[0].validation.method, 'agent-http_request');
    assert.equal(valid[0].source, 'agent:validator');
    assert.ok(scan.plan.steps.some((s) => s.agent === 'validator' && /Submit proven IDOR/.test(s.title)));
    assert.equal(scan.plan.rounds.length, 3);
    assert.equal(scan.plan.rounds[1].added, 1);
    assert.equal(scan.plan.rounds[2].done, true);
    assert.equal(scan.plan.rounds[2].added, 0);
    assert.ok(scan.agents.find((a) => a.id === 'validator').activity.some((ev) => ev.type === 'finding' && ev.name === 'submit_finding'));
    const coord = mock.calls.filter((c) => c.role === 'coordinator');
    assert.equal(coord.length, 3, 'initial plan + two replan rounds');
    assert.equal(observed.replans, 2);
  } finally { await mock.close(); }
});

test('request_more_capacity increases runtime budgets and is restricted to the Coordinator', async () => {
  const scan = { findings: [], capacityAdjustments: [], config: { target: 'http://target.example/' }, scripts: [], kbReferences: [] };
  const budget = { used: 3, max: 10 };
  const role = { id: 'coordinator', name: 'Coordinator', color: '#7c5cff' };
  const ctx = createToolContext(scan, role, () => {}, (f) => ({ finding: f, merged: false }), [], {
    allocateCapacity: (req) => ({ tool_runs: { added: req.tool_runs, remaining: 10, limit: 12 }, browser_actions: { added: req.browser_actions, remaining: 20, limit: 30 } }),
    swarmBudget: budget,
  });
  const res = JSON.parse(await ctx.run('request_more_capacity', { tool_runs: 2, browser_actions: 5, llm_calls: 4, reason: 'More proof work needed' }));
  assert.equal(res.status, 'extended');
  assert.equal(res.applied.tool_runs.added, 2);
  assert.equal(res.applied.llm_calls.added, 4);
  assert.equal(budget.max, 14);
  assert.equal(scan.capacityAdjustments.length, 1);
  const bad = JSON.parse(await ctx.run('request_more_capacity', { reason: 'nothing' }));
  assert.match(bad.error, /positive increment/i);
  const workerCtx = createToolContext(scan, { id: 'assessor', name: 'Assessor', color: '#f472b6' }, () => {}, () => ({ merged: false }), [], { allocateCapacity: () => ({}) });
  const denied = JSON.parse(await workerCtx.run('request_more_capacity', { tool_runs: 1, reason: 'x' }));
  assert.match(denied.error, /Only the Coordinator/i);

  const sh = new ShellRunner({ maxRuns: 2 });
  assert.equal(sh.extendRuns(3), 5);
  const tr = new ToolRunner({ target: 'http://target.example/', maxToolRuns: 2 });
  assert.equal(tr.extendRuns(3), 5);
  const reqClient = createRequestClient({ target: 'http://target.example/', maxRequests: 2 });
  assert.equal(reqClient.extend(3), 5);
  assert.equal(reqClient.remaining(), 5);
  const probe = createProbeClient({ target: 'http://target.example/', allow: true, authenticated: true, maxProbes: 2 });
  assert.equal(probe.extend(3), 5);
  const browser = new AgentBrowserSession({ target: 'http://target.example/', maxActions: 2 });
  assert.equal(browser.extendActions(3), 5);
});
