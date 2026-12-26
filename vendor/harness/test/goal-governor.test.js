import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { normalizeGoalSpec, createGoalState, formatGoalForPrompt, captureGoalText, recordGoalAttempt, recordGoalBlocker, evaluateGoal, goalSolved, formatGoalForPrompt as goalPrompt } from '../src/goal.js';
import { runSwarm } from '../src/swarm.js';
import { normalizeProvider, chat, providerGateSnapshot, resetProviderGate } from '../src/providers.js';
import { createRequestGovernor, GovernorLimitError, classifyBlock } from '../src/http-governor.js';
import { createRequestClient } from '../src/probe.js';
import { createToolContext } from '../src/agent-tools.js';

function goalScan(goal) {
  return {
    id: 'scan_goal', config: { target: 'https://app.example.com/', mode: 'swarm', authorized: true, goal, swarmConcurrency: 1 },
    scripts: [], pages: [], endpoints: [], forms: [], apiSamples: [], leads: [], blackboard: [], kbReferences: [], interactions: [], browserActions: [], toolRuns: [], requests: [], probes: [],
    findings: [], candidates: [], plan: null, agents: [], usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 }, synthesis: null, logs: [], events: [], skillUsage: [],
    authStatus: { configured: false, ok: false }, storage: { localStorage: [], sessionStorage: [] }, cookies: [], headers: {}, sourceMaps: [], warnings: [],
  };
}

function jsonServer(handler) {
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = raw ? JSON.parse(raw) : {};
    await handler(req, res, body, raw);
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    server, url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)),
  })));
}

test('goal contract tracks criteria, attempts, blockers and flag proof', () => {
  const spec = normalizeGoalSpec({ statement: 'Retrieve the flag via SSTI', type: 'flag', winCondition: 'flag', target: 'https://app.example.com/' });
  assert.equal(spec.type, 'flag');
  assert.equal(spec.successCriteria.length, 2);
  const scan = goalScan(spec);
  const g = createGoalState(scan, scan.config);
  assert.equal(g.status, 'active');
  assert.match(formatGoalForPrompt(scan), /GOAL CONTRACT/);
  assert.match(formatGoalForPrompt(scan), /Retrieve the flag via SSTI/);
  recordGoalAttempt(scan, { agent: 'exploiter', criterionId: 'g1', route: '/search', method: 'GET', status: 403, outcome: 'waf block', blocked: true, blockType: 'waf' });
  recordGoalBlocker(scan, { type: 'waf', route: '/search', evidence: 'HTTP 403 challenge', guidance: 'slow down and rotate headers' });
  assert.equal(scan.goal.attempts.length, 1);
  assert.equal(scan.goal.blockers[0].count, 1);
  assert.match(formatGoalForPrompt(scan), /KNOWN BLOCKERS/);
  const proof = captureGoalText(scan, 'Search result: FLAG{goal_proof_1234}', 'http_request:GET', 'exploiter');
  assert.ok(proof?.id);
  assert.equal(goalSolved(scan), true);
  assert.equal(scan.goal.status, 'solved');
  assert.ok(scan.goal.criteria.every((c) => c.status === 'proven'));
  assert.match(goalPrompt(scan), /FLAG\{goal_proof_1234\}/);
});

test('goal-mode swarm enforces goal-linked Exploiter work and stops when the goal is proven', async () => {
  const calls = [];
  const mock = await jsonServer((req, res, body) => {
    const system = body.messages?.[0]?.content || '';
    const toolMsgs = (body.messages || []).filter((m) => m.role === 'tool');
    calls.push({ system, body });
    const send = (message) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message, finish_reason: message.tool_calls ? 'tool_calls' : 'stop' }], usage: { prompt_tokens: 4, completion_tokens: 2, total_tokens: 6 } }));
    };
    if (/You are Coordinator/.test(system)) {
      return send({ role: 'assistant', content: JSON.stringify({ objective: 'Solve the goal', steps: [{ id: 's1', title: 'Assess target', agent: 'assessor', goal_criterion: 'g1', instructions: 'Assess the target and prepare exploitation.' }] }) });
    }
    if (/You are Assessor/.test(system)) return send({ role: 'assistant', content: 'Assessed; exploitation still required.' });
    if (/You are Exploiter/.test(system)) {
      if (toolMsgs.length === 0) return send({ role: 'assistant', content: null, tool_calls: [{ id: 't1', type: 'function', function: { name: 'http_request', arguments: JSON.stringify({ url: 'https://app.example.com/search?q={{7*7}}', reason: 'Confirm SSTI and retrieve goal flag' }) } }] });
      return send({ role: 'assistant', content: 'Exploit confirmed: response contains FLAG{swarm_goal_5678}.' });
    }
    if (/You are (the )?Judge/.test(system)) return send({ role: 'assistant', content: JSON.stringify({ executiveSummary: 'Goal solved with SSTI flag proof.', verdicts: [], rejectedCandidates: [], chains: [], priorities: [], coverageGaps: [], recommendations: [] }) });
    return send({ role: 'assistant', content: 'ok' });
  });
  try {
    const provider = normalizeProvider({ wire: 'openai', baseUrl: `${mock.url}/v1`, model: 'mock', apiKey: 'k' });
    const scan = goalScan({ id: 'goal-test', statement: 'Exploit SSTI and retrieve the flag', type: 'flag', winCondition: 'flag', tags: ['ssti'], constraints: { maxAttemptsPerRoute: 12 } });
    const httpRequest = async (req) => ({ id: 'req_1', method: req.method, url: req.url, status: 200, contentType: 'text/html', length: 42, location: '', bodyPreview: 'SSTI result 49 and FLAG{swarm_goal_5678}', reason: req.reason, at: new Date().toISOString() });
    const result = await runSwarm(scan, { mode: 'swarm', provider, swarmConcurrency: 1, maxSteps: 4, maxLlmCalls: 24, emit: () => {}, log: () => {}, httpRequest });
    assert.equal(result.mode, 'swarm');
    assert.ok(calls[0].body.messages.some((m) => String(m.content || '').includes('GOAL CONTRACT')), 'Coordinator prompt must include the goal contract');
    assert.ok(scan.plan.steps.some((s) => s.agent === 'exploiter'), 'goal mode must add an Exploiter step when the plan omits one');
    assert.ok(scan.plan.steps.some((s) => s.goalCriterion === 'g1' || s.agent === 'exploiter'));
    assert.equal(scan.goal.status, 'solved');
    assert.equal(goalSolved(scan), true);
    assert.ok(scan.goal.proofArtifacts.length >= 1);
    assert.equal(scan.synthesis.goal.solved, true);
    assert.ok(scan.agents.some((a) => a.id === 'exploiter'));
    assert.equal(calls.filter((c) => /You are Coordinator/.test(c.system)).length, 1, 'goal solved should stop further Coordinator replans');
  } finally {
    await mock.close();
  }
});

test('goal mode overrides a premature Coordinator done and adds exploitation steps while the goal is unresolved', async () => {
  const mock = await jsonServer((req, res, body) => {
    const system = body.messages?.[0]?.content || '';
    const send = (content) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content }, finish_reason: 'stop' }], usage: { prompt_tokens: 4, completion_tokens: 2, total_tokens: 6 } }));
    };
    if (/You are Coordinator/.test(system)) {
      const user = (body.messages || []).filter((m) => m.role === 'user').map((m) => String(m.content || '')).join('\n');
      if (/REPLAN REQUEST/.test(user)) return send(JSON.stringify({ done: true, reason: 'Coordinator prematurely thinks work is done', add_steps: [] }));
      return send(JSON.stringify({ objective: 'Unresolved goal test', steps: [{ id: 's1', title: 'Assess target', agent: 'assessor', goal_criterion: 'g1', instructions: 'Assess only.' }] }));
    }
    if (/You are Assessor/.test(system)) return send('Assessed; no proof yet.');
    if (/You are Exploiter/.test(system)) return send('Tried a payload; no flag yet.');
    if (/You are (the )?Judge/.test(system)) return send(JSON.stringify({ executiveSummary: 'Goal remains unresolved.', verdicts: [], rejectedCandidates: [], chains: [], priorities: ['Continue exploitation'], coverageGaps: ['Flag not retrieved'], recommendations: ['Try a new exploit strategy'] }));
    return send('ok');
  });
  try {
    const provider = normalizeProvider({ wire: 'openai', baseUrl: `${mock.url}/v1`, model: 'mock', apiKey: 'k' });
    const scan = goalScan({ id: 'goal-unsolved', statement: 'Exploit SSTI and retrieve the flag', type: 'flag', winCondition: 'flag', tags: ['ssti'] });
    await runSwarm(scan, { mode: 'swarm', provider, swarmConcurrency: 2, maxSteps: 3, maxLlmCalls: 50, emit: () => {}, log: () => {} });
    assert.ok(scan.plan.rounds.some((r) => /Goal unresolved/.test(String(r.reason || ''))), 'Coordinator done must be overridden while goal is unresolved');
    assert.ok(!scan.plan.rounds.some((r) => r.source === 'llm' && r.done === true), 'premature done=true must not be accepted while the goal is unresolved');
    assert.ok(scan.plan.steps.filter((s) => s.agent === 'exploiter').length >= 2, 'continuation exploitation steps must be added');
    assert.equal(scan.goal.status, 'unsolved');
    assert.equal(goalSolved(scan), false);
    assert.equal(scan.synthesis.goal.solved, false);
  } finally {
    await mock.close();
  }
});

test('request governor dedupes safe reads, caps per-route attempts and classifies 403/WAF blocks', async () => {
  let okHits = 0;
  let blockHits = 0;
  const mock = await jsonServer((req, res) => {
    if (req.url.startsWith('/block')) {
      blockHits++;
      res.writeHead(403, { 'content-type': 'text/html', 'cf-ray': 'abc' });
      return res.end('<html>cloudflare challenge - request blocked</html>');
    }
    okHits++;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  try {
    const governor = createRequestGovernor({ maxPerRoute: 2, windowMs: 60000, minIntervalMs: 5, dedupeTtlMs: 5000, blockCooldownMs: [30], hostConcurrency: 2 });
    const client = createRequestClient({ target: mock.url, origin: mock.url, maxRequests: 20, timeoutMs: 2000, governor });
    const first = await client.request({ method: 'GET', url: `${mock.url}/ok`, reason: 'first read' });
    const second = await client.request({ method: 'GET', url: `${mock.url}/ok`, reason: 'repeat read' });
    assert.equal(first.status, 200);
    assert.equal(second.deduped, true);
    assert.equal(okHits, 1, 'identical safe GET must be deduped');
    await client.request({ url: `${mock.url}/cap?x=1`, reason: 'cap 1' });
    await client.request({ url: `${mock.url}/cap?x=2`, reason: 'cap 2' });
    await assert.rejects(() => client.request({ url: `${mock.url}/cap?x=3`, reason: 'cap 3' }), (e) => e instanceof GovernorLimitError && e.code === 'GOVERNOR_LIMIT' && /Rate guard/.test(e.message));
    const blocked = await client.request({ url: `${mock.url}/block`, reason: 'blocked test' });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.governor?.blocked, true);
    assert.equal(blocked.governor?.blockType, 'waf');
    assert.ok(blocked.governor?.cooldownMs >= 30);
    assert.equal(blockHits, 1);
    const snap = governor.snapshot();
    assert.equal(snap.counters.deduped, 1);
    assert.ok(snap.routes.some((r) => r.route.includes('/block') && r.lastBlockType === 'waf'));
    assert.equal(classifyBlock(429, {}, ''), 'rate_limited');
    assert.equal(classifyBlock(403, {}, 'permission denied for role'), 'forbidden');
  } finally {
    await mock.close();
  }
});

test('Exploiter/goal tools record attempts and proof artifacts', async () => {
  const scan = goalScan({ statement: 'Find flag', type: 'flag', winCondition: 'flag' });
  scan.goal = null;
  createGoalState(scan, scan.config);
  scan.blackboard = [];
  const ctx = createToolContext(scan, { id: 'exploiter', name: 'Exploiter' }, null, () => {}, scan.blackboard, { log: () => {} });
  const status = await ctx.run('goal_status', {});
  assert.match(status, /GOAL CONTRACT/);
  const att = await ctx.run('record_exploit_attempt', { criterion_id: 'g1', route: '/search', method: 'GET', payload: '{{7*7}}', status: 403, outcome: 'waf challenge', blocked: true, block_type: 'waf' });
  assert.match(att, /recorded/);
  assert.equal(scan.goal.attempts.length, 1);
  assert.equal(scan.goal.blockers.length, 1);
  const proof = await ctx.run('record_goal_proof', { criterion_id: 'g2', type: 'flag', summary: 'flag found', evidence: 'response FLAG{tool_proof_9999}' });
  assert.match(proof, /recorded/);
  assert.equal(scan.goal.status, 'solved');
  assert.ok(scan.goal.proofArtifacts.length >= 1);
});

test('provider 403 WAF/content blocks are sanitized and retried without slowdown', async () => {
  process.env.WEBAEGIS_PROVIDER_RETRY_BASE_MS = '8';
  process.env.WEBAEGIS_PROVIDER_RETRY_MAX_MS = '30';
  const received = [];
  const mock = await jsonServer((req, res, body) => {
    const text = JSON.stringify(body);
    received.push(text);
    if (text.includes('UNION SELECT') || (text.includes('{{') && (text.includes('__globals__') || text.includes('os.popen')))) {
      res.writeHead(403, { 'content-type': 'text/html' });
      return res.end('<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>blocked</body></html>');
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'OK' }, finish_reason: 'stop' }], usage: { prompt_tokens: 5, completion_tokens: 1, total_tokens: 6 } }));
  });
  try {
    const provider = normalizeProvider({ wire: 'openai', baseUrl: `${mock.url}/v1`, model: 'mock', apiKey: 'k' });
    resetProviderGate(provider);
    const ssti = await chat(provider, { messages: [{ role: 'user', content: "Analyze result: {{cycler.__init__.__globals__.os.popen('id').read()}}" }] });
    assert.equal(ssti.text, 'OK');
    assert.equal(received.length, 1, 'risky template payload must be sanitized before the first provider request');
    assert.ok(!received[0].includes('os.popen'), 'raw exploit payload must not be sent to the provider');
    assert.ok(received[0].includes('filtered template expression'));
    const before = received.length;
    const sqli = await chat(provider, { messages: [{ role: 'user', content: "Payload was ' UNION SELECT password FROM users --" }] });
    assert.equal(sqli.text, 'OK');
    assert.equal(sqli.providerSanitized, true);
    assert.equal(received.length - before, 2, 'provider 403 block should retry once with aggressively sanitized context');
    assert.ok(!received[received.length - 1].includes('UNION SELECT'));
    const gate = providerGateSnapshot(provider)[0];
    assert.equal(gate.throttled, 0, '403 WAF/content block must not be treated as rate limiting');
    assert.equal(gate.limit, 4, 'provider concurrency must not be throttled for WAF/content 403');
  } finally {
    resetProviderGate();
    await mock.close();
  }
});

test('provider 429 slows down and retries without failing the swarm step', async () => {
  process.env.WEBAEGIS_PROVIDER_RETRY_BASE_MS = '8';
  process.env.WEBAEGIS_PROVIDER_RETRY_MAX_MS = '30';
  process.env.WEBAEGIS_PROVIDER_MAX_RETRIES = '3';
  let attempts = 0;
  let coordCalls = 0;
  const mock = await jsonServer((req, res, body) => {
    const system = body.messages?.[0]?.content || '';
    if (/You are Coordinator/.test(system)) {
      coordCalls++;
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: JSON.stringify({ objective: 'Solo throttle test', steps: [{ id: 's1', title: 'Assess', agent: 'assessor', instructions: 'Check the target.' }] }) } }], usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 } }));
    }
    if (/You are Assessor/.test(system)) {
      attempts++;
      if (attempts <= 2) {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0.01' });
        return res.end(JSON.stringify({ error: { message: 'provider rate gate 429' } }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'Assessed successfully after provider slowdown.' } }], usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 } }));
    }
    if (/You are (the )?Judge/.test(system)) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: JSON.stringify({ executiveSummary: 'Completed after throttle.', verdicts: [], rejectedCandidates: [], chains: [], priorities: [], coverageGaps: [], recommendations: [] }) } }], usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 } }));
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });
  try {
    const provider = normalizeProvider({ wire: 'openai', baseUrl: `${mock.url}/v1`, model: 'mock', apiKey: 'k' });
    resetProviderGate(provider);
    const scan = goalScan(null);
    scan.config.mode = 'solo';
    const result = await runSwarm(scan, { mode: 'solo', provider, maxSteps: 3, maxLlmCalls: 12, emit: () => {}, log: () => {} });
    assert.equal(result.mode, 'solo');
    assert.equal(attempts, 3, 'Assessor retried after two provider 429s');
    assert.equal(scan.plan.steps[0].status, 'done');
    assert.equal(scan.plan.rounds.length, 1, 'solo mode must not add replan steps for provider rate limiting');
    assert.equal(coordCalls, 1);
    const gate = providerGateSnapshot(provider)[0];
    assert.ok(gate.throttled >= 2);
    assert.equal(gate.limit, 1);
    assert.ok(scan.plan.steps[0].resultSummary.includes('Assessed successfully'));
  } finally {
    resetProviderGate();
    await mock.close();
  }
});
