import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { runSwarm } from '../src/swarm.js';
import { analyzeStatic } from '../src/analyze.js';
import { normalizeProvider } from '../src/providers.js';
import { isValidFinding } from '../src/findings.js';
import { kbStatus, kbSearch, kbRead, formatKbRead } from '../src/kb.js';

const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEwNDIiLCJyb2xlIjoiYWRtaW4ifQ.ZGVtb3NpZ25hdHVyZQ';
const APP = 'https://app.example.com/app.js';

function buildScan({ withStorageToken = false, mode = 'swarm', provider = null } = {}) {
  const content = [
    "const params = new URLSearchParams(location.search);",
    "const msg = params.get('msg');",
    "document.getElementById('out').innerHTML = msg;",
    "const apiKey = 'AKIAZ7Q2XK4M9PLM3V6T';",
    "fetch('/api/account/' + me.id).then(r => r.json());",
    "fetch('/api/v1/admin/export');",
  ].join('\n');
  const crawl = {
    target: 'https://app.example.com/', origin: 'https://app.example.com',
    scripts: [{ id: 's1', url: APP, kind: 'external', content }],
    pages: [{ url: 'https://app.example.com/account', title: 'Account', status: 200, depth: 0, html: '<html><body>Account</body></html>' }],
    forms: [{ action: 'https://app.example.com/api/login', method: 'POST', hasPassword: true, pageUrl: 'https://app.example.com/login', inputs: [{ name: 'username', type: 'text' }, { name: 'password', type: 'password' }] }],
    network: [], sourceMaps: [], cookies: [], headers: {},
    storage: {
      localStorage: withStorageToken ? [{ key: 'auth_token', value: JWT, origin: 'https://app.example.com' }] : [],
      sessionStorage: [],
    },
    apiSamples: [
      { id: 'api1', url: 'https://app.example.com/api/account/1042', method: 'GET', status: 200, contentType: 'application/json', requestBodyPreview: '', sameOrigin: true, responsePreview: JSON.stringify({ id: 1042, name: 'Ada', email: 'ada@app.example.com', role: 'admin' }), responseSize: 70 },
    ],
    authStatus: { configured: true, ok: true, mode: 'api-json', loginUrl: 'https://app.example.com/api/login', note: 'login ok' },
  };
  const analysis = analyzeStatic(crawl, { target: crawl.target });
  return {
    id: 'scan_test',
    config: {
      target: crawl.target, mode, authorized: true, provider,
      auth: { mode: 'api-json', allowProbes: true },
      deepScan: true, useBrowser: true, maxSteps: 6, maxLlmCalls: 48, activeTools: true, maxToolRuns: 8,
    },
    scripts: crawl.scripts, pages: crawl.pages, endpoints: analysis.endpoints,
    findings: analysis.findings, leads: analysis.leads, appMap: analysis.appMap,
    forms: crawl.forms, apiSamples: crawl.apiSamples, interactions: [], browserActions: [],
    toolRuns: [], kbReferences: [], plan: null, judge: null, probes: [],
    sourceMaps: [], storage: crawl.storage, cookies: [], headers: crawl.headers,
    authStatus: crawl.authStatus, warnings: [],
    blackboard: [], agents: [], usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 },
    synthesis: null, status: 'running',
  };
}

function startOpenAIMock() {
  const calls = [];
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = JSON.parse(raw || '{}');
    const system = body.messages?.[0]?.content || '';
    const userText = (body.messages || []).filter((m) => m.role === 'user').map((m) => (typeof m.content === 'string' ? m.content : '')).join('\n');
    const toolMsgs = (body.messages || []).filter((m) => m.role === 'tool');
    let role = 'unknown';
    if (/You are Coordinator/.test(system)) role = 'coordinator';
    else if (/You are Observer/.test(system)) role = 'observer';
    else if (/You are Assessor/.test(system)) role = 'assessor';
    else if (/You are Validator/.test(system)) role = 'validator';
    else if (/You are (the )?Judge/.test(system)) role = 'judge';
    calls.push({ role, body, toolMsgs, userText });
    const usage = { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 };
    const tc = (id, name, args) => ({ id, type: 'function', function: { name, arguments: JSON.stringify(args) } });
    const toolResp = (toolCalls) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: null, tool_calls: toolCalls }, finish_reason: 'tool_calls' }], usage })); };
    const textResp = (text) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: text }, finish_reason: 'stop' }], usage })); };

    if (role === 'coordinator') {
      if (/REPLAN REQUEST/.test(userText)) return textResp(JSON.stringify({ done: true, reason: 'High-value leads and the verified boundary check are covered.', add_steps: [] }));
      if (toolMsgs.length === 0) return toolResp([tc('c_kb', 'kb_search', { query: 'IDOR BOLA broken object level authorization testing', top_k: 3 }), tc('c_leads', 'get_leads', { limit: 10 })]);
      const plan = {
        objective: 'Assess app.example.com for provable authorization and client-side injection vulnerabilities.',
        methodologyNotes: 'KB IDOR/BOLA checklist + observed account object endpoint shaped an observe → assess → validate plan.',
        steps: [
          { id: 's1', title: 'Observe admin route, API traffic and run a baseline scanner', agent: 'observer', instructions: 'Open /demo/admin in the agent browser, inspect the admin page, and run nuclei severity low+ on the target; post leads on the blackboard.', kb_queries: ['web application reconnaissance checklist'], priority: 'high' },
          { id: 's2', title: 'Assess IDOR candidate on /api/account/{id}', agent: 'assessor', instructions: 'Analyze the observed GET /api/account/1042 request and code; submit a high-signal BOLA candidate with evidence and a safe proof plan.', kb_queries: ['IDOR BOLA testing api'], priority: 'high' },
          { id: 's3', title: 'Prove the account ownership boundary with one read-only probe', agent: 'validator', instructions: 'Use http_get to fetch the neighbouring object id 1043 from the observed endpoint and submit a verified finding citing the endpoint if another object is returned.', kb_queries: ['safe read only IDOR verification'], priority: 'high' },
        ],
      };
      return textResp(JSON.stringify(plan));
    }
    if (role === 'observer') {
      if (toolMsgs.length === 0) {
        return toolResp([
          tc('o_open', 'browser_open', { url: '/demo/admin', reason: 'Inspect the admin route discovered in captured endpoints' }),
          tc('o_tool', 'tool_run', { tool: 'nuclei', target: 'https://app.example.com/', reason: 'Baseline technology/exposure template scan', options: { severity: 'low,medium,high,critical' } }),
        ]);
      }
      return textResp('Observed the admin route in the agent browser and ran a low-rate Nuclei scan; no additional exploitable exposure from the scan output.');
    }
    if (role === 'assessor') {
      if (toolMsgs.length === 0) {
        return toolResp([
          tc('a_sub1', 'submit_finding', {
            title: 'IDOR candidate: GET /api/account/{id} lacks ownership check', category: 'access-control', severity: 'high', confidence: 'medium',
            verified: true, cwe: 'CWE-639', summary: 'Observed object request /api/account/1042 with an id supplied by the client. Ownership enforcement is unproven.', impact: 'Potential cross-account data read.',
            evidence: { file: APP, line: 5, endpoint: 'https://app.example.com/api/account/1042', snippet: "fetch('/api/account/' + me.id).then(r => r.json());" },
            poc: 'Request own id then neighbouring id via http_get.', remediation: 'Enforce object-level authorization.', priority: 'P2',
          }),
          tc('a_bb', 'post_blackboard', { kind: 'lead', text: 'Candidate BOLA on /api/account/{id}; Validator should compare 1042 vs 1043 with one read-only GET.' }),
        ]);
      }
      return textResp('Submitted the account-object authorization candidate (unproven) and posted a validation lead.');
    }
    if (role === 'validator') {
      if (toolMsgs.length === 0) {
        return toolResp([
          tc('v_get', 'http_get', { url: '/api/account/1043', reason: 'Verify ownership boundary against own object 1042 with one read-only GET' }),
          tc('v_bb', 'post_blackboard', { kind: 'insight', text: 'Read-only GET /api/account/1043 returned another account object; evidence recorded (field names only).' }),
        ]);
      }
      if (toolMsgs.length < 4) {
        return toolResp([tc('v_sub', 'submit_finding', {
          title: 'BOLA/IDOR: GET /api/account/{id} returns another user object', category: 'access-control', severity: 'high', confidence: 'confirmed', verified: true,
          cwe: 'CWE-639', summary: 'Authenticated user can read another account by changing the id; confirmed with a single read-only GET to the adjacent object id.', impact: 'Cross-account data disclosure.',
          evidence: { file: 'https://app.example.com/api/account/1043', endpoint: 'https://app.example.com/api/account/1043', snippet: 'Own request: GET /api/account/1042 -> 200. Probe: GET /api/account/1043 -> 200 (different object id). Field names only.' },
          poc: 'Authenticate as a normal user and change the object id to the adjacent identifier.', remediation: 'Enforce object ownership server-side.', priority: 'P1',
        })]);
      }
      return textResp('Confirmed the BOLA with one read-only probe and submitted the verified finding.');
    }
    if (role === 'judge') {
      const candBlock = userText.split('=== UNPROVEN CANDIDATES')[1] || '';
      const candLines = candBlock.split('\n').filter((l) => l.startsWith('- id='));
      const preferredCand = candLines.find((l) => /IDOR candidate/.test(l)) || candLines[0] || '';
      const candMatch = preferredCand.match(/- id=(\S+)/);
      const validBlock = userText.split('=== VALID FINDINGS')[1] || '';
      const validLines = validBlock.split('\n').filter((l) => l.startsWith('- id='));
      const preferredValid = validLines.find((l) => /BOLA\/IDOR/.test(l)) || validLines[0] || '';
      const candId = candMatch ? candMatch[1] : '';
      const validId = (preferredValid.match(/- id=(\S+)/) || [])[1] || '';
      const verdicts = [];
      const rejected = [];
      if (candId) { rejected.push({ id: candId, reason: 'Covered by the verified BOLA finding on the same endpoint (duplicate candidate).' }); verdicts.push({ findingId: candId, decision: 'reject', reason: 'Duplicate of the verified BOLA finding.' }); }
      if (validId) verdicts.push({ findingId: validId, decision: 'valid', severity: 'high', confidence: 'confirmed', reason: 'PoC-verified with a matching read-only probe.' });
      const out = {
        executiveSummary: `Judge: ${validId ? 'the BOLA/IDOR on /api/account/{id} is PoC-verified and high impact.' : 'No verified findings.'} ${candId ? 'The unproven duplicate candidate was rejected.' : ''} Remaining leads need manual two-account verification.`,
        verdicts, rejectedCandidates: rejected,
        chains: validId ? [{ title: 'Verified authorization bypass on /api/account/{id}', findingIds: [validId], impact: 'Authenticated users can read other accounts.', priority: 'P1' }] : [],
        priorities: ['Report the verified BOLA/IDOR', 'Verify remaining leads with two accounts'],
        coverageGaps: ['Authenticated breadth limited to crawled routes; no state-changing verification attempted.'],
        recommendations: ['Enforce object-level authorization on every API request.'],
      };
      return textResp(JSON.stringify(out));
    }
    return textResp('ok');
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({
    srv, calls, url: `http://127.0.0.1:${srv.address().port}/v1`, close: () => new Promise((r) => srv.close(r)),
  })));
}

function startAnthropicMock() {
  const calls = [];
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = JSON.parse(raw || '{}');
    const system = body.system || '';
    calls.push({ system, body, headers: req.headers });
    const usage = { input_tokens: 12, output_tokens: 6 };
    let role = 'unknown';
    if (/You are Coordinator/.test(system)) role = 'coordinator';
    else if (/You are Assessor/.test(system)) role = 'assessor';
    else if (/You are (the )?Judge/.test(system)) role = 'judge';
    let text = 'ok';
    if (role === 'coordinator') text = JSON.stringify({ objective: 'Assess with one analysis step', methodologyNotes: 'Solo single-pass plan', steps: [{ id: 's1', title: 'Assess observed evidence', agent: 'assessor', instructions: 'Review captured API samples and leads; submit candidates with evidence.', kb_queries: ['web application vulnerability assessment'], priority: 'high' }] });
    else if (role === 'assessor') text = 'Assessed evidence; no verified findings could be produced without a validator step.';
    else if (role === 'judge') text = JSON.stringify({ executiveSummary: 'Judge: no verified findings; leads remain for manual testing.', verdicts: [], rejectedCandidates: [], chains: [], priorities: ['Manually verify leads'], coverageGaps: ['No validation step'], recommendations: ['Enable validation tools'] });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ content: [{ type: 'text', text }], stop_reason: 'end_turn', usage }));
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({
    srv, calls, url: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => srv.close(r)),
  })));
}

function makeExtras() {
  const calls = { open: [], click: [], probe: [], tool: [] };
  const probeGet = async (url, reason) => {
    calls.probe.push({ url, reason });
    const full = new URL(url, 'https://app.example.com').href;
    if (/\/api\/account\/1043$/.test(full)) return { id: 'probe_1', url: full, status: 200, contentType: 'application/json', length: 64, bodyPreview: '{"id":1043,"name":"Grace","email":"grace@app.example.com"}', reason, at: new Date().toISOString() };
    return { id: 'probe_2', url: full, status: 404, contentType: 'application/json', length: 20, bodyPreview: '{"error":"not_found"}', reason, at: new Date().toISOString() };
  };
  const browserSession = {
    open: async (url, reason) => { calls.open.push({ url, reason }); return 'URL: https://app.example.com/demo/admin\nTITLE: Admin\nTEXT: Admin console\n\nCLICKABLE UI (use browser_click with ref):\n- jsr1 | <a> Users -> https://app.example.com/demo/admin/users'; },
    snapshot: async () => { calls.snapshot = (calls.snapshot || 0) + 1; return 'URL: https://app.example.com/demo/admin\nTEXT: Admin console'; },
    click: async (args) => { calls.click.push(args); return 'Clicked link.\nURL: https://app.example.com/demo/admin/users'; },
    network: async () => 'Recent same-origin network requests (0 of 0):\nnone captured yet',
  };
  const toolRunner = {
    configured: true, activeTools: true, remaining: 7,
    catalogStatus: async () => [{ id: 'nuclei', title: 'Nuclei template scan', category: 'vuln-scan', risk: 'active', available: true, allowedByPolicy: true, description: 'Nuclei', options: { severity: { type: 'enum', values: ['low,medium,high,critical'], default: 'info,low,medium,high,critical' } } }],
    run: async ({ tool, target, options, reason }) => {
      calls.tool.push({ tool, target, options, reason });
      return { ok: true, exitCode: 0, timedOut: false, tool, title: 'Nuclei template scan', target, options, argvPreview: 'nuclei -u https://app.example.com/ -silent', durationMs: 120, output: '[tech-detect] Apache httpd', outputPreview: '[tech-detect] Apache httpd', reason, at: new Date().toISOString() };
    },
  };
  return { calls, probeGet, browserSession, toolRunner };
}

test('online swarm: Coordinator plans with KB, Observer/Assessor/Validator run tools, Judge rejects candidates and synthesizes', async () => {
  const mock = await startOpenAIMock();
  try {
    const provider = normalizeProvider({ wire: 'openai', baseUrl: mock.url, model: 'mock-model', apiKey: 'sk-mock', maxTokens: 1024 });
    const scan = buildScan({ mode: 'swarm', provider });
    const { calls: ex, probeGet, browserSession, toolRunner } = makeExtras();
    const events = [];
    const logs = [];
    const result = await runSwarm(scan, { mode: 'swarm', provider, probeGet, browserSession, toolRunner, emit: (t, p) => events.push({ t, p }), log: (l, m) => logs.push(`${l}:${m}`), maxSteps: 6, maxLlmCalls: 48 });

    assert.equal(result.mode, 'swarm');
    // ---- plan ----
    assert.ok(scan.plan, 'plan exists');
    assert.equal(scan.plan.source, 'llm');
    assert.match(scan.plan.objective, /app\.example\.com/);
    assert.equal(scan.plan.steps.length, 3);
    assert.deepEqual(scan.plan.steps.map((s) => s.agent), ['observer', 'assessor', 'validator']);
    assert.ok(scan.plan.steps.every((s) => s.status === 'done' && s.resultSummary), 'all steps executed');
    assert.equal(scan.plan.rounds.length, 2, 'initial plan + replan');
    assert.equal(scan.plan.rounds[1].done, true);
    // coordinator consulted KB + leads through tools
    const coordCalls = mock.calls.filter((c) => c.role === 'coordinator');
    assert.ok(coordCalls.length >= 3, `coordinator tool round + plan + replan (got ${coordCalls.length})`);
    assert.ok(coordCalls[0].body.tools.some((t) => t.function.name === 'kb_search'));
    assert.ok(scan.kbReferences.length > 0, 'KB references recorded');
    // ---- tools / browser / probes ----
    assert.equal(ex.open.length, 1);
    assert.equal(ex.open[0].url, '/demo/admin');
    assert.equal(ex.tool.length, 1);
    assert.equal(ex.tool[0].tool, 'nuclei');
    assert.equal(scan.toolRuns.length, 1);
    assert.equal(scan.toolRuns[0].tool, 'nuclei');
    assert.ok(scan.toolRuns[0].ok);
    assert.equal(ex.probe.length, 1);
    assert.match(ex.probe[0].url, /\/api\/account\/1043$/);
    assert.ok(events.some((e) => e.t === 'tool_run'));
    assert.ok(events.some((e) => e.t === 'plan'));
    assert.ok(events.some((e) => e.t === 'kb'));
    // ---- agents (5 roles) ----
    const ids = scan.agents.map((a) => a.id).sort();
    assert.deepEqual(ids, ['assessor', 'coordinator', 'developer', 'exploiter', 'judge', 'observer', 'reviewer', 'static-analyst', 'validator']);
    for (const a of scan.agents) assert.equal(a.status, 'done', `${a.id} done`);
    const validator = scan.agents.find((a) => a.id === 'validator');
    assert.ok(validator.tokens > 0 && validator.steps >= 2);
    assert.ok(validator.activity.some((ev) => ev.type === 'tool' && ev.name === 'http_get'));
    // ---- proof gate: unverified agent claim is blocked; probe-backed claim becomes valid ----
    const working = scan.findings;
    const assessorCand = working.find((f) => f.source === 'agent:assessor');
    assert.ok(assessorCand, 'assessor submission present');
    assert.equal(assessorCand.verified, false, 'verified:true without matching probe must NOT verify');
    assert.equal(isValidFinding(assessorCand), false);
    const bola = working.find((f) => f.source === 'agent:validator');
    assert.ok(bola, 'validator submission present');
    assert.equal(bola.verified, true, 'probe-backed submission verified');
    assert.equal(isValidFinding(bola), true);
    assert.equal(bola.validation.state, 'confirmed');
    assert.equal(bola.validation.method, 'agent-http_get');
    assert.equal(bola.category, 'access-control');
    assert.equal(bola.severity, 'high');
    assert.equal(bola.confidence, 'confirmed');
    // assessor saw the blocked-submission tool result
    const assessorSecond = mock.calls.filter((c) => c.role === 'assessor')[1];
    assert.ok(assessorSecond.toolMsgs.some((m) => /CANDIDATE/.test(String(m.content)) && /unproven/.test(String(m.content))), 'submit gate returned candidate note');
    // ---- judge: rejects duplicate candidate, keeps verified finding, synthesizes ----
    assert.equal(scan.judge.generatedBy, 'llm');
    assert.equal(scan.judge.rejectedCandidates.length, 1);
    assert.equal(assessorCand.validation.state, 'failed', 'judge-rejected candidate marked failed');
    assert.ok(assessorCand.validation.note.includes('Rejected by Judge'));
    assert.equal(scan.synthesis.generatedBy, 'llm');
    assert.match(scan.synthesis.executiveSummary, /Judge:/);
    assert.ok(scan.synthesis.chains.some((c) => c.findingIds.includes(bola.id)));
    assert.ok(scan.synthesis.chains.every((c) => c.findingIds.every((id) => isValidFinding(working.find((f) => f.id === id)))), 'chains reference only valid findings');
    assert.ok(scan.blackboard.some((e) => e.agentId === 'assessor' && e.kind === 'lead'));
    assert.ok(scan.blackboard.some((e) => e.agentId === 'validator' && e.kind === 'insight'));
    // ---- usage ----
    assert.equal(scan.usage.llmCalls, mock.calls.length);
    assert.equal(scan.usage.totalTokens, mock.calls.length * 15);
    for (const c of mock.calls) {
      assert.match(c.body.messages[0].content, /UNTRUSTED DATA RULE/);
      if (c.role !== 'judge') assert.ok(Array.isArray(c.body.tools) && c.body.tools.length >= 4, `${c.role} has tools`);
    }
    assert.ok(logs.some((l) => /Coordinator plan \(llm\)/.test(l)));
  } finally { await mock.close(); }
});

test('solo Anthropic wire: Coordinator → Assessor → Judge with Anthropic Messages API', async () => {
  const mock = await startAnthropicMock();
  try {
    const provider = normalizeProvider({ wire: 'anthropic', baseUrl: mock.url, model: 'claude-mock', apiKey: 'sk-ant-mock', maxTokens: 1024 });
    const scan = buildScan({ mode: 'solo', provider });
    const { calls: ex, probeGet, browserSession, toolRunner } = makeExtras();
    const result = await runSwarm(scan, { mode: 'solo', provider, probeGet, browserSession, toolRunner, emit: () => {}, log: () => {}, maxSteps: 4, maxLlmCalls: 20 });
    assert.equal(result.mode, 'solo');
    assert.equal(scan.plan.source, 'llm');
    assert.equal(scan.plan.steps.length, 1);
    assert.equal(scan.plan.steps[0].agent, 'assessor');
    assert.equal(scan.plan.steps[0].status, 'done');
    assert.equal(scan.plan.rounds.length, 1, 'solo mode does not replan');
    const ids = scan.agents.map((a) => a.id).sort();
    assert.deepEqual(ids, ['assessor', 'coordinator', 'developer', 'exploiter', 'judge', 'observer', 'reviewer', 'static-analyst', 'validator']);
    assert.equal(scan.agents.find((a) => a.id === 'coordinator').wire, 'anthropic');
    assert.equal(scan.agents.find((a) => a.id === 'judge').wire, 'anthropic');
    assert.equal(scan.synthesis.generatedBy, 'llm');
    assert.match(scan.synthesis.executiveSummary, /no verified findings/i);
    assert.equal(mock.calls.length, 3, 'coordinator + assessor + judge');
    for (const c of mock.calls) {
      assert.equal(c.headers['x-api-key'], 'sk-ant-mock');
      assert.equal(c.headers['anthropic-version'], '2023-06-01');
    }
    const coordCall = mock.calls.find((c) => /You are Coordinator/.test(c.system));
    assert.ok(coordCall.body.tools.some((t) => t.input_schema && t.name === 'kb_search'));
    assert.equal(scan.usage.totalTokens, 3 * 18);
  } finally { await mock.close(); }
});

test('offline mode: heuristic Coordinator plan, heuristic agents and proof-gated synthesis', async () => {
  const scan = buildScan({ withStorageToken: true, mode: 'offline' });
  // Simulate that the deterministic browser proof stage already confirmed the DOM XSS flow.
  for (const f of scan.findings) {
    if (/dom-xss/.test(f.type)) { f.validation = { state: 'confirmed', method: 'browser-poc-dom-xss', note: 'simulated proof' }; f.verified = true; f.confidence = 'confirmed'; }
  }
  const events = [];
  const result = await runSwarm(scan, { mode: 'offline', provider: null, emit: (t, p) => events.push({ t, p }), log: () => {} });
  assert.equal(result.mode, 'offline');
  assert.equal(scan.plan.source, 'heuristic');
  assert.equal(scan.plan.steps.length, 3);
  assert.ok(scan.plan.steps.every((s) => s.status === 'done'));
  const ids = scan.agents.map((a) => a.id).sort();
  assert.deepEqual(ids, ['assessor', 'coordinator', 'judge', 'observer', 'validator']);
  assert.ok(scan.agents.every((a) => a.mode === 'heuristic' && a.status === 'done'));
  assert.equal(scan.synthesis.generatedBy, 'heuristic');
  assert.ok(scan.findings.some((f) => f.type === 'token-in-storage' && !isValidFinding(f)), 'unproven token-in-storage stays a candidate (no agent proof)');
  assert.equal(scan.usage.totalTokens, 0);
  assert.ok(scan.kbReferences.length > 0, 'KB prefetch referenced in heuristic plan');
  assert.ok(scan.blackboard.length > 0, 'heuristic agents posted findings/leads');
  assert.ok(events.some((e) => e.t === 'plan'));
  assert.ok(events.filter((e) => e.t === 'agent').length >= 5);
  // Unproven static candidate (e.g. prototype pollution / postmessage) must not appear as valid
  const validTypes = scan.findings.filter(isValidFinding).map((f) => f.type);
  assert.ok(validTypes.includes('dom-xss'));
  assert.ok(!validTypes.includes('aws-key'), 'heuristic secret detection must stay a candidate without agent impact confirmation');
  assert.ok(scan.findings.some((f) => f.type === 'aws-key' && !isValidFinding(f)));
});

test('swarm degrades gracefully to heuristic fallback when the provider is unreachable', async () => {
  const tmp = await startOpenAIMock();
  const deadPort = tmp.srv.address().port;
  await tmp.close();
  const provider = normalizeProvider({ wire: 'openai', baseUrl: `http://127.0.0.1:${deadPort}/v1`, model: 'm', apiKey: 'k', timeoutMs: 5000 });
  const scan = buildScan({ mode: 'swarm', provider });
  const logs = [];
  const result = await runSwarm(scan, { mode: 'swarm', provider, emit: () => {}, log: (l, m) => logs.push(`${l}:${m}`), maxSteps: 2, maxLlmCalls: 12 });
  assert.equal(scan.plan.source, 'heuristic-fallback');
  assert.equal(scan.synthesis.generatedBy, 'heuristic');
  assert.ok(scan.agents.some((a) => a.activity.some((ev) => ev.type === 'error')), 'provider errors recorded in agent activity');
  assert.ok(scan.plan.steps.some((s) => s.status === 'error'));
  assert.ok(logs.some((l) => /warn:/.test(l)));
  assert.ok(result.synthesis.executiveSummary.length > 20);
});

test('built-in knowledge base index is available and retrieves relevant docs', () => {
  const st = kbStatus();
  assert.equal(st.available, true, 'KB index built');
  assert.ok(st.documents >= 100, `expected many KB documents, got ${st.documents}`);
  assert.ok(st.sources.howtohunt > 20 && st.sources.hacktricks > 50 && st.sources.webaegis >= 1);
  assert.ok(st.sources['hackerone-h1'] >= 300, 'HackerOne playbooks and report index should be in the always-on KB');
  const hits = kbSearch('HackerOne XSS playbook Required evidence marker', { topK: 8 });
  assert.ok(hits.length >= 1, 'kb_search finds HackerOne playbooks');
  assert.ok(hits.some((r) => r.source === 'hackerone-h1'), 'kb_search includes hackerone-h1 source');
  const read = kbRead({ path: 'hackerone-h1/playbooks/h1-xss.md', query: 'Required evidence' });
  assert.ok(read && !read.error && read.matchedLines >= 1);
  assert.match(formatKbRead(read), /KB FILE hackerone-h1\/playbooks\/h1-xss\.md/);
  assert.ok(kbRead({ path: '../server.js' }).error, 'kb_read blocks path traversal');
});

test('swarm executes independent plan steps concurrently across distinct roles', async () => {
  let active = 0;
  let maxActive = 0;
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = JSON.parse(raw || '{}');
    const system = body.messages?.[0]?.content || '';
    let role = 'unknown';
    if (/You are Coordinator/.test(system)) role = 'coordinator';
    else if (/You are Observer/.test(system)) role = 'observer';
    else if (/You are Assessor/.test(system)) role = 'assessor';
    else if (/You are (the )?Judge/.test(system)) role = 'judge';
    let text = 'ok';
    if (role === 'coordinator') {
      const userText = (body.messages || []).filter((m) => m.role === 'user').map((m) => (typeof m.content === 'string' ? m.content : '')).join('\n');
      text = /REPLAN REQUEST/.test(userText)
        ? JSON.stringify({ done: true, reason: 'done', add_steps: [] })
        : JSON.stringify({ objective: 'Parallel step test', steps: [
          { id: 'p1', title: 'Observe surface', agent: 'observer', instructions: 'Observe the target.', priority: 'high' },
          { id: 'p2', title: 'Assess evidence', agent: 'assessor', instructions: 'Assess the evidence.', priority: 'high' },
        ] });
    } else if (role === 'observer' || role === 'assessor') {
      active++;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setTimeout(r, 300));
      active--;
      text = `${role} finished`;
    } else if (role === 'judge') {
      text = JSON.stringify({ executiveSummary: 'Parallel test complete.', verdicts: [], rejectedCandidates: [], chains: [], priorities: [], coverageGaps: [], recommendations: [] });
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: text }, finish_reason: 'stop' }], usage: { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 } }));
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  try {
    const provider = normalizeProvider({ wire: 'openai', baseUrl: `http://127.0.0.1:${srv.address().port}/v1`, model: 'mock', apiKey: 'k' });
    const scan = buildScan({ mode: 'swarm', provider });
    const result = await runSwarm(scan, { mode: 'swarm', provider, swarmConcurrency: 2, emit: () => {}, log: () => {}, maxSteps: 4, maxLlmCalls: 20 });
    assert.equal(result.mode, 'swarm');
    assert.equal(maxActive, 2, `expected two concurrent agent steps, saw ${maxActive}`);
    assert.equal(scan.plan.steps.length, 2);
    assert.ok(scan.plan.steps.every((s) => s.status === 'done'));
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
