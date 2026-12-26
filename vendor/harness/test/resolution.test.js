import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { runSwarm } from '../src/swarm.js';

test('online swarm candidate resolution invalidates unresolved candidates and CVE workflow runs PoC chain', async () => {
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
    else if (/You are Exploiter/.test(system)) role = 'exploiter';
    else if (/You are Validator/.test(system)) role = 'validator';
    else if (/You are Developer/.test(system)) role = 'developer';
    else if (/You are Code Reviewer/.test(system)) role = 'reviewer';
    else if (/You are (the )?Judge/.test(system)) role = 'judge';
    calls.push({ role, userText, toolMsgs: toolMsgs.length });
    const usage = { prompt_tokens: 5, completion_tokens: 5, total_tokens: 10 };
    const text = (content) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content }, finish_reason: 'stop' }], usage })); };
    const toolResp = (name, args) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: null, tool_calls: [{ id: 't1', type: 'function', function: { name, arguments: JSON.stringify(args) } }] }, finish_reason: 'tool_calls' }], usage })); };
    if (role === 'coordinator') {
      if (/REPLAN REQUEST/.test(userText)) return text(JSON.stringify({ done: true, reason: 'Initial step complete', add_steps: [] }));
      return text(JSON.stringify({ objective: 'Resolve candidates', methodology_notes: 'Test', steps: [{ id: 's1', title: 'Observe', agent: 'observer', instructions: 'Observe the target.', priority: 'high' }] }));
    }
    if (role === 'observer') return text('Observation complete.');
    if (role === 'exploiter' && /AGENTIC PROOF GENERATOR/.test(userText)) {
      const id = userText.includes('cand_logic') ? 'cand_logic' : 'cand_sqli';
      if (toolMsgs.length === 0) return toolResp('invalidate_candidate', { id, reason: 'Proof generator disproved candidate with bounded safe probes.' });
      return text('Proof generator invalidated candidate.');
    }
    if (role === 'exploiter' && /MANDATORY CANDIDATE RESOLUTION/.test(userText)) {
      const id = userText.includes('cand_logic') ? 'cand_logic' : 'cand_sqli';
      if (toolMsgs.length === 0) return toolResp('invalidate_candidate', { id, reason: 'Boolean probes behaved identically; parameter is not injectable.' });
      return text('Candidate invalidated with evidence.');
    }
    if (role === 'developer' && /CVE PoC WORKFLOW - DEVELOPER/.test(userText)) {
      if (toolMsgs.length === 0) return toolResp('verify_cve', { cve: 'CVE-2099-1234', verdict: 'incorrect', reason: 'Test version not affected.' });
      return text('CVE verified incorrect; workflow stopped.');
    }
    if (role === 'reviewer') return text('No approved PoC.');
    if (role === 'exploiter' && /CVE PoC WORKFLOW - EXPLOITER/.test(userText)) return text('No approved safe PoC; no execution.');
    if (role === 'judge') return text(JSON.stringify({ executiveSummary: 'Done.', verdicts: [], rejectedCandidates: [], chains: [], priorities: [], coverageGaps: [], recommendations: [] }));
    return text('OK');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  try {
    const provider = { wire: 'openai', baseUrl: `http://127.0.0.1:${port}/v1`, model: 'mock', apiKey: 'test' };
    const scan = {
      id: 'resolution_test', status: 'running', target: 'https://app.example.com/',
      config: { target: 'https://app.example.com/', mode: 'swarm', authorized: true, provider, agenticProofGeneration: true, candidateResolution: true, autoInvalidateUnresolvedCandidates: true, candidateResolutionRounds: 1, cvePocWorkflow: true, maxSteps: 3, maxLlmCalls: 40, swarmConcurrency: 1 },
      findings: [
        { id: 'cand_sqli', title: 'Potential SQL injection in id parameter', category: 'injection', type: 'heuristic-sqli', severity: 'high', summary: 'SQLi signal', validation: { state: 'unproven', method: 'heuristic' }, verified: false, evidence: { file: 'https://app.example.com/api/item', line: 0, endpoint: '/api/item' }, tags: [] },
        { id: 'cand_logic', title: 'Potential price tampering in checkout', category: 'logic', type: 'heuristic-price', severity: 'medium', summary: 'Price signal', validation: { state: 'unproven', method: 'heuristic' }, verified: false, evidence: { file: 'https://app.example.com/api/checkout', line: 0, endpoint: '/api/checkout' }, tags: [] },
      ],
      candidates: [], leads: [], endpoints: [], pages: [], scripts: [], forms: [], apiSamples: [], interactions: [], browserActions: [], toolRuns: [], shellRuns: [], requests: [], probes: [], kbReferences: [], research: [], blackboard: [], agents: [], sourceMaps: [], storage: { localStorage: [], sessionStorage: [] }, cookies: [], headers: {}, warnings: [], retests: [], usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 },
      plan: null, judge: null, synthesis: null,
      cveAnalysis: { ranAt: new Date().toISOString(), requirements: [], candidates: [], cves: [{ cve: 'CVE-2099-1234', product: 'nginx', version: '1.0', cpe: 'cpe:2.3:a:nginx:nginx:1.0:*:*:*:*:*:*:*', pocs: ['https://github.com/example/poc'], description: 'test' }], errors: [], skipped: '' },
    };
    await runSwarm(scan, { mode: 'swarm', provider, emit: () => {}, log: () => {}, maxSteps: 3, maxLlmCalls: 40, swarmConcurrency: 1, agenticProofGeneration: true, candidateResolution: true, cvePocWorkflow: true });
    assert.ok(calls.some((c) => c.role === 'exploiter' && /AGENTIC PROOF GENERATOR/.test(c.userText)), 'agentic proof generator step should run');
    assert.ok(calls.some((c) => c.role === 'exploiter' && /MANDATORY CANDIDATE RESOLUTION/.test(c.userText)), 'candidate resolution step should run');
    assert.ok((scan.invalidatedCandidates || []).some((x) => x.id === 'cand_sqli'), 'candidate should be archived as invalidated');
    assert.ok((scan.invalidatedCandidates || []).some((x) => x.id === 'cand_logic'), 'remaining candidate should be archived as invalidated');
    assert.ok(!scan.findings.some((f) => f.id === 'cand_sqli' || f.id === 'cand_logic'), 'invalidated candidates removed from findings');
    assert.equal(scan.candidateResolution.invalidated, 1);
    assert.ok(scan.plan.steps.some((s) => /Prepare and safe-harbor PoC for CVE-2099-1234/.test(s.title)), 'CVE developer PoC step should be planned');
    assert.ok((scan.cvePocWorkflow?.cves || []).some((c) => c.cve === 'CVE-2099-1234'), 'CVE workflow result recorded');
    assert.equal(scan.cvePocWorkflow.cves[0].status, 'cve_incorrect');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
