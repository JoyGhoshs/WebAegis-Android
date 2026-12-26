import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listSkills, getSkill, applySkill, validateWithSkill, skillsForScan } from '../src/skills.js';
import { computeCoverage, formatCoverage } from '../src/coverage.js';
import { deriveChainCandidates } from '../src/chains.js';
import { proofPlanFor, formatProofPlan } from '../src/validation.js';
import { attachEvidenceBundles } from '../src/evidence.js';
import { loadTargetMemory, saveTargetMemory, formatTargetMemory } from '../src/memory.js';
import { computeBenchmarkMetrics } from '../src/benchmarks.js';
import { createToolContext } from '../src/agent-tools.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MEM_DIR = path.resolve(__dirname, '..', 'data', 'memory');

test('skill packs load, apply, recommend and validate evidence/proof rules', () => {
  const skills = listSkills();
  assert.ok(skills.length >= 12, `expected >=12 skills, got ${skills.length}`);
  assert.ok(skills.some((s) => s.id === 'hunt-idor-bola'));
  assert.ok(skills.some((s) => s.id === 'cve-safeharbor-validation'));
  assert.ok(skills.some((s) => s.id === 'api-secret-exposure-triage'));
  assert.ok(getSkill('hunt-idor-bola')?.manifest?.workflow?.length >= 4);
  const applied = applySkill('hunt-idor-bola', { role: 'assessor', target: 'https://app.example.com/' });
  assert.equal(applied.skillId, 'hunt-idor-bola');
  assert.ok(applied.workflow.length >= 4);
  assert.throws(() => applySkill('hunt-idor-bola', { role: 'coordinator' }), /not assigned/i);
  assert.throws(() => applySkill('does-not-exist'), /Unknown skill/i);
  const rec = skillsForScan({ endpoints: [{ url: 'https://app.example.com/api/users/1', kind: 'api' }], scripts: [{ url: 'app.js' }], apiKeySignals: [{ provider: 'AWS' }], cveAnalysis: { cves: [{ cve: 'CVE-2020-11023' }] } });
  assert.ok(rec.includes('hunt-idor-bola') && rec.includes('api-secret-exposure-triage') && rec.includes('cve-safeharbor-validation'));

  const badIdor = validateWithSkill('hunt-idor-bola', { title: 'IDOR', summary: 'id=1 maybe', evidence: { endpoint: '/api/users/1', snippet: 'id param' } }, {}, { mode: 'candidate' });
  assert.equal(badIdor.ok, false);
  assert.ok(badIdor.errors.some((e) => /two-account/i.test(e)));
  const goodIdor = validateWithSkill('hunt-idor-bola', { title: 'IDOR on /api/users/{id}', summary: 'Two account test: attacker session A fetched victim B object id 2 from /api/users/2', poc: 'GET /api/users/2 with attacker session; status 200 vs 403 baseline; response diff field names', evidence: { endpoint: '/api/users/2', snippet: '200 other account JSON field names' } }, {}, { mode: 'candidate' });
  assert.equal(goodIdor.ok, true, goodIdor.errors.join('; '));

  const rawSecret = validateWithSkill('api-secret-exposure-triage', { title: 'AWS key exposed', summary: 'Hardcoded AWS key in app.js', evidence: { file: 'app.js', line: 3, value: 'AKIAZ7Q2XK4M9PLM3V6T', snippet: 'AKIAZ7Q2XK4M9PLM3V6T' } }, {}, { mode: 'candidate' });
  assert.equal(rawSecret.ok, false);
  assert.ok(rawSecret.errors.some((e) => /masked/i.test(e)));
  const maskedSecret = validateWithSkill('api-secret-exposure-triage', { title: 'AWS key exposed in client bundle', summary: 'Hardcoded live AWS key in delivered app.js config; context verified', evidence: { file: 'app.js', line: 3, value: 'AKIA…3V6T', snippet: 'const k="AKIA…3V6T"' } }, {}, { mode: 'candidate' });
  assert.equal(maskedSecret.ok, true, maskedSecret.errors.join('; '));

  const cveNoReview = validateWithSkill('cve-safeharbor-validation', { title: 'CVE-2020-11023 jQuery XSS', summary: 'jQuery 3.4.1 vulnerable', evidence: { endpoint: '/search', snippet: 'marker' } }, {}, { mode: 'candidate' });
  assert.equal(cveNoReview.ok, false);
  assert.ok(cveNoReview.errors.some((e) => /verify_cve/i.test(e)));
});

test('skill tools enforce checks on candidates and expose coverage, chains and proof plans', async () => {
  const scan = {
    id: 'scan_skill', config: { target: 'https://app.example.com/' }, scripts: [], pages: [], endpoints: [{ method: 'GET', url: 'https://app.example.com/api/users/2', path: '/api/users/2', kind: 'api', tags: ['id'] }], forms: [], apiSamples: [],
    findings: [], candidates: [], leads: [{ id: 'l1', kind: 'idor-candidate', title: 'Object endpoint /api/users/{id}', priority: 'high', evidence: { endpoint: '/api/users/2' } }],
    blackboard: [], kbReferences: [], skillUsage: [], cveAnalysis: { requirements: [], candidates: [], cves: [] }, cveReviews: [], supervisionRejected: [], pocReviews: [],
  };
  const ctx = createToolContext(scan, { id: 'static-analyst', name: 'Static Analyst' }, null, (f) => { scan.findings.push(f); return { finding: f, merged: false }; }, scan.blackboard, { log: () => {} });
  const list = await ctx.run('skill_list', { role: 'static-analyst' });
  assert.match(list, /hunt-idor-bola/);
  const read = await ctx.run('skill_read', { id: 'hunt-idor-bola' });
  assert.match(read, /WORKFLOW/);
  const apply = await ctx.run('skill_apply', { id: 'hunt-idor-bola' });
  assert.match(apply, /Apply skill/);
  assert.equal(scan.skillUsage[0].skillId, 'hunt-idor-bola');
  const blocked = await ctx.run('submit_candidate', { skillId: 'hunt-idor-bola', title: 'IDOR on /api/users/{id}', category: 'access-control', summary: 'Static id guess without accounts', suggestedTest: 'Try changing id', evidence: { endpoint: '/api/users/2', snippet: 'id param' } });
  assert.match(blocked, /skill_validate failed/);
  const accepted = await ctx.run('submit_candidate', { skillId: 'hunt-idor-bola', title: 'IDOR on /api/users/{id}', category: 'access-control', severity: 'high', summary: 'Two account victim object access on /api/users/2', suggestedTest: 'Replay with attacker session against victim object id 2; compare response diff status/content-type/field names', evidence: { endpoint: '/api/users/2', snippet: '200 other user object field names (masked)' } });
  assert.match(accepted, /candidate_submitted/);
  assert.ok(scan.findings[0].tags.includes('skill:hunt-idor-bola'));
  const cov = await ctx.run('coverage_status', {});
  assert.match(cov, /COVERAGE:/);
  assert.match(cov, /access-control/);
  const chains = await ctx.run('chain_candidates', {});
  assert.match(chains, /CHAIN CANDIDATES/);
  const pp = await ctx.run('proof_plan', { findingId: scan.findings[0].id });
  assert.match(pp, /two-account|Proof plan|PROOF PLAN/i);
  const val = await ctx.run('skill_validate', { skillId: 'hunt-idor-bola', findingId: scan.findings[0].id, mode: 'candidate' });
  assert.match(val, /"ok":true/);
});

test('coverage, chains, proof plans, evidence bundles, target memory and benchmark metrics compute locally', () => {
  const scan = {
    id: 'scan_cov', config: { target: 'https://scopetest.example/' }, status: 'complete', createdAt: new Date(Date.now() - 1000).toISOString(), finishedAt: new Date().toISOString(),
    scripts: [{ url: 'https://x/app.js', content: 'x' }], pages: [{ url: 'https://x/' }], endpoints: [{ method: 'GET', url: 'https://x/api/account/2?id=2', path: '/api/account/2', kind: 'api', tags: ['id'] }],
    forms: [{ action: '/login', method: 'POST', inputs: [{ name: 'username' }, { name: 'password' }] }], apiSamples: [{ url: 'https://x/api/account/2', method: 'GET', status: 200, requestBodyPreview: '{"role":"user"}', responsePreview: '{"id":2}' }],
    requests: [{ id: 'req1', method: 'GET', url: 'https://x/api/account/2', status: 200, length: 50, at: new Date().toISOString() }], probes: [], browserActions: [], toolRuns: [], leads: [{ kind: 'idor-candidate', title: 'Object endpoint', priority: 'high' }],
    findings: [{ id: 'f1', title: 'BOLA/IDOR account access', category: 'access-control', type: 'bola-idor', severity: 'high', validation: { state: 'confirmed', method: 'read-only-probe' }, verified: true, evidence: { endpoint: 'https://x/api/account/2', file: 'https://x/api/account/2', snippet: 'other account field names' } }, { id: 'f3', title: 'Auth token stored in localStorage', category: 'secrets', type: 'token-in-storage', severity: 'medium', validation: { state: 'observed' }, verified: false, evidence: { file: 'https://x/app.js', snippet: 'localStorage auth_token' } }],
    candidates: [{ id: 'f2', title: 'DOM XSS in search', category: 'xss', type: 'dom-xss', severity: 'high', validation: { state: 'unproven' }, evidence: { file: 'https://x/app.js', snippet: 'innerHTML' } }],
    storage: { localStorage: [{ key: 'auth_token', value: 'x' }], sessionStorage: [] }, authStatus: { ok: true, configured: true }, techProfile: { technologies: [{ name: 'jQuery', version: '3.4.1' }], waf: { detected: false, providers: [] } },
    skillUsage: [{ skillId: 'hunt-idor-bola', agent: 'assessor', at: new Date().toISOString() }], blackboard: [{ kind: 'note', text: 'No vuln found on /legacy route; negative result' }], logs: [], cveAnalysis: { cves: [] }, cveReviews: [],
  };
  const cov = computeCoverage(scan);
  assert.ok(cov.coveragePct > 0 && cov.totalClasses >= 10);
  assert.ok(cov.classes.some((c) => c.id === 'access-control' && c.tested && c.valid === 1));
  assert.ok(cov.surface.skillsUsed.includes('hunt-idor-bola'));
  assert.match(formatCoverage(scan), /COVERAGE:/);
  const chains = deriveChainCandidates(scan);
  assert.ok(chains.some((c) => /chain-domxss-token-ato|chain-exposure-idor|chain-logic-auth/.test(c.id)));
  const pp = proofPlanFor(scan.findings[0]);
  assert.equal(pp.id, 'idor-bola');
  assert.match(formatProofPlan(scan.findings[0]), /two-account|request|required/i);
  const bundles = attachEvidenceBundles(scan);
  assert.ok(bundles.some((b) => b.findingId === 'f1' && b.exchanges.requests.length >= 1));
  const saved = saveTargetMemory(scan);
  assert.ok(saved && saved.routes.includes('/api/account/2'));
  const loaded = loadTargetMemory('https://scopetest.example/');
  assert.ok(loaded && loaded.scanCount >= 1 && loaded.findings.length >= 2);
  assert.match(formatTargetMemory(loaded), /PREVIOUS TARGET MEMORY/);
  try { fs.unlinkSync(path.join(MEM_DIR, 'scopetest.example.json')); } catch { }
  const metrics = computeBenchmarkMetrics({ id: 'scan_b', status: 'complete', findings: [{ id: 'f1', title: 'AWS access key ID exposed', category: 'secrets', type: 'aws-key', validation: { state: 'observed' } }, { id: 'f2', title: 'BOLA/IDOR', category: 'access-control', type: 'bola-idor', validation: { state: 'confirmed' }, verified: true }], candidates: [] }, { name: 'mini', expected: [{ label: 'aws', type: 'aws-key' }, { label: 'bola', type: 'bola-idor' }, { label: 'xss', type: 'dom-xss' }] });
  assert.equal(metrics.foundCount, 1);
  assert.equal(metrics.missedCount, 2);
  assert.equal(metrics.proofRate, 100);
  assert.ok(metrics.recall >= 33);
});
