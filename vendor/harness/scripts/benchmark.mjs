#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const arg = (name, fallback = '') => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const base = arg('base', 'http://127.0.0.1:7788').replace(/\/+$/, '');
const casesFile = arg('cases', 'scripts/benchmark-cases.json');
const outDir = arg('out', 'data/benchmarks');
const mode = arg('mode', '');
const keep = args.includes('--keep');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function api(method, p, body) {
  const res = await fetch(base + p, { method, headers: body ? { 'content-type': 'application/json' } : undefined, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${method} ${p} -> HTTP ${res.status}: ${data.error || data.message || 'request failed'}`);
  return data;
}
async function waitScan(id, timeoutMs = 180000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const { scan } = await api('GET', `/api/scans/${encodeURIComponent(id)}`);
    if (['complete', 'error', 'cancelled'].includes(scan.status)) return scan;
    await sleep(500);
  }
  throw new Error(`scan ${id} timed out`);
}

const rawCases = JSON.parse(fs.readFileSync(casesFile, 'utf8'));
const cases = Array.isArray(rawCases) ? rawCases : rawCases.cases || [];
const results = [];
for (const c of cases) {
  const target = String(c.target || '').replace('{base}', base);
  const started = Date.now();
  let scan = null;
  let error = '';
  try {
    const payload = {
      target, authorized: true, mode: mode || c.mode || 'offline',
      useBrowser: c.useBrowser !== false, deepScan: c.deepScan !== false,
      maxPages: c.maxPages || 8, maxDepth: c.maxDepth || 2, maxSteps: c.maxSteps || 4,
      auth: c.auth, scopeInclude: c.scopeInclude, scopeExclude: c.scopeExclude, benchmark: true,
    };
    const created = await api('POST', '/api/scans', payload);
    scan = await waitScan(created.scan.id, c.timeoutMs || 180000);
  } catch (e) { error = String(e.message || e); }
  const elapsedMs = Date.now() - started;
  const findings = scan?.findings || [];
  const candidates = scan?.candidates || [];
  const leads = scan?.leads || [];
  const types = [...new Set(findings.map((f) => f.type || f.category))];
  const confirmed = findings.filter((f) => f.validation?.state === 'confirmed' && f.verified === true);
  const rootKeys = findings.map((f) => `${f.category || ''}|${(() => { try { return new URL(f.evidence?.endpoint || f.evidence?.file || '').pathname; } catch { return f.evidence?.endpoint || f.evidence?.file || ''; } })()}|${String(f.title || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().slice(0, 40)}`);
  const duplicateFindings = rootKeys.length - new Set(rootKeys).size;
  const expected = c.expected || {};
  const expectedTypes = Array.isArray(expected.types) ? expected.types : [];
  const missingTypes = expectedTypes.filter((t) => !findings.some((f) => `${f.type || ''} ${f.category || ''} ${f.title || ''}`.toLowerCase().includes(String(t).toLowerCase())));
  const unwantedTypes = (expected.notTypes || []).filter((t) => findings.some((f) => `${f.type || ''} ${f.category || ''} ${f.title || ''}`.toLowerCase().includes(String(t).toLowerCase())));
  const minValid = Number(expected.minValid ?? 0);
  const maxCandidates = expected.maxCandidates !== undefined ? Number(expected.maxCandidates) : null;
  const pass = !error && (!expectedTypes.length || !missingTypes.length) && !unwantedTypes.length && confirmed.length >= minValid && (maxCandidates === null || candidates.length <= maxCandidates);
  const row = {
    name: c.name || target, target, scanId: scan?.id || '', status: scan?.status || 'error', error: scan?.error || error,
    elapsedMs, findings: findings.length, confirmedFindings: confirmed.length, duplicateFindings, candidates: candidates.length, leads: leads.length, types,
    expectedTypes, missingTypes, unwantedTypes, pass,
    usage: scan?.usage || null,
    stats: scan?.stats || null,
    importCount: (scan?.toolImports || []).length,
  };
  if (scan?.id && !keep) { try { await api('DELETE', `/api/scans/${encodeURIComponent(scan.id)}`); } catch { } }
  results.push(row);
  console.log(`${pass ? 'PASS' : 'FAIL'} ${row.name} | valid=${row.confirmedFindings}/${minValid} candidates=${row.candidates} time=${(elapsedMs / 1000).toFixed(1)}s types=${types.join(',') || 'none'}${missingTypes.length ? ` missing=${missingTypes.join(',')}` : ''}${row.error ? ` error=${row.error}` : ''}`);
}

const summary = {
  generatedAt: new Date().toISOString(), base, caseCount: results.length,
  passed: results.filter((r) => r.pass).length, failed: results.filter((r) => !r.pass).length,
  totalMs: results.reduce((n, r) => n + r.elapsedMs, 0),
  totalLlmTokens: results.reduce((n, r) => n + (r.usage?.totalTokens || 0), 0),
  totalDuplicateFindings: results.reduce((n, r) => n + (r.duplicateFindings || 0), 0),
  cases: results,
};
fs.mkdirSync(outDir, { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const jsonFile = path.join(outDir, `benchmark-${stamp}.json`);
fs.writeFileSync(jsonFile, JSON.stringify(summary, null, 2));
const md = [`# WebAegis Benchmark ${summary.generatedAt}`, '', `Base: ${base}`, '', `Passed: ${summary.passed}/${summary.caseCount}`, '', '| Case | Pass | Valid | Candidates | Leads | Time (s) | Types | Missing |', '|---|---|---|---|---|---|---|---|', ...results.map((r) => `| ${r.name} | ${r.pass ? 'yes' : 'no'} | ${r.confirmedFindings} | ${r.candidates} | ${r.leads} | ${(r.elapsedMs / 1000).toFixed(1)} | ${r.types.join(', ')} | ${r.missingTypes.join(', ')} |`)].join('\n');
const mdFile = path.join(outDir, `benchmark-${stamp}.md`);
fs.writeFileSync(mdFile, md + '\n');
console.log(`\nSummary: ${summary.passed}/${summary.caseCount} passed; total ${(summary.totalMs / 1000).toFixed(1)}s; LLM tokens ${summary.totalLlmTokens}`);
console.log(`Wrote ${jsonFile} and ${mdFile}`);
process.exit(summary.failed ? 1 : 0);
