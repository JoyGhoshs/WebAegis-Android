import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');
const GROUND_TRUTH = path.join(ROOT, 'benchmarks', 'demo-ground-truth.json');

export function computeBenchmarkMetrics(scan = {}, groundTruth = null) {
  let gt = groundTruth;
  if (!gt) {
    try { gt = JSON.parse(fs.readFileSync(GROUND_TRUTH, 'utf8')); } catch { gt = { expected: [] }; }
  }
  const expected = Array.isArray(gt.expected) ? gt.expected : [];
  const findings = [...(scan.findings || []), ...(scan.candidates || [])];
  const valid = findings.filter((f) => f.validation?.state === 'confirmed' && f.verified === true);
  const match = (f, item) => {
    const cat = `${f.category || ''} ${f.type || ''} ${f.title || ''} ${(f.tags || []).join(' ')}`.toLowerCase();
    if (item.type) return cat.includes(String(item.type).toLowerCase());
    if (item.category && String(f.category || '').toLowerCase() === String(item.category).toLowerCase()) return true;
    if (item.re && new RegExp(item.re, 'i').test(cat)) return true;
    return false;
  };
  const found = [];
  const missed = [];
  const matchedValidIds = new Set();
  for (const item of expected) {
    const hit = valid.find((f) => !matchedValidIds.has(f.id) && match(f, item));
    if (hit) { matchedValidIds.add(hit.id); found.push({ expected: item, findingId: hit.id, title: hit.title, validation: hit.validation?.state || 'observed' }); }
    else missed.push(item);
  }
  const extraValid = valid.filter((f) => !matchedValidIds.has(f.id));
  const confirmed = valid.filter((f) => (f.validation?.state || (f.verified ? 'confirmed' : 'unproven')) === 'confirmed');
  const proofRate = valid.length ? Math.round((confirmed.length / valid.length) * 100) : 0;
  const precision = expected.length ? Math.round((found.length / Math.max(1, valid.length)) * 100) : 0;
  const recall = expected.length ? Math.round((found.length / expected.length) * 100) : 0;
  const coverage = scan.coverage?.coveragePct ?? null;
  return {
    benchmark: gt.name || 'demo', generatedAt: new Date().toISOString(), scanId: scan.id || '', status: scan.status || '',
    expectedCount: expected.length, foundCount: found.length, missedCount: missed.length,
    validFindings: valid.length, confirmedFindings: confirmed.length, candidates: (scan.candidates || []).length,
    precision, recall, proofRate, coveragePct: coverage,
    usage: scan.usage || null, durationSec: scan.createdAt && scan.finishedAt ? Math.round((Date.parse(scan.finishedAt) - Date.parse(scan.createdAt)) / 1000) : null,
    found, missed: missed.map((m) => ({ label: m.label || m.type || m.category, type: m.type, category: m.category })), extraValid: extraValid.map((f) => ({ id: f.id, title: f.title, type: f.type })),
  };
}

export function formatBenchmarkMetrics(m) {
  return [
    `# Benchmark: ${m.benchmark}`,
    `scan: ${m.scanId} | status: ${m.status} | duration: ${m.durationSec ?? '?'}s`,
    `precision: ${m.precision}% | recall: ${m.recall}% | proof-rate: ${m.proofRate}% | coverage: ${m.coveragePct ?? 'n/a'}%`,
    `expected: ${m.expectedCount} | found: ${m.foundCount} | missed: ${m.missedCount} | valid: ${m.validFindings} (${m.confirmedFindings} confirmed) | candidates: ${m.candidates}`,
    `tokens: ${m.usage?.totalTokens ?? 0} | llm calls: ${m.usage?.llmCalls ?? 0}`,
    m.missed.length ? `missed: ${m.missed.map((x) => x.label).join(', ')}` : 'missed: none',
  ].join('\n');
}
