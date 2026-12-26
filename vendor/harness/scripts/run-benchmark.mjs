import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeBenchmarkMetrics, formatBenchmarkMetrics } from '../src/benchmarks.js';

const args = process.argv.slice(2);
const getArg = (name, fallback = '') => { const i = args.indexOf(name); return i >= 0 && args[i + 1] ? args[i + 1] : fallback; };
const BASE = getArg('--base', process.env.WEBAEGIS_BASE || 'http://127.0.0.1:7788').replace(/\/+$/, '');
const write = args.includes('--write');
const cleanup = args.includes('--cleanup');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const gt = JSON.parse(fs.readFileSync(path.join(root, 'benchmarks', 'demo-ground-truth.json'), 'utf8'));
const createRes = await fetch(`${BASE}/api/scans`, {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ target: `${BASE}/demo/`, authorized: true, mode: 'offline', useBrowser: true, headless: true, maxPages: 6, maxDepth: 2, deepScan: true, maxInteractions: 8, maxLlmCalls: 48, auth: { mode: 'api-json', loginUrl: '/demo/api/login', username: 'analyst', password: 'analyst123', allowProbes: true } }),
});
if (!createRes.ok) { console.error('Failed to start scan', createRes.status, await createRes.text()); process.exit(1); }
const id = (await createRes.json()).scan.id;
let scan = null;
const deadline = Date.now() + 180000;
while (Date.now() < deadline) {
  const r = await fetch(`${BASE}/api/scans/${id}`);
  const j = await r.json();
  scan = j.scan;
  if (scan && ['complete', 'error', 'cancelled'].includes(scan.status)) break;
  await new Promise((res) => setTimeout(res, 500));
}
if (!scan) { console.error('Scan timed out'); process.exit(1); }
const metrics = computeBenchmarkMetrics(scan, gt);
metrics.findingCoverage = { valid: (scan.findings || []).length, candidates: (scan.candidates || []).length, leads: (scan.leads || []).length };
console.log(formatBenchmarkMetrics(metrics));
if (write) {
  const dir = path.join(root, 'benchmarks', 'results');
  fs.mkdirSync(dir, { recursive: true });
  const outFile = path.join(dir, `run-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  fs.writeFileSync(outFile, JSON.stringify(metrics, null, 2));
  fs.writeFileSync(outFile.replace(/\.json$/, '.md'), `# WebAegis Benchmark\n\n${formatBenchmarkMetrics(metrics)}\n`);
  console.log('WROTE', outFile);
}
if (cleanup) { await fetch(`${BASE}/api/scans/${id}`, { method: 'DELETE' }).catch(() => {}); console.log('CLEANED scan', id); }
