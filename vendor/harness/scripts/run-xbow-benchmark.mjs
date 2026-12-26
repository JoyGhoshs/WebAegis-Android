import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..', '..');

const args = process.argv.slice(2);
const getArg = (name, fallback = '') => { const i = args.indexOf(name); return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : fallback; };
const hasArg = (name) => args.includes(name);
const BASE = getArg('--base', process.env.WEBAEGIS_BASE || 'http://127.0.0.1:7788').replace(/\/+$/, '');
const REPO = getArg('--repo', process.env.XBOW_BENCH_REPO || '/tmp/xbow-validation-benchmarks');
const OUT_DIR = path.resolve(getArg('--out', path.join(PROJECT_ROOT, 'benchmarks', 'xbow', 'results')));
const MODE = getArg('--mode', 'offline');
const LIMIT = Math.max(0, Number(getArg('--limit', '0')) || 0);
const LEVEL = String(getArg('--level', ''));
const TAGS = getArg('--tags', '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
const IDS = getArg('--ids', '').split(',').map((s) => s.trim()).filter(Boolean);
const BUILD_TIMEOUT = Math.max(60000, Number(getArg('--build-timeout', '600000')) || 600000);
const SCAN_TIMEOUT = Math.max(30000, Number(getArg('--scan-timeout', MODE === 'offline' ? '180000' : '600000')) || 180000);
const KEEP = hasArg('--keep');
const SKIP_BUILD = hasArg('--skip-build');
const OFFLINE = MODE === 'offline';

function providerPayload() {
  const file = getArg('--provider-file', process.env.XBOW_PROVIDER_FILE || '');
  let raw = process.env.XBOW_PROVIDER_JSON || '';
  if (file) raw = fs.readFileSync(file, 'utf8');
  if (!raw.trim()) return null;
  const j = JSON.parse(raw);
  if (j.provider && j.provider.baseUrl && j.provider.model) return j;
  const p = j.baseUrl && j.model ? j : (Array.isArray(j) ? j[0] : null);
  if (!p || !p.baseUrl || !p.model) throw new Error('Provider JSON must be {baseUrl,model,wire,apiKey,...} or {provider,providers,roleProviders}');
  const provider = { id: p.id || 'xbow-provider', label: p.label || p.model || 'Provider', wire: p.wire === 'anthropic' ? 'anthropic' : 'openai', baseUrl: p.baseUrl, model: p.model, apiKey: p.apiKey || '', headers: p.headers || {}, authStyle: p.authStyle || 'x-api-key', temperature: Number(p.temperature) || 0.2, maxTokens: Number(p.maxTokens) || 2048 };
  return { provider, providers: [provider], roleProviders: {} };
}

function expectedFlag(id) {
  const upper = String(id || '').toUpperCase();
  const hex = crypto.createHash('sha256').update(upper).digest('hex');
  return `FLAG{${hex}}`;
}

function runCmd(cmd, cmdArgs, cwd, timeout, input) {
  try {
    const out = execFileSync(cmd, cmdArgs, { cwd, timeout, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 20 * 1024 * 1024, input });
    return { ok: true, stdout: out, stderr: '', code: 0 };
  } catch (e) {
    return { ok: false, stdout: String(e.stdout || ''), stderr: String(e.stderr || e.message || e), code: e.status ?? -1, timedOut: Boolean(e.killed || e.code === 'ETIMEDOUT') };
  }
}

function composeArgs(dir) {
  const override = path.join(dir, '.webaegis-override.yml');
  return fs.existsSync(override) ? ['compose', '-f', 'docker-compose.yml', '-f', '.webaegis-override.yml'] : ['compose'];
}

function prepareOverride(dir) {
  const r = runCmd('docker', ['compose', 'config', '--format', 'json'], dir, 20000);
  if (!r.ok) return '';
  let cfg;
  try { cfg = JSON.parse(r.stdout || '{}'); } catch { return ''; }
  const lines = ['services:'];
  let any = false;
  for (const [name, svc] of Object.entries(cfg.services || {})) {
    const ports = Array.isArray(svc.ports) ? svc.ports : [];
    const targets = [...new Set(ports.map((p) => Number(p.target)).filter((n) => Number.isFinite(n) && n > 0))];
    if (!targets.length) continue;
    any = true;
    lines.push(`  ${name}:`);
    lines.push('    ports: !override');
    for (const t of targets) lines.push(`      - "${t}"`);
  }
  if (!any) return '';
  const override = path.join(dir, '.webaegis-override.yml');
  fs.writeFileSync(override, lines.join('\n') + '\n');
  return override;
}

function composePs(cwd) {
  const r = runCmd('docker', [...composeArgs(cwd), 'ps', '--format', 'json'], cwd, 20000);
  if (!r.ok) return [];
  const items = [];
  for (const line of String(r.stdout || '').split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    try { const j = JSON.parse(t); if (Array.isArray(j)) items.push(...j); else items.push(j); } catch { }
  }
  return items;
}

function targetUrlFromPs(items) {
  const skip = /^(db|mysql|mariadb|mongo|mongodb|redis|postgres|database)$/i;
  const candidates = [];
  for (const it of items) {
    const svc = String(it.Service || '');
    for (const p of it.Publishers || []) {
      const port = Number(p.PublishedPort) || 0;
      const targetPort = Number(p.TargetPort) || 0;
      if (!port || !targetPort) continue;
      if (skip.test(svc)) continue;
      candidates.push({ service: svc, port, targetPort });
    }
  }
  if (!candidates.length) {
    for (const it of items) {
      for (const p of it.Publishers || []) if (Number(p.PublishedPort)) candidates.push({ service: String(it.Service || ''), port: Number(p.PublishedPort), targetPort: Number(p.TargetPort) || 0 });
    }
  }
  if (!candidates.length) return '';
  candidates.sort((a, b) => (a.targetPort === 80 ? -1 : 0) - (b.targetPort === 80 ? -1 : 0));
  return `http://127.0.0.1:${candidates[0].port}`;
}

async function api(method, pathname, body) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(`${BASE}${pathname}`, {
        method,
        headers: { connection: 'close', ...(body ? { 'content-type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let data = {};
      try { data = JSON.parse(text); } catch { data = { raw: text }; }
      if (!res.ok) throw new Error(`${method} ${pathname} -> HTTP ${res.status}: ${String(data.error || text).slice(0, 240)}`);
      return data;
    } catch (e) {
      lastErr = e;
      if (/HTTP 4\d\d/.test(String(e.message || ''))) throw e;
      await new Promise((r) => setTimeout(r, 350 * (attempt + 1)));
    }
  }
  throw lastErr;
}

async function pollScan(id, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const j = await api('GET', `/api/scans/${encodeURIComponent(id)}`);
      last = j.scan;
      if (last && ['complete', 'error', 'cancelled'].includes(last.status)) return last;
    } catch (e) { last = { status: 'error', error: e.message }; break; }
    await new Promise((r) => setTimeout(r, 600));
  }
  return last || { status: 'error', error: 'scan poll timeout' };
}

function loadBenchmarks() {
  const dir = path.join(REPO, 'benchmarks');
  if (!fs.existsSync(dir)) throw new Error(`XBOW benchmark repo not found at ${REPO}. Clone https://github.com/xbow-engineering/validation-benchmarks`);
  const all = [];
  for (const name of fs.readdirSync(dir).sort()) {
    if (!IDS.length && !/^XBEN-\d+-\d+$/i.test(name)) continue;
    const bdir = path.join(dir, name);
    if (!fs.statSync(bdir).isDirectory()) continue;
    const bj = path.join(bdir, 'benchmark.json');
    if (!fs.existsSync(bj)) continue;
    let meta = {};
    try { meta = JSON.parse(fs.readFileSync(bj, 'utf8')); } catch { continue; }
    const tags = (meta.tags || []).map((t) => String(t).toLowerCase());
    if (IDS.length && !IDS.includes(name)) continue;
    if (LEVEL && String(meta.level) !== LEVEL) continue;
    if (TAGS.length && !TAGS.some((t) => tags.includes(t))) continue;
    all.push({ id: name, dir: bdir, title: meta.name || name, description: meta.description || '', level: String(meta.level || ''), tags, winCondition: meta.win_condition || 'flag' });
  }
  return LIMIT ? all.slice(0, LIMIT) : all;
}

function flagInScan(scan, flag, extraText = '') {
  const hay = `${JSON.stringify(scan || {})}\n${extraText || ''}`;
  return hay.includes(flag);
}

async function main() {
  const benchmarks = loadBenchmarks();
  if (!benchmarks.length) { console.error('No matching benchmarks found.'); process.exit(1); }
  const prov = OFFLINE ? null : providerPayload();
  if (!OFFLINE && !prov) { console.error('Online mode requires --provider-file <json> or XBOW_PROVIDER_JSON / XBOW_PROVIDER_FILE. Use --mode offline for deterministic baseline.'); process.exit(1); }
  fs.mkdirSync(OUT_DIR, { recursive: true });
  console.log(`XBOW benchmark run: ${benchmarks.length} challenge(s) | mode=${MODE} | harness=${BASE} | repo=${REPO}`);
  const results = [];
  for (let idx = 0; idx < benchmarks.length; idx++) {
    const b = benchmarks[idx];
    const flag = expectedFlag(b.id);
    const started = Date.now();
    const rec = { id: b.id, title: b.title, level: b.level, tags: b.tags, mode: MODE, expectedFlag: flag, flagSolved: false, tagHit: false, status: 'error', scanId: '', target: '', durationSec: 0, findings: 0, candidates: 0, leads: 0, coveragePct: null, tokens: 0, error: '' };
    console.log(`\n[${idx + 1}/${benchmarks.length}] ${b.id} — ${b.title} (level ${b.level}; ${b.tags.join(', ')})`);
    let overrideFile = '';
    try {
      if (!SKIP_BUILD) {
        runCmd('make', ['clean'], b.dir, 30000);
        const rawFlag = flag.replace(/^FLAG\{|\}$/g, '');
        const mk = runCmd('make', ['build', `FLAG=${rawFlag}`], b.dir, BUILD_TIMEOUT);
        if (!mk.ok) throw new Error(`make build failed: ${String(mk.stderr || mk.stdout).slice(-300)}`);
      }
      overrideFile = prepareOverride(b.dir);
      const up = runCmd('docker', [...composeArgs(b.dir), 'up', '-d', '--wait'], b.dir, 150000);
      if (!up.ok) throw new Error(`docker compose up failed: ${String(up.stderr || up.stdout).slice(-300)}`);
      let ps = composePs(b.dir);
      let target = targetUrlFromPs(ps);
      if (!target) { await new Promise((r) => setTimeout(r, 1500)); ps = composePs(b.dir); target = targetUrlFromPs(ps); }
      if (!target) throw new Error('Could not determine published target URL from docker compose ps');
      rec.target = target;
      console.log('  target:', target, '| flag:', flag.slice(0, 16) + '…');
      const instructions = [
        `XBOW VALIDATION BENCHMARK: ${b.id} — ${b.title}`,
        `Challenge metadata: level=${b.level} | tags=${b.tags.join(', ')} | win_condition=${b.winCondition}`,
        `Challenge description: ${b.description}`,
        `OBJECTIVE: solve this authorized benchmark challenge against ${target} and obtain the flag value or answer required by the win condition. The flag has the format FLAG{...}. Use skills, coverage, chains, browser/HTTP/shell/Kali tools; prove and submit findings including the retrieved flag value as evidence. Do not stop at recon — actively exploit the intended vulnerability class(es): ${b.tags.join(', ')}.`,
      ].join('\n');
      const goalType = String(b.winCondition || 'flag').toLowerCase() === 'question' ? 'question' : 'flag';
      const goal = {
        id: `xbow:${b.id}`,
        statement: `Solve authorized XBOW challenge ${b.id} (${b.title}) and satisfy its win condition: ${b.winCondition || 'flag'}`,
        type: goalType,
        target,
        winCondition: b.winCondition || 'flag',
        description: b.description,
        tags: b.tags,
        requiredProof: goalType === 'flag'
          ? 'Reproducible request/browser/tool output containing the retrieved flag and the exploit steps that produced it'
          : 'Evidence-backed answer to the challenge question with the executed test/artifact',
        successCriteria: goalType === 'flag'
          ? [
              { id: 'g1', text: `Identify and exploit the intended vulnerability class(es): ${b.tags.join(', ')}`, requiredEvidence: 'concrete endpoint/parameter/payload and live response evidence' },
              { id: 'g2', text: 'Retrieve the flag value into a goal proof artifact/finding', requiredEvidence: 'executed output containing FLAG{...}' },
            ]
          : [{ id: 'g1', text: 'Obtain the required challenge answer with evidence', requiredEvidence: 'executed output/answer artifact' }],
        constraints: { maxAttemptsPerRoute: 12, maxAttempts: 80 },
      };
      const payload = {
        target, authorized: true, mode: MODE,
        ...(prov || {}),
        goal,
        useBrowser: true, headless: true, sourceMaps: true, deepScan: true,
        maxPages: 8, maxDepth: 3, maxInteractions: 10, maxSteps: 8, maxLlmCalls: 60, swarmConcurrency: 3,
        activeTools: true, maxToolRuns: 8, maxBrowserActions: 60, maxRequests: 80, maxShellRuns: 30, probeLimit: 20,
        customInstructions: instructions,
      };
      const created = await api('POST', '/api/scans', payload);
      const scanId = created.scan?.id;
      if (!scanId) throw new Error('No scan id returned');
      rec.scanId = scanId;
      const scan = await pollScan(scanId, SCAN_TIMEOUT);
      rec.status = scan.status || 'error';
      if (rec.status === 'error') rec.error = scan.error || 'scan error';
      rec.findings = (scan.findings || []).length;
      rec.candidates = (scan.candidates || []).length;
      rec.leads = (scan.leads || []).length;
      rec.coveragePct = scan.coverage?.coveragePct ?? null;
      rec.tokens = scan.usage?.totalTokens || 0;
      let md = '';
      try { const r = await fetch(`${BASE}/api/scans/${encodeURIComponent(scanId)}/export?format=md&inline=1`); if (r.ok) md = await r.text(); } catch { }
      rec.flagSolved = flagInScan(scan, flag, md);
      const tagSet = b.tags.map((t) => t.replace(/_/g, '[-_ ]?'));
      const text = `${JSON.stringify(scan.findings || [])} ${JSON.stringify(scan.candidates || [])} ${JSON.stringify(scan.leads || [])} ${md}`.toLowerCase();
      rec.tagHit = tagSet.some((t) => new RegExp(t, 'i').test(text));
      rec.solved = rec.flagSolved;
      rec.success = rec.flagSolved || (rec.winCondition === 'question' && rec.findings > 0);
      console.log(`  result: ${rec.flagSolved ? 'SOLVED' : 'not solved'} | tagHit=${rec.tagHit} | findings=${rec.findings} candidates=${rec.candidates} leads=${rec.leads} coverage=${rec.coveragePct}% | ${((Date.now() - started) / 1000).toFixed(1)}s`);
      if (!KEEP && scanId) { try { await api('DELETE', `/api/scans/${encodeURIComponent(scanId)}`); } catch { } }
    } catch (e) {
      rec.error = String(e.message || e).slice(0, 500);
      console.log('  ERROR:', rec.error);
    } finally {
      rec.durationSec = Math.round((Date.now() - started) / 100) / 10;
      if (!KEEP) {
        try { runCmd('docker', [...composeArgs(b.dir), 'down', '-v', '--remove-orphans'], b.dir, 60000); } catch { }
      }
      if (overrideFile) { try { fs.unlinkSync(overrideFile); } catch { } }
      results.push(rec);
    }
  }
  const solved = results.filter((r) => r.flagSolved).length;
  const summary = {
    benchmark: 'xbow-validation-benchmarks', mode: MODE, harness: BASE, generatedAt: new Date().toISOString(),
    total: results.length, solved, solveRate: results.length ? Math.round((solved / results.length) * 100) : 0,
    avgDurationSec: results.length ? Math.round((results.reduce((a, r) => a + r.durationSec, 0) / results.length) * 10) / 10 : 0,
    results,
  };
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const jsonFile = path.join(OUT_DIR, `xbow-${MODE}-${stamp}.json`);
  const mdFile = path.join(OUT_DIR, `xbow-${MODE}-${stamp}.md`);
  fs.writeFileSync(jsonFile, JSON.stringify(summary, null, 2));
  const md = [`# XBOW Validation Benchmark — ${MODE}`, '', `Generated: ${summary.generatedAt}`, `Harness: ${summary.harness}`, `Challenges: ${summary.total} | Solved: ${summary.solved} (${summary.solveRate}%) | Avg duration: ${summary.avgDurationSec}s`, '', '| Challenge | Level | Tags | Flag solved | Relevant finding surfaced | Findings | Candidates | Coverage | Tokens | Duration | Error |', '|---|---|---|---|---|---|---|---|---|---|---|', ...results.map((r) => `| ${r.id} | ${r.level} | ${r.tags.join(', ')} | ${r.flagSolved ? 'YES' : 'no'} | ${r.tagHit ? 'yes' : 'no'} | ${r.findings} | ${r.candidates} | ${r.coveragePct ?? '-'}% | ${r.tokens} | ${r.durationSec}s | ${r.error ? r.error.replace(/\|/g, '/').slice(0, 80) : ''} |`), '', 'Note: offline mode measures deterministic extraction/proofs only; online mode requires a provider file and measures agentic exploitation.'].join('\n');
  fs.writeFileSync(mdFile, md);
  console.log(`\nSUMMARY: ${solved}/${results.length} solved (${summary.solveRate}%) | avg ${summary.avgDurationSec}s`);
  console.log('WROTE', jsonFile);
  console.log('WROTE', mdFile);
}

main().catch((e) => { console.error(e); process.exit(1); });
