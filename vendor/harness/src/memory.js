import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ROOT } from './store.js';

const MEM_DIR = path.join(ROOT, 'data', 'memory');

function hostOfTarget(target) {
  try { return new URL(target).hostname.toLowerCase().replace(/[^a-z0-9.-]/g, '_') || 'unknown'; } catch { return 'unknown'; }
}

function memFile(target) {
  const host = hostOfTarget(target);
  return path.join(MEM_DIR, `${host}.json`);
}

export function loadTargetMemory(target) {
  try {
    const file = memFile(target);
    if (!fs.existsSync(file)) return null;
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!raw || typeof raw !== 'object') return null;
    return raw;
  } catch { return null; }
}

function scrubText(text) {
  return String(text || '')
    .replace(/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, '[redacted]')
    .replace(/\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g, '[redacted]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, '[redacted]')
    .replace(/password\s*[:=]\s*\S+/gi, 'password=[redacted]')
    .replace(/(?:token|secret|api[_-]?key)\s*[:=]\s*\S+/gi, '[redacted]')
    .slice(0, 400);
}

export function saveTargetMemory(scan = {}) {
  const target = scan.config?.target || scan.target || '';
  if (!target) return null;
  try {
    fs.mkdirSync(MEM_DIR, { recursive: true });
    const file = memFile(target);
    const prev = (() => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } })();
    const endpoints = [...new Set([...(prev?.routes || []), ...(scan.endpoints || []).map((e) => { try { return new URL(e.url).pathname; } catch { return e.url || ''; } }).filter(Boolean)])].slice(0, 120);
    const params = [...new Set([...(prev?.params || []), ...(scan.endpoints || []).flatMap((e) => { try { return [...new URL(e.url).searchParams.keys()]; } catch { return []; } }), ...(scan.forms || []).flatMap((f) => (f.inputs || []).map((i) => i.name).filter(Boolean))])].slice(0, 160);
    const findings = (scan.findings || []).map((f) => ({ id: f.id, title: scrubText(f.title), category: f.category, type: f.type, severity: f.severity, validation: f.validation?.state || 'unproven', endpoint: scrubText(f.evidence?.endpoint || f.evidence?.file || '') })).slice(-80);
    const candidates = (scan.candidates || []).map((f) => ({ title: scrubText(f.title), category: f.category, type: f.type, severity: f.severity, validation: f.validation?.state || 'unproven' })).slice(-80);
    const rejected = [...(prev?.rejected || []), ...(scan.supervisionRejected || []).map((r) => ({ title: scrubText(r.title), type: r.type, reason: scrubText(r.reason) }))].slice(-80);
    const cves = (scan.cveReviews || []).map((r) => ({ cve: r.cve, verdict: r.verdict, reason: scrubText(r.reason), at: r.at })).slice(-60);
    const skillsUsed = [...new Set([...(prev?.skillsUsed || []), ...(scan.skillUsage || []).map((s) => s.skillId)])].slice(0, 40);
    const history = [...(prev?.history || []), { scanId: scan.id, at: new Date().toISOString(), status: scan.status, findings: (scan.findings || []).length, candidates: (scan.candidates || []).length, coveragePct: scan.coverage?.coveragePct ?? null, skillsUsed: [...new Set((scan.skillUsage || []).map((s) => s.skillId))] }].slice(-30);
    const tech = { names: [...new Set([...(prev?.tech?.names || []), ...(scan.techProfile?.technologies || []).map((t) => `${t.name}${t.version ? ` ${t.version}` : ''}`)])].slice(0, 80), waf: scan.techProfile?.waf?.providers || prev?.tech?.waf || [], auth: scan.authStatus?.ok ? 'authenticated' : scan.authStatus?.configured ? 'configured_not_confirmed' : 'public' };
    const notes = contentNotes(scan, prev);
    const data = {
      target, host: hostOfTarget(target), updatedAt: new Date().toISOString(), scanCount: (prev?.scanCount || 0) + 1,
      tech, routes: endpoints, params, findings, candidates, rejected, cves, skillsUsed, notes, history,
      deadEnds: [...new Set([...(prev?.deadEnds || []), ...(scan.blackboard || []).filter((b) => /no vuln|not vulnerable|negative|disproven|false positive|no impact/i.test(b.text || '')).map((b) => scrubText(b.text))])].slice(-40),
      wafNotes: [...new Set([...(prev?.wafNotes || []), ...(scan.logs || []).filter((l) => /403|406|429|challenge|waf/i.test(l.message || '')).slice(-8).map((l) => scrubText(l.message))])].slice(-20),
    };
    fs.writeFileSync(file, JSON.stringify(data, null, 2));
    return data;
  } catch { return null; }
}

function contentNotes(scan, prev) {
  const notes = [...(prev?.notes || [])];
  for (const b of (scan.blackboard || []).slice(-12)) {
    const t = scrubText(b.text);
    if (t && !notes.includes(t)) notes.push(t);
  }
  return notes.slice(-30);
}

export function formatTargetMemory(mem) {
  if (!mem) return '';
  const lines = [`PREVIOUS TARGET MEMORY (${mem.host || ''} — ${mem.scanCount || 0} prior scan(s), updated ${mem.updatedAt || 'n/a'}):`];
  if (mem.tech?.names?.length) lines.push(`- Known tech: ${mem.tech.names.slice(0, 20).join(' | ')}${mem.tech.waf?.length ? ` | WAF: ${mem.tech.waf.join(', ')}` : ''}`);
  if (mem.routes?.length) lines.push(`- Known routes (${mem.routes.length}): ${mem.routes.slice(-30).join(', ')}`);
  if (mem.params?.length) lines.push(`- Known params (${mem.params.length}): ${mem.params.slice(0, 40).join(', ')}`);
  if (mem.findings?.length) lines.push(`- Prior valid findings: ${mem.findings.slice(-12).map((f) => `${f.title} [${f.validation}]`).join(' | ')}`);
  if (mem.rejected?.length) lines.push(`- Previously rejected noise: ${mem.rejected.slice(-10).map((r) => `${r.title} (${r.reason})`).join(' | ')}`);
  if (mem.cves?.length) lines.push(`- CVE verdicts: ${mem.cves.slice(-10).map((c) => `${c.cve}=${c.verdict}`).join(' | ')}`);
  if (mem.deadEnds?.length) lines.push(`- Prior negative/dead ends: ${mem.deadEnds.slice(-8).join(' | ')}`);
  if (mem.notes?.length) lines.push(`- Notes: ${mem.notes.slice(-8).join(' | ')}`);
  lines.push('Use this memory to avoid repeating dead ends and to continue coverage; re-verify anything uncertain live.');
  return lines.join('\n');
}
