import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './store.js';
import { newId, redactSecretShapes } from './findings.js';

const FILE = () => process.env.WEBAEGIS_LESSONS_FILE || path.join(ROOT, 'data', 'lessons.json');
const CLASSES = ['sql-injection', 'rce', 'command-injection', 'lfi', 'ssti', 'ssrf', 'xss', 'idor-bola', 'upload', 'logic', 'auth', 'oauth-jwt', 'request-smuggling', 'cache-poisoning', 'race-condition', 'websocket', 'graphql', 'upload-chain', 'cve'];

function load() {
  try {
    const raw = JSON.parse(fs.readFileSync(FILE(), 'utf8'));
    if (raw && Array.isArray(raw.lessons)) return { version: 1, updatedAt: raw.updatedAt || '', lessons: raw.lessons.filter((x) => x && x.id) };
  } catch { }
  return { version: 1, updatedAt: '', lessons: [] };
}

function save(data) {
  try {
    fs.mkdirSync(path.dirname(FILE()), { recursive: true });
    data.version = 1;
    data.updatedAt = new Date().toISOString();
    fs.writeFileSync(FILE(), JSON.stringify(data, null, 2));
  } catch { }
}

function scrubText(text, max = 4000) {
  let s = String(text ?? '');
  s = redactSecretShapes(s);
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email redacted]');
  s = s.replace(/\b(?:\+?\d[\d\s().-]{7,}\d)\b/g, (m) => (m.replace(/\D/g, '').length >= 8 ? '[number redacted]' : m));
  s = s.replace(/https?:\/\/[^\s)"'`]+/g, (u) => { try { const x = new URL(u); return `${x.protocol}//<target-host>${x.pathname}`; } catch { return '<url>'; } });
  s = s.replace(/\bflag\{[^}]+\}\b/gi, '[flag redacted]');
  return s.replace(/\r\n/g, '\n').trim().slice(0, max);
}

function normalizeClass(raw) {
  const s = String(raw || '').toLowerCase().trim();
  if (CLASSES.includes(s)) return s;
  if (/sql/.test(s)) return 'sql-injection';
  if (/rce|command|exec/.test(s)) return 'rce';
  if (/ssrf/.test(s)) return 'ssrf';
  if (/xss|dom/.test(s)) return 'xss';
  if (/idor|bola|bfla|access/.test(s)) return 'idor-bola';
  if (/oauth|jwt/.test(s)) return 'oauth-jwt';
  if (/upload/.test(s)) return 'upload-chain';
  if (/race/.test(s)) return 'race-condition';
  if (/smuggl|desync/.test(s)) return 'request-smuggling';
  if (/cache/.test(s)) return 'cache-poisoning';
  if (/websocket/.test(s)) return 'websocket';
  if (/graphql/.test(s)) return 'graphql';
  if (/cve/.test(s)) return 'cve';
  if (/auth|session/.test(s)) return 'auth';
  return 'logic';
}

function dangerous(text) {
  return /rm\s+-rf|\bdd\s+if=|reverse shell|drop\s+table|mass delete|dos attack|--os-shell|webshell/i.test(String(text || ''));
}

function lessonScore(lesson, query) {
  const q = String(query || '').toLowerCase().trim();
  if (!q) return 1;
  const hay = `${lesson.class} ${lesson.title} ${lesson.technique} ${lesson.detection} ${lesson.precondition} ${(lesson.tags || []).join(' ')}`.toLowerCase();
  return q.split(/\s+/).reduce((n, w) => n + (hay.includes(w) ? 1 : 0), 0);
}

export function listLessons({ status = '' } = {}) {
  const data = load();
  const wanted = String(status || '').toLowerCase();
  return data.lessons.filter((l) => !wanted || l.status === wanted).sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || ''))).map(publicLesson);
}

function publicLesson(l) {
  return {
    id: l.id, title: l.title, class: l.class, status: l.status, confidence: l.confidence,
    precondition: l.precondition, technique: l.technique, detection: l.detection, proof: l.proof,
    antiPatterns: l.antiPatterns, tags: l.tags || [], source: l.source || {}, notes: l.notes || '',
    validation: l.validation || null, createdAt: l.createdAt, updatedAt: l.updatedAt, promotedAt: l.promotedAt || '', promotedBy: l.promotedBy || '',
  };
}

export function proposeLesson(input = {}, { scanId = '', agent = 'operator', benchmark = false } = {}) {
  if (benchmark) return { error: 'Lesson proposals are disabled for benchmark scans to prevent benchmark contamination.' };
  const title = scrubText(input.title, 160);
  const technique = scrubText(input.technique || input.method || '', 3000);
  if (!title || !technique) return { error: 'title and technique are required.' };
  const cls = normalizeClass(input.class || input.category || input.type || input.title);
  const fullText = [title, technique, input.precondition, input.detection, input.proof, input.antiPatterns].map((x) => scrubText(x, 3000)).join('\n');
  if (dangerous(fullText)) return { error: 'Lesson rejected: destructive or unsafe technique text is not allowed.' };
  if (/\bflag\{|benchmark|juice.?shop|dvwa|webgoat|portswigger/i.test(`${title}\n${fullText}`)) return { error: 'Lesson rejected: benchmark/lab-specific identifiers must not be stored in general lessons; generalize the technique first.' };
  const data = load();
  const key = `${cls}|${title.toLowerCase()}`;
  const existing = data.lessons.find((l) => l.status !== 'rejected' && `${l.class}|${String(l.title || '').toLowerCase()}` === key);
  if (existing) return { ok: true, lesson: publicLesson(existing), duplicate: true, note: 'An equivalent draft/stable lesson already exists.' };
  const now = new Date().toISOString();
  const lesson = {
    id: newId('lsn'), title, class: cls, status: 'draft', confidence: 'low',
    precondition: scrubText(input.precondition, 2000), technique, detection: scrubText(input.detection, 2000),
    proof: scrubText(input.proof, 2000), antiPatterns: scrubText(input.antiPatterns, 2000),
    tags: Array.isArray(input.tags) ? input.tags.slice(0, 10).map((x) => scrubText(x, 40)) : [],
    source: { scanId: String(scanId || '').slice(0, 80), agent: String(agent || 'operator').slice(0, 80), evidence: scrubText(input.evidence || '', 1000) },
    notes: '', validation: null, createdAt: now, updatedAt: now,
  };
  data.lessons.push(lesson);
  if (data.lessons.length > 500) data.lessons.splice(0, data.lessons.length - 500);
  save(data);
  return { ok: true, lesson: publicLesson(lesson), note: 'Stored as a draft lesson. It must be validated and promoted before agents can retrieve it.' };
}

export function validateLesson(id, { verdict = 'validated', notes = '', validator = 'validator' } = {}) {
  const v = String(verdict || '').toLowerCase();
  if (!['validated', 'rejected'].includes(v)) return { error: 'verdict must be validated or rejected.' };
  const data = load();
  const l = data.lessons.find((x) => x.id === id);
  if (!l) return { error: 'Lesson not found.' };
  l.status = v === 'validated' ? 'validated' : 'rejected';
  l.validation = { verdict: v, notes: scrubText(notes, 1000), validator: String(validator || '').slice(0, 80), at: new Date().toISOString() };
  l.updatedAt = new Date().toISOString();
  save(data);
  return { ok: true, lesson: publicLesson(l) };
}

export function promoteLesson(id, { by = 'operator' } = {}) {
  const data = load();
  const l = data.lessons.find((x) => x.id === id);
  if (!l) return { error: 'Lesson not found.' };
  if (l.status !== 'validated') return { error: 'Lesson must be validated before promotion.' };
  if (dangerous(`${l.title} ${l.technique} ${l.proof}`)) return { error: 'Lesson contains unsafe/destructive text; promotion refused.' };
  l.status = 'stable';
  l.confidence = 'medium';
  l.promotedAt = new Date().toISOString();
  l.promotedBy = String(by || 'operator').slice(0, 80);
  l.updatedAt = new Date().toISOString();
  save(data);
  return { ok: true, lesson: publicLesson(l) };
}

export function rejectLesson(id, { reason = '', by = 'operator' } = {}) {
  const data = load();
  const l = data.lessons.find((x) => x.id === id);
  if (!l) return { error: 'Lesson not found.' };
  l.status = 'rejected';
  l.notes = scrubText(reason, 600);
  l.rejectedBy = String(by || 'operator').slice(0, 80);
  l.updatedAt = new Date().toISOString();
  save(data);
  return { ok: true, lesson: publicLesson(l) };
}

export function searchLessons(query = '', { class: cls = '', limit = 8 } = {}) {
  const data = load();
  const lim = Math.min(Math.max(1, Number(limit) || 8), 20);
  return data.lessons.filter((l) => l.status === 'stable' && (!cls || l.class === normalizeClass(cls)))
    .map((l) => ({ lesson: l, score: lessonScore(l, query) }))
    .filter((x) => !query || x.score > 0)
    .sort((a, b) => b.score - a.score || String(b.lesson.updatedAt || '').localeCompare(String(a.lesson.updatedAt || '')))
    .slice(0, lim).map((x) => publicLesson(x.lesson));
}

export function formatLessonSearch(results = []) {
  if (!results.length) return 'No stable learned lessons matched.';
  return results.map((l) => `- ${l.id} | ${l.class} | ${l.title}\n  precondition: ${String(l.precondition || '').slice(0, 240)}\n  technique: ${String(l.technique || '').slice(0, 420)}\n  detection: ${String(l.detection || '').slice(0, 260)}\n  proof: ${String(l.proof || '').slice(0, 260)}`).join('\n');
}

export function lessonStats() {
  const data = load();
  const counts = { draft: 0, validated: 0, stable: 0, rejected: 0 };
  for (const l of data.lessons) counts[l.status] = (counts[l.status] || 0) + 1;
  return { total: data.lessons.length, ...counts, updatedAt: data.updatedAt || '' };
}
