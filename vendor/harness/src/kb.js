import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const INDEX_FILE = path.join(ROOT, 'kb', 'index', 'index.json');
const META_FILE = path.join(ROOT, 'kb', 'index', 'meta.json');
const SOURCES_DIR = path.join(ROOT, 'kb', 'sources');
const TEXT_EXT = /\.(md|markdown|txt|json|ya?ml|csv)$/i;

const STOP = new Set(('a an the and or of to in for on with without by from as at is are was were be been being this that these those it its into than then so if not no can could should would may might will just do does did done have has had how what when where which who why your you our we they them their he she his her also using use used via per more most other such not only own same very any each few both'.split(' ')));

let cache = null;

function tokenize(text) {
  const out = [];
  const s = String(text || '').toLowerCase();
  const m = s.match(/[a-z0-9][a-z0-9_\-./]{1,40}/g);
  if (!m) return out;
  for (let t of m) {
    t = t.replace(/^[./-]+|[./-]+$/g, '');
    if (t.length < 2 || t.length > 40 || STOP.has(t)) continue;
    if (/^\d+$/.test(t)) continue;
    out.push(t);
    const stem = t.replace(/(ing|ed|es|s)$/i, '');
    if (stem.length >= 4 && stem !== t && !STOP.has(stem)) out.push(stem);
  }
  return out;
}

export function loadKb() {
  if (cache) return cache;
  if (!fs.existsSync(INDEX_FILE)) {
    throw new Error('Knowledge base index not built. Run: node scripts/ingest-kb.mjs');
  }
  const raw = fs.readFileSync(INDEX_FILE, 'utf8');
  cache = JSON.parse(raw);
  return cache;
}

export function kbAvailable() {
  return fs.existsSync(INDEX_FILE);
}

export function kbStatus() {
  try {
    const idx = loadKb();
    const meta = fs.existsSync(META_FILE) ? JSON.parse(fs.readFileSync(META_FILE, 'utf8')) : null;
    return {
      available: true,
      documents: idx.docCount,
      chunks: idx.chunks.length,
      terms: Object.keys(idx.postings).length,
      sources: idx.sources,
      generatedAt: idx.generatedAt,
      meta,
      recipe: 'HowToHunt + HackTricks + ARTEX skills + Claude-BugHunter + WebAegis playbooks + HackerOne h1-* report playbooks/case index (BM25 RAG, built-in)',
    };
  } catch (e) {
    return { available: false, error: String(e.message || e) };
  }
}

// Lightweight BM25 retrieval over the built-in KB.
export function kbSearch(query, { topK = 5, source = '', minScore = 0.2 } = {}) {
  const q = String(query || '').trim();
  if (!q) return [];
  const idx = loadKb();
  const terms = [...new Set(tokenize(q))];
  if (!terms.length) return [];
  const N = idx.chunks.length;
  const avgdl = idx.avgDl || 1;
  const k1 = 1.5;
  const b = 0.75;
  const scores = new Map();
  for (const t of terms) {
    const p = idx.postings[t];
    if (!p) continue;
    const df = p.length / 2;
    const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
    const weight = t.length >= 5 ? 1.15 : 1.0;
    for (let i = 0; i < p.length; i += 2) {
      const id = p[i];
      const tf = p[i + 1];
      const dl = idx.docLens[id] || avgdl;
      const sc = weight * idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (dl / avgdl))));
      scores.set(id, (scores.get(id) || 0) + sc);
    }
  }
  // Phrase/exact bonus for title matches.
  const qLower = q.toLowerCase();
  const out = [];
  for (const [id, sc] of scores) {
    const ch = idx.chunks[id];
    if (!ch) continue;
    if (source && ch.source !== source) continue;
    let s = sc;
    if (ch.title && qLower.length >= 4 && (ch.title.toLowerCase().includes(qLower) || qLower.includes(ch.title.toLowerCase()))) s *= 1.35;
    if (s >= minScore) out.push({ id, source: ch.source, path: ch.path, title: ch.title, text: ch.text, score: Math.round(s * 1000) / 1000 });
  }
  out.sort((a, b) => b.score - a.score);
  return out.slice(0, Math.min(Math.max(1, topK), 15));
}

export function formatKbResults(results) {
  if (!results.length) return 'No knowledge-base matches. Try broader/simpler keywords, kb_read({path:"..."}) on a known source path, or skill_list/skill_read for playbook guidance.';
  const rows = results.map((r, i) => `[${i + 1}] chunk_id=${r.id} (${r.source}) ${r.title} — ${r.path} (score ${r.score})\n${String(r.text).replace(/\s+/g, ' ').slice(0, 900)}`).join('\n\n');
  return `${rows}\n\nRead any hit in full with kb_read({id:${results[0].id}}) or search/read its source file with kb_read({path:"${results[0].path}", query:"..."}).`;
}

function sanitizeKbPath(p) {
  const s = String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!s || s.startsWith('/') || /^[A-Za-z]:/.test(s) || s.split('/').some((seg) => seg === '..' || seg === '')) return '';
  return s;
}

// Read a KB document in full (or filtered/paged) by chunk id or source-relative path.
export function kbRead({ id, path: p, query = '', offset = 0, limit = 120 } = {}) {
  const idx = loadKb();
  let chunk = null;
  const hasId = id !== undefined && id !== null && String(id).trim() !== '';
  if (hasId) {
    const n = Number(id);
    if (!Number.isInteger(n) || n < 0 || n >= idx.chunks.length) return { error: `Unknown knowledge-base chunk id '${String(id)}'. Use a chunk_id from kb_search.` };
    chunk = idx.chunks[n];
  }
  const rel = sanitizeKbPath(chunk?.path || p);
  if (!rel) return { error: hasId ? 'Chunk has no readable source path.' : 'path is required (source-relative path from kb_search, e.g. "hackerone-h1/playbooks/h1-xss.md").' };
  if (!TEXT_EXT.test(rel)) return { error: 'Only text/markdown knowledge-base files can be read.' };
  const base = path.resolve(SOURCES_DIR);
  const target = path.resolve(base, rel);
  if (!target.startsWith(base + path.sep)) return { error: 'Invalid knowledge-base path.' };
  const q = String(query || '').trim();
  const lim = Math.min(Math.max(1, Number(limit) || 120), 400);
  if (!fs.existsSync(target)) {
    if (chunk) return { path: rel, chunkId: chunk.id, totalLines: 1, lines: [chunk.text], note: 'Source file unavailable; returning stored chunk text.' };
    return { error: `Knowledge-base file not found: ${rel}` };
  }
  const lines = fs.readFileSync(target, 'utf8').split(/\r?\n/);
  const total = lines.length;
  let shown, start, end;
  if (q) {
    const matched = lines.filter((l) => l.toLowerCase().includes(q.toLowerCase()));
    shown = matched.slice(0, lim);
    start = 0; end = shown.length;
    return {
      path: rel, chunkId: chunk?.id, query: q, totalLines: total, matchedLines: matched.length,
      lines: shown, truncated: matched.length > shown.length,
      hint: matched.length > shown.length ? 'Refine the query or add a more specific keyword.' : 'End of matches.',
    };
  }
  start = Math.min(Math.max(0, Number(offset) || 0), Math.max(0, total - 1));
  end = start + lim;
  shown = lines.slice(start, Math.min(end, total));
  return {
    path: rel, chunkId: chunk?.id, totalLines: total, startLine: start + 1, endLine: start + shown.length,
    lines: shown, truncated: end < total,
    hint: end < total ? `Use offset=${start + shown.length} to read more or query="..." to search this file.` : 'End of file.',
  };
}

export function formatKbRead(result) {
  if (!result || result.error) return result?.error || 'No knowledge-base document.';
  const head = `KB FILE ${result.path} (${result.startLine ? `lines ${result.startLine}-${result.endLine}` : 'matches'}${result.query ? `, query "${result.query}"` : ''}) of ${result.totalLines} lines${result.chunkId !== undefined ? ` · chunk_id=${result.chunkId}` : ''}`;
  return [head, '', ...result.lines, '', result.note || '', result.hint || ''].filter((x, i, arr) => x !== '' || (i > 0 && arr[i - 1] !== '')).join('\n').trim();
}

export { tokenize };
