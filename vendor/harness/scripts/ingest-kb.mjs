#!/usr/bin/env node
// Build the WebAegis knowledge-base index (BM25) from kb/sources/**/*.md.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'kb', 'sources');
const OUT_DIR = path.join(ROOT, 'kb', 'index');
const OUT = path.join(OUT_DIR, 'index.json');

const STOP = new Set(('a an the and or of to in for on with without by from as at is are was were be been being this that these those it its into than then so if not no can could should would may might will just do does did done have has had how what when where which who why your you our we they them their he she his her also using use used via per more most other such not only own same very any each few both'.split(' ')));
const MAX_CHUNKS_PER_DOC = 14;
const CHUNK = 1150;
const MAX_CHUNKS = 14000;
// Keep the original curated sources fully indexed first; generated HackerOne KB docs are appended after them.
const SOURCE_ORDER = ['artex-skills', 'bug-hunter', 'hacktricks', 'howtohunt', 'webaegis', 'hackerone-h1'];
const sourceRank = (rel) => {
  const src = rel.split('/')[0];
  const i = SOURCE_ORDER.indexOf(src);
  return i === -1 ? SOURCE_ORDER.length : i;
};

function walk(dir, out = []) {
  // Directories with .kb-ignore are consumed by dedicated generators instead of bulk BM25 ingestion.
  if (fs.existsSync(path.join(dir, '.kb-ignore'))) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(full, out);
    else if (/\.(md|txt|markdown)$/i.test(ent.name)) out.push(full);
  }
  return out;
}

export function tokenize(text) {
  const out = [];
  const s = String(text || '').toLowerCase();
  const m = s.match(/[a-z0-9][a-z0-9_\-./]{1,40}/g);
  if (!m) return out;
  for (let t of m) {
    t = t.replace(/^[./-]+|[./-]+$/g, '');
    if (t.length < 2 || t.length > 40) continue;
    if (STOP.has(t)) continue;
    if (/^\d+$/.test(t)) continue;
    out.push(t);
    const stem = t.replace(/(ing|ed|es|s)$/i, '');
    if (stem.length >= 4 && stem !== t && !STOP.has(stem)) out.push(stem);
  }
  return out;
}

function cleanMarkdown(md) {
  let s = String(md || '');
  s = s.replace(/!\[[^\]]*\]\([^)]*\)/g, ' '); // images
  s = s.replace(/\r/g, '');
  return s;
}

function chunkMarkdown(text, title) {
  const clean = cleanMarkdown(text);
  // Prefer splitting on markdown headings; fall back to paragraphs.
  const sections = clean.split(/\n(?=#{1,4}\s)/).filter((x) => x.trim());
  const pieces = [];
  let current = '';
  const flush = () => {
    if (current.trim().length > 120) pieces.push(current.trim());
    current = '';
  };
  for (const sec of sections) {
    if (sec.length <= CHUNK) {
      if ((current + '\n\n' + sec).length > CHUNK) flush();
      current += (current ? '\n\n' : '') + sec;
    } else {
      flush();
      const paras = sec.split(/\n{2,}/);
      let buf = '';
      for (const p of paras) {
        if ((buf + '\n\n' + p).length > CHUNK) {
          if (buf.trim().length > 120) pieces.push(buf.trim());
          buf = '';
          // Split very long paragraphs
          if (p.length > CHUNK) {
            for (let i = 0; i < p.length; i += CHUNK - 120) pieces.push(p.slice(i, i + CHUNK).trim());
          } else buf = p;
        } else buf += (buf ? '\n\n' : '') + p;
      }
      if (buf.trim().length > 120) pieces.push(buf.trim());
    }
  }
  flush();
  return pieces.slice(0, MAX_CHUNKS_PER_DOC).map((p) => (p.length > 1300 ? p.slice(0, 1300) : p));
}

function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const files = walk(SRC).sort((a, b) => {
    const ra = path.relative(SRC, a).split(path.sep).join('/');
    const rb = path.relative(SRC, b).split(path.sep).join('/');
    const d = sourceRank(ra) - sourceRank(rb);
    return d !== 0 ? d : ra.localeCompare(rb);
  });
  const chunks = [];
  const sources = {};
  const docs = {};
  for (const file of files) {
    let raw;
    try { raw = fs.readFileSync(file, 'utf8'); } catch { continue; }
    if (!raw || raw.length < 80) continue;
    const rel = path.relative(SRC, file).split(path.sep).join('/');
    const source = rel.split('/')[0];
    let text = raw.slice(0, 160000);
    const h1 = text.match(/^#\s+(.+)$/m);
    let title = h1 ? h1[1].trim().slice(0, 120) : path.basename(file, path.extname(file)).replace(/[-_]+/g, ' ');
    if (text.length > 160000) text += '\n…[truncated]';
    const parts = chunkMarkdown(text, title);
    if (!parts.length) continue;
    for (const part of parts) {
      if (chunks.length >= MAX_CHUNKS) break;
      const id = chunks.length;
      chunks.push({ id, source, path: rel, title, text: part });
    }
    sources[source] = (sources[source] || 0) + 1;
    docs[rel] = title;
  }

  const postings = Object.create(null);
  const docLens = [];
  let totalLen = 0;
  const UNSAFE = new Set(['__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasownproperty', 'isprototypeof', 'propertyisenumerable', 'tolocalestring', 'tostring']);
  for (const ch of chunks) {
    // Title tokens are included in the indexed text (boosts title matches).
    const toks = tokenize(`${ch.title} ${ch.path} ${ch.text}`).filter((t) => !UNSAFE.has(t));
    docLens[ch.id] = toks.length;
    totalLen += toks.length;
    const tf = new Map();
    for (const t of toks) tf.set(t, (tf.get(t) || 0) + 1);
    for (const [t, f] of tf) {
      if (!Object.prototype.hasOwnProperty.call(postings, t)) postings[t] = [];
      postings[t].push(ch.id, f);
    }
  }
  // Drop ultra-common terms to keep the index small and discriminative.
  const N = chunks.length;
  const maxDf = Math.max(50, Math.floor(N * 0.7));
  let keptTerms = 0;
  for (const t of Object.keys(postings)) {
    const entries = postings[t].length / 2;
    if (entries > maxDf) delete postings[t];
    else keptTerms++;
  }
  const index = {
    version: 1, generatedAt: new Date().toISOString(), docCount: Object.keys(docs).length,
    sources, chunks, docLens, avgDl: chunks.length ? totalLen / chunks.length : 0, postings,
  };
  fs.writeFileSync(OUT, JSON.stringify(index));
  const mb = (fs.statSync(OUT).size / 1024 / 1024).toFixed(2);
  console.log(`KB indexed: ${Object.keys(docs).length} documents → ${chunks.length} chunks, ${keptTerms} terms, index ${mb} MB`);
  console.log('Sources:', JSON.stringify(sources));
  fs.writeFileSync(path.join(OUT_DIR, 'meta.json'), JSON.stringify({ generatedAt: index.generatedAt, docCount: index.docCount, chunkCount: chunks.length, sources, terms: keptTerms }, null, 2));
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('ingest-kb.mjs')) {
  main();
}
