import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { maskSecret } from './findings.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PATTERN_FILE = path.resolve(__dirname, '..', 'patterns', 'api-keys', 'api-keys.json');
let compiled = null;

function compilePatterns() {
  if (compiled) return compiled;
  let data = { patterns: [] };
  try { data = JSON.parse(fs.readFileSync(PATTERN_FILE, 'utf8')); } catch { data = { patterns: [] }; }
  const out = [];
  for (const p of data.patterns || []) {
    if (!p || typeof p.regex !== 'string' || !p.regex) continue;
    try {
      const flags = `${String(p.flags || '').replace(/g/g, '')}g`;
      out.push({ ...p, re: new RegExp(p.regex, flags) });
    } catch { /* skip invalid pattern */ }
  }
  compiled = { source: data.source || '', note: data.note || '', patterns: out };
  return compiled;
}

export function getApiKeyPatterns() {
  return compilePatterns().patterns.map(({ re, ...p }) => p);
}

function lineNumberAt(text, index) {
  let n = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

function lineAt(text, index) {
  const start = text.lastIndexOf('\n', Math.max(0, index - 1)) + 1;
  let end = text.indexOf('\n', index);
  if (end < 0) end = text.length;
  return text.slice(start, end);
}

function hashValue(v) {
  return crypto.createHash('sha1').update(String(v)).digest('hex').slice(0, 12);
}

export function scanTextForApiKeySignals(text, source, sourceType = 'script', { maxPerPattern = 20, maxSignals = 300 } = {}) {
  const body = String(text || '');
  if (!body) return [];
  const { patterns } = compilePatterns();
  const out = [];
  const seen = new Set();
  const capped = body.slice(0, 900000);
  for (const p of patterns) {
    const re = new RegExp(p.re, p.flags.includes('g') ? p.flags : `${p.flags}g`);
    let m;
    let count = 0;
    while ((m = re.exec(capped)) !== null) {
      const raw = String(m[0] || '');
      if (!raw) { if (re.lastIndex === m.index) re.lastIndex++; continue; }
      const line = lineNumberAt(capped, m.index);
      const masked = maskSecret(raw, 4, 4);
      const key = `${p.id}|${source}|${line}|${masked}`;
      if (!seen.has(key)) {
        seen.add(key);
        const rawLine = lineAt(capped, m.index);
        const maskedLine = rawLine.replace(raw, masked).trim().slice(0, 260);
        out.push({
          id: `aks_${out.length + 1}`, patternId: p.id, provider: p.provider || 'Generic', name: p.name || p.id,
          severity: p.severity || 'medium', confidence: p.confidence || 'medium', description: p.description || '',
          source, sourceType, line, masked, hash: hashValue(raw), snippet: maskedLine,
          status: 'raw_signal_unverified',
        });
      }
      count++;
      if (count >= maxPerPattern || out.length >= maxSignals) break;
    }
    if (out.length >= maxSignals) break;
  }
  return out;
}

export function extractApiKeySignals({ scripts = [], pages = [], apiSamples = [] } = {}) {
  const signals = [];
  const seen = new Set();
  const pushAll = (list) => {
    for (const s of list) {
      const key = `${s.patternId}|${s.source}|${s.line}|${s.masked}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (signals.length >= 400) break;
      signals.push({ ...s, id: `aks_${signals.length + 1}` });
    }
  };
  for (const sc of scripts || []) {
    const content = String(sc.content || '');
    if (!content) continue;
    pushAll(scanTextForApiKeySignals(content, sc.url || sc.id || 'script', sc.kind === 'inline' ? 'inline-script' : 'script'));
    if (signals.length >= 400) break;
  }
  for (const p of pages || []) {
    const html = String(p.html || '');
    if (!html) continue;
    pushAll(scanTextForApiKeySignals(html, p.url || p.finalUrl || 'page', 'html'));
    if (signals.length >= 400) break;
  }
  for (const s of apiSamples || []) {
    const preview = `${s.requestBodyPreview || ''}\n${s.responsePreview || ''}`;
    if (!preview.trim()) continue;
    pushAll(scanTextForApiKeySignals(preview, s.url || 'api-sample', 'api-sample'));
    if (signals.length >= 400) break;
  }
  return signals.slice(0, 400);
}

export function formatApiKeySignals(signals = [], limit = 30) {
  if (!signals.length) return 'No API key regex signals matched in captured scripts, pages or API samples.';
  const lines = [`API KEY REGEX SIGNALS (masked raw signals from API-Key-regex patterns; NOT findings — agents must verify context/validity and create candidates only if meaningful):`];
  for (const s of signals.slice(0, limit)) {
    lines.push(`- ${s.id} | ${s.provider} | ${s.name} (${s.patternId}) | ${s.severity} | ${s.source}:${s.line} | ${s.masked} | ${s.snippet}`);
  }
  if (signals.length > limit) lines.push(`… ${signals.length - limit} more signal(s)`);
  return lines.join('\n');
}
