import { hostMatchesPattern, urlMatchesPattern } from './scope.js';

const MAX_PATTERNS = 80;
const MAX_PATTERN_LENGTH = 300;
const MAX_REPORT_TEXT = 4000;

const REPORT_DEFAULTS = {
  title: '',
  client: '',
  preparedBy: '',
  assessmentType: 'Web Application',
  scopeNotes: '',
  includeCandidates: true,
  includeLeads: true,
  includeSurface: true,
  includeMethodology: true,
  includeScreenshots: true,
};

function changeId() {
  return `sc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
}

function targetParts(scan) {
  const raw = String(scan?.config?.target || scan?.target || '').trim();
  try {
    const u = new URL(raw);
    return { host: u.hostname.toLowerCase(), origin: u.origin, url: u.href };
  } catch {
    return { host: '', origin: '', url: raw };
  }
}

export function normalizeScopePattern(raw) {
  const p = String(raw ?? '').trim().replace(/\s+/g, ' ');
  if (!p) return { error: 'Scope pattern is empty.' };
  if (p.length > MAX_PATTERN_LENGTH) return { error: `Scope pattern is too long (max ${MAX_PATTERN_LENGTH} characters).` };
  if (/[\u0000-\u001f]/.test(p)) return { error: 'Scope pattern contains control characters.' };
  const lower = p.toLowerCase();
  const broad = lower === '*' || lower === '.*' || lower === '^.*' || lower === '^.*$' || lower === '/*' || lower === '/.*'
    || /^(?:https?:\/\/)?\*(?:\/.*)?$/.test(lower)
    || /^\*\.?[a-z0-9-]+$/.test(lower);
  if (broad) return { error: `Scope pattern '${p}' is too broad. Use a specific host, wildcard subdomain (e.g. *.example.com) or URL pattern.` };
  return { pattern: p };
}

export function normalizeScopePatterns(input) {
  const list = Array.isArray(input)
    ? input
    : (typeof input === 'string' ? input.split(/\r?\n/) : []);
  const patterns = [];
  const errors = [];
  for (const raw of list) {
    const res = normalizeScopePattern(raw);
    if (res.error) { if (String(raw ?? '').trim()) errors.push(res.error); continue; }
    if (!patterns.some((x) => x.toLowerCase() === res.pattern.toLowerCase())) patterns.push(res.pattern);
    if (patterns.length >= MAX_PATTERNS) break;
  }
  return { patterns, errors };
}

export function ensureScopeConfig(scan) {
  if (!scan || typeof scan !== 'object') return { scopeInclude: [], scopeExclude: [] };
  scan.config = scan.config && typeof scan.config === 'object' ? scan.config : {};
  if (!Array.isArray(scan.config.scopeInclude)) scan.config.scopeInclude = [];
  if (!Array.isArray(scan.config.scopeExclude)) scan.config.scopeExclude = [];
  if (!Array.isArray(scan.scopeChanges)) scan.scopeChanges = [];
  return { scopeInclude: scan.config.scopeInclude, scopeExclude: scan.config.scopeExclude };
}

export function getReportConfig(scan) {
  const raw = scan?.config?.report && typeof scan.config.report === 'object' ? scan.config.report : {};
  const out = { ...REPORT_DEFAULTS };
  for (const key of ['title', 'client', 'preparedBy', 'assessmentType', 'scopeNotes']) {
    if (typeof raw[key] === 'string') out[key] = raw[key].slice(0, key === 'scopeNotes' ? MAX_REPORT_TEXT : 300);
  }
  for (const key of ['includeCandidates', 'includeLeads', 'includeSurface', 'includeMethodology', 'includeScreenshots']) {
    if (typeof raw[key] === 'boolean') out[key] = raw[key];
  }
  return out;
}

export function updateReportConfig(scan, patch = {}, { by = 'operator' } = {}) {
  ensureScopeConfig(scan);
  const cur = getReportConfig(scan);
  const next = { ...cur };
  const input = patch && typeof patch === 'object' ? patch : {};
  for (const key of ['title', 'client', 'preparedBy', 'assessmentType', 'scopeNotes']) {
    if (input[key] !== undefined) {
      const val = String(input[key] ?? '').replace(/\r\n/g, '\n').trim();
      next[key] = val.slice(0, key === 'scopeNotes' ? MAX_REPORT_TEXT : 300);
    }
  }
  for (const key of ['includeCandidates', 'includeLeads', 'includeSurface', 'includeMethodology', 'includeScreenshots']) {
    if (input[key] !== undefined) next[key] = input[key] === true || input[key] === 'true' || input[key] === 'on';
  }
  scan.config.report = next;
  scan.reportConfigMeta = { updatedAt: new Date().toISOString(), updatedBy: String(by || 'operator').slice(0, 80) };
  return { ok: true, report: next, meta: scan.reportConfigMeta };
}

function recordChange(scan, action, patterns, meta = {}) {
  ensureScopeConfig(scan);
  const rec = {
    id: changeId(),
    action,
    patterns: patterns.map(String).slice(0, MAX_PATTERNS),
    reason: String(meta.reason || '').slice(0, 400),
    agent: String(meta.agent || meta.source || 'operator').slice(0, 80),
    source: String(meta.source || 'operator').slice(0, 80),
    at: new Date().toISOString(),
  };
  scan.scopeChanges.push(rec);
  if (scan.scopeChanges.length > 120) scan.scopeChanges.splice(0, scan.scopeChanges.length - 120);
  return rec;
}

function eq(a, b) {
  return String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();
}

function removeExactInPlace(arr, pattern) {
  let removed = 0;
  for (let i = arr.length - 1; i >= 0; i--) {
    if (eq(arr[i], pattern)) { arr.splice(i, 1); removed++; }
  }
  return removed;
}

function probeForPattern(pattern) {
  const p = String(pattern || '').trim();
  if (/^https?:\/\//i.test(p)) {
    try { const u = new URL(p); return { url: u.href, host: u.hostname.toLowerCase() }; } catch { return { url: '', host: '' }; }
  }
  if (p.includes('/')) return { url: '', host: '' };
  if (p.startsWith('*.')) return { url: '', host: p.slice(2).toLowerCase() };
  if (/^[A-Za-z0-9.-]+(?::\d+)?$/.test(p)) return { url: `https://${p}/`, host: p.replace(/:\d+$/, '').toLowerCase() };
  return { url: '', host: '' };
}

function coveredBy(patterns, pattern) {
  const probe = probeForPattern(pattern);
  return patterns.some((inc) => {
    if (eq(inc, pattern)) return true;
    if (probe.host && hostMatchesPattern(inc, probe.host)) return true;
    if (probe.url && urlMatchesPattern(inc, probe.url)) return true;
    return false;
  });
}

export function addScopePatterns(scan, input, meta = {}) {
  ensureScopeConfig(scan);
  const parsed = normalizeScopePatterns(input);
  if (!parsed.patterns.length) return { error: parsed.errors[0] || 'No valid scope pattern provided.' };
  const added = [];
  const existing = [];
  const unexcluded = [];
  const include = scan.config.scopeInclude;
  const exclude = scan.config.scopeExclude;
  for (const p of parsed.patterns) {
    if (!include.some((x) => eq(x, p))) { include.push(p); added.push(p); } else existing.push(p);
    for (let i = exclude.length - 1; i >= 0; i--) {
      if (eq(exclude[i], p)) { const hit = exclude[i]; exclude.splice(i, 1); unexcluded.push(hit); }
    }
  }
  const changed = added.length > 0 || unexcluded.length > 0;
  if (changed) recordChange(scan, 'add_scope', [...added, ...unexcluded], meta);
  return {
    ok: true,
    action: 'add_scope',
    changed,
    added,
    existing,
    unexcluded,
    skipped: parsed.errors,
    scopeInclude: [...include],
    scopeExclude: [...exclude],
    note: changed
      ? `Added ${added.length} in-scope pattern(s)${unexcluded.length ? ` and removed ${unexcluded.length} matching exclusion(s)` : ''}. Active scope updated immediately.`
      : 'Patterns were already present; scope unchanged.',
  };
}

export function removeScopePatterns(scan, input, meta = {}) {
  ensureScopeConfig(scan);
  const parsed = normalizeScopePatterns(input);
  if (!parsed.patterns.length) return { error: parsed.errors[0] || 'No valid scope pattern provided.' };
  const include = scan.config.scopeInclude;
  const exclude = scan.config.scopeExclude;
  const removed = [];
  const excluded = [];
  const notFound = [];
  for (const p of parsed.patterns) {
    const removedCount = removeExactInPlace(include, p);
    if (removedCount > 0) removed.push(p);
    if (coveredBy(include, p)) {
      if (!exclude.some((x) => eq(x, p))) { exclude.push(p); excluded.push(p); }
    } else if (removedCount === 0) {
      notFound.push(p);
    }
  }
  const changed = removed.length > 0 || excluded.length > 0;
  if (changed) recordChange(scan, 'remove_scope', [...removed, ...excluded], meta);
  return {
    ok: true,
    action: 'remove_scope',
    changed,
    removed,
    excluded,
    notFound,
    skipped: parsed.errors,
    scopeInclude: [...include],
    scopeExclude: [...exclude],
    note: changed
      ? `Removed ${removed.length} in-scope pattern(s)${excluded.length ? `; added ${excluded.length} exclusion(s) because a remaining wildcard still covered the target` : ''}. Active scope updated immediately.`
      : (notFound.length ? 'No matching in-scope pattern was found. Use get_auth_context or the Configuration tab to view current scope.' : 'No scope change was necessary.'),
  };
}

export function setScopeConfig(scan, { scopeInclude, scopeExclude } = {}, meta = {}) {
  ensureScopeConfig(scan);
  const include = scan.config.scopeInclude;
  const exclude = scan.config.scopeExclude;
  const nextInclude = Array.isArray(scopeInclude) ? normalizeScopePatterns(scopeInclude) : null;
  const nextExclude = Array.isArray(scopeExclude) ? normalizeScopePatterns(scopeExclude) : null;
  if (nextInclude?.errors?.length && !nextInclude.patterns.length) return { error: nextInclude.errors[0] };
  if (nextExclude?.errors?.length && !nextExclude.patterns.length) return { error: nextExclude.errors[0] };
  const added = [];
  const removed = [];
  if (nextInclude) {
    const wanted = nextInclude.patterns;
    for (const cur of [...include]) {
      if (!wanted.some((p) => eq(p, cur))) { removeExactInPlace(include, cur); removed.push(cur); }
    }
    for (const p of wanted) {
      if (!include.some((x) => eq(x, p))) { include.push(p); added.push(p); }
    }
  }
  if (nextExclude) {
    exclude.splice(0, exclude.length, ...nextExclude.patterns);
  }
  const skipped = [...(nextInclude?.errors || []), ...(nextExclude?.errors || [])];
  if (added.length || removed.length) recordChange(scan, 'update_scope', [...added, ...removed], meta);
  return {
    ok: true,
    changed: Boolean(added.length || removed.length || nextExclude),
    added,
    removed,
    skipped,
    scopeInclude: [...include],
    scopeExclude: [...exclude],
  };
}

export function scopeSnapshot(scan) {
  ensureScopeConfig(scan);
  return {
    target: scan.config?.target || scan.target || '',
    scopeInclude: [...scan.config.scopeInclude],
    scopeExclude: [...scan.config.scopeExclude],
    report: getReportConfig(scan),
    accounts: (Array.isArray(scan.config?.accounts) ? scan.config.accounts : []).map((a) => ({ label: String(a?.label || ''), role: String(a?.role || ''), configured: true })),
    scopeChanges: [...scan.scopeChanges].slice(-20),
  };
}
