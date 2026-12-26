import crypto from 'node:crypto';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

export const SEVERITY_META = {
  critical: { label: 'Critical', color: '#ff4d6d', priority: 'P1', range: '$2,000 – $20,000+', cvss: '9.0–10.0' },
  high: { label: 'High', color: '#ff8a3d', priority: 'P2', range: '$500 – $5,000', cvss: '7.0–8.9' },
  medium: { label: 'Medium', color: '#ffd166', priority: 'P3', range: '$150 – $1,500', cvss: '4.0–6.9' },
  low: { label: 'Low', color: '#38bdf8', priority: 'P4', range: '$50 – $500', cvss: '0.1–3.9' },
  info: { label: 'Info', color: '#94a3b8', priority: 'P5', range: '$0 – $250', cvss: '0.0' },
};

export const CATEGORY_META = {
  secrets: { label: 'Secrets', color: '#ff4d6d' },
  xss: { label: 'XSS / Client-side', color: '#ff8a3d' },
  auth: { label: 'Auth & Access', color: '#c084fc' },
  api: { label: 'API Surface', color: '#22d3ee' },
  config: { label: 'Config & Infra', color: '#facc15' },
  'supply-chain': { label: 'Supply Chain', color: '#4ade80' },
  endpoints: { label: 'Endpoints', color: '#60a5fa' },
  'access-control': { label: 'Access Control', color: '#f472b6' },
  logic: { label: 'Business Logic', color: '#fb923c' },
};

export const CVSS_BASELINE = {
  xss: { score: 6.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  'open-redirect': { score: 4.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N' },
  cwe_601: { score: 4.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N' },
  'prototype-pollution': { score: 5.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N' },
  cors: { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N' },
  'access-control': { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' },
  logic: { score: 6.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N' },
  secrets: { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
  'source-map': { score: 5.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  storage: { score: 4.7, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  headers: { score: 3.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N' },
  cookies: { score: 3.7, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  supply: { score: 5.4, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N' },
  graphql: { score: 5.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  default: { score: 5.0, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N' },
};

export function sha1(value) {
  return crypto.createHash('sha1').update(String(value)).digest('hex');
}

export function newId(prefix = 'f') {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

// Validation states:
//  confirmed  — an active proof/PoC executed successfully (browser proof, read-only probe, agent probe)
//  observed   — directly observed by the crawl/code inspection (header, storage, response field, literal)
//  unproven   — static hypothesis without an executed PoC (candidate, NOT a valid finding yet)
//  failed     — proof was attempted and did not reproduce (candidate, NOT a valid finding)
export const VALIDATION_RANK = { failed: 0, unproven: 1, observed: 2, confirmed: 3 };

// STRICT PROOF RULE: a valid finding requires explicit confirmation (validation.state === 'confirmed')
// backed by verified=true after an executed proof/agent check with a concrete impact statement.
// Heuristic/static/crawler observations are ALWAYS candidates until an agent verifies impact live.
export function isValidFinding(f) {
  if (!f) return false;
  return f.validation?.state === 'confirmed' && f.verified === true;
}

export function stateLabel(f) {
  const st = f?.validation?.state;
  if (st) return st;
  return f?.verified === true ? 'confirmed' : 'unproven';
}
export function validationRank(f) {
  const st = f?.validation?.state;
  return VALIDATION_RANK[st] ?? (f?.verified ? 3 : 0);
}

function inferValidation(input) {
  const given = input.validation && typeof input.validation === 'object' ? input.validation : null;
  const state = given?.state;
  if (state === 'confirmed') {
    if (input.verified === true || given.verified === true) {
      return { ...given, state: 'confirmed', method: given.method || 'agent-verified', note: given.note || '' };
    }
    return { ...given, state: 'unproven', method: given.method || 'pending-proof', note: 'Confirmation requires verified=true with an executed matching proof/impact check; kept as candidate.' };
  }
  if (state === 'failed' || state === 'unproven' || state === 'infra_blocked' || state === 'deferred') return { ...given, state, method: given.method || '' };
  if (state === 'observed') {
    return {
      ...given, state: 'unproven', method: given.method || 'heuristic-observation',
      note: `Observed heuristic/static signal - CANDIDATE only until an agent verifies exploitability/impact with an executed proof and submits a confirmed finding.${given.note ? ` (${given.note})` : ''}`,
    };
  }
  if (input.verified === true) return { state: 'confirmed', method: given?.method || 'agent-verified', note: given?.note || '' };
  return {
    state: 'unproven', method: given?.method || 'heuristic-candidate',
    note: 'Heuristic/static detection - CANDIDATE only until an agent verifies impact with an executed proof and submits a confirmed finding.',
  };
}

export function normalizeSeverity(value) {
  const s = String(value || '').toLowerCase().trim();
  if (SEVERITIES.includes(s)) return s;
  if (s === 'informational') return 'info';
  if (s === 'moderate') return 'medium';
  return 'medium';
}

export function maskSecret(value) {
  const v = String(value ?? '');
  if (v.length <= 8) return v.slice(0, 2) + '…';
  if (v.length <= 14) return `${v.slice(0, 3)}…${v.slice(-3)}`;
  return `${v.slice(0, 4)}…${v.slice(-4)}`;
}

// Known credential shapes are always masked in snippets/reports, even if they belong to a different finding.
const SECRET_SHAPES = /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b|\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b|\bglpat-[A-Za-z0-9_-]{16,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}\b|\bAIza[0-9A-Za-z_-]{30,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\b(?:hf_|npm_|dop_v1_|lin_api_|sk-ant-)[A-Za-z0-9_-]{20,}\b|\bpypi-[A-Za-z0-9_-]{40,}\b|\bwhsec_[A-Za-z0-9]{20,}\b|\bkey-[0-9a-f]{32}\b/g;

export function redactSecretShapes(text) {
  return String(text || '').replace(SECRET_SHAPES, (m) => maskSecret(m));
}

export function bountyFor(severity, category) {
  const meta = SEVERITY_META[severity] || SEVERITY_META.info;
  const context = {
    secrets: 'Credential exposure in client-side assets',
    xss: 'Client-side injection / DOM XSS',
    config: 'Security misconfiguration',
    auth: 'Authentication or access-control weakness',
    api: 'API attack-surface exposure',
    supply: 'Vulnerable or outdated dependency',
    endpoints: 'Attack-surface discovery',
    'access-control': 'Broken access control / authorization',
    logic: 'Business-logic or feature-abuse weakness',
  }[category] || 'Security finding';
  return {
    priority: meta.priority,
    range: meta.range,
    note: `${context}. Typical bug-bounty estimate only — actual payout depends on the program, scope and demonstrated impact.`,
  };
}

export function cvssFor(key, fallbackScore = 5.0) {
  const base = CVSS_BASELINE[key];
  if (base) return { ...base };
  return { score: fallbackScore, vector: CVSS_BASELINE.default.vector };
}

export function makeFinding(input) {
  const severity = normalizeSeverity(input.severity);
  const category = input.category || 'config';
  const cvss = input.cvss?.vector
    ? { score: Number(input.cvss.score) || CVSS_BASELINE.default.score, vector: input.cvss.vector }
    : cvssFor(input.cvssKey || category, CVSS_BASELINE[category]?.score ?? 5.0);

  const evidenceFile = input.evidence?.file || input.evidence?.scriptUrl || input.evidence?.endpoint || '';
  const evidenceLine = Number.isInteger(input.evidence?.line) ? input.evidence.line : 0;

  // Never leave raw secret material inside evidence snippets (UI, LLM tool output, reports).
  const rawValue = String(input.evidence?.value || '');
  const maskedValue = rawValue ? maskSecret(rawValue) : '';
  let safeSnippet = String(input.evidence?.snippet || '');
  if (rawValue && rawValue.length >= 6) {
    safeSnippet = safeSnippet.split(rawValue).join(maskedValue);
  }
  if (category === 'secrets') safeSnippet = redactSecretShapes(safeSnippet);
  if (/(?:^|-)private-key$|gcp-service-account/.test(input.type || '') || /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(rawValue)) {
    const header = rawValue.split('\n')[0].slice(0, 48);
    safeSnippet = `${header}…\n[key body redacted — ${rawValue.length} bytes of key material]`;
  }

  const fingerprint = input.fingerprint || sha1([
    category,
    input.type || input.title,
    evidenceFile.replace(/[?#].*$/, ''),
    input.evidence?.key || (evidenceLine ? `L${evidenceLine}` : ''),
  ].join('|'));

  const validation = inferValidation({ ...input, type: input.type || '' });

  const finding = {
    id: input.id || `f_${fingerprint.slice(0, 10)}`,
    fingerprint,
    title: String(input.title || 'Untitled finding').trim(),
    category,
    type: input.type || '',
    severity,
    confidence: input.confidence || 'medium',
    verified: validation.state === 'confirmed',
    validation,
    status: input.status || 'open',
    cwe: input.cwe || '',
    cvss,
    bounty: {
      ...bountyFor(severity, category),
      ...(input.bounty || {}),
    },
    summary: input.summary || '',
    impact: input.impact || '',
    evidence: {
      file: evidenceFile,
      line: evidenceLine,
      column: input.evidence?.column || 0,
      snippet: safeSnippet,
      value: rawValue,
      masked: maskedValue,
      sink: input.evidence?.sink || '',
      source: input.evidence?.source || '',
      param: input.evidence?.param || '',
      endpoint: input.evidence?.endpoint || '',
      key: input.evidence?.key || '',
    },
    poc: input.poc || '',
    stepsToReproduce: Array.isArray(input.stepsToReproduce) ? input.stepsToReproduce.map(String).slice(0, 20) : (input.stepsToReproduce ? String(input.stepsToReproduce).slice(0, 4000) : ''),
    detectionMethodology: input.detectionMethodology ? String(input.detectionMethodology).slice(0, 4000) : '',
    requestEvidence: input.requestEvidence || null,
    responseEvidence: input.responseEvidence || null,
    occurrences: Math.max(1, Math.trunc(Number(input.occurrences) || 1)),
    occurrencesList: Array.isArray(input.occurrencesList) ? input.occurrencesList.slice(-30) : [],
    mergedFrom: Array.isArray(input.mergedFrom) ? input.mergedFrom.slice(-50) : [],
    screenshots: Array.isArray(input.screenshots) ? input.screenshots.slice(0, 20) : [],
    remediation: input.remediation || '',
    references: Array.isArray(input.references) ? input.references : [],
    tags: Array.isArray(input.tags) ? input.tags : [],
    source: input.source || 'static',
    agent: input.agent || null,
    llm: input.llm || null,
    createdAt: input.createdAt || new Date().toISOString(),
    updatedAt: input.updatedAt || '',
    updatedBy: input.updatedBy || '',
  };
  return finding;
}

export function findingLine(f) {
  return f.evidence?.line || 0;
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sev = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    if (sev !== 0) return sev;
    const conf = { confirmed: 4, high: 3, medium: 2, low: 1 }[b.confidence] || 0;
    const confA = { confirmed: 4, high: 3, medium: 2, low: 1 }[a.confidence] || 0;
    if (conf !== confA) return conf - confA;
    return (a.title || '').localeCompare(b.title || '');
  });
}

export function severityCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

export function normalizeTitle(title) {
  return String(title || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

export function titlesSimilar(a, b) {
  const na = normalizeTitle(a);
  const nb = normalizeTitle(b);
  if (!na || !nb) return false;
  if (na === nb) return true;
  const ta = new Set(na.split(' ').filter((w) => w.length > 2));
  const tb = new Set(nb.split(' ').filter((w) => w.length > 2));
  if (!ta.size || !tb.size) return false;
  let inter = 0;
  for (const w of ta) if (tb.has(w)) inter++;
  return inter / Math.max(ta.size, tb.size) >= 0.7;
}

export function findingsAreDuplicate(a, b) {
  if (a.fingerprint && b.fingerprint && a.fingerprint === b.fingerprint) return true;
  const fa = (a.evidence?.file || '').replace(/[?#].*$/, '');
  const fb = (b.evidence?.file || '').replace(/[?#].*$/, '');
  const sameFile = Boolean(fa && fb && fa === fb);
  // A script analysed from its bundle and from its source-map original (synthetic sourcemap:// URL) is the same code base.
  const mapRelated = Boolean(
    (fa.startsWith('sourcemap://') && fb && fa.includes(fb.replace(/^https?:\/\//, ''))) ||
    (fb.startsWith('sourcemap://') && fa && fb.includes(fa.replace(/^https?:\/\//, ''))),
  );
  const la = findingLine(a);
  const lb = findingLine(b);
  const nearLine = sameFile && Boolean(la && lb) && Math.abs(la - lb) <= 4;
  const sameValue = Boolean(a.evidence?.value && b.evidence?.value && a.evidence.value === b.evidence.value);
  const sameEndpoint = Boolean(a.evidence?.endpoint && b.evidence?.endpoint && a.evidence.endpoint === b.evidence.endpoint);
  const sameType = Boolean(a.type && b.type && a.type === b.type);
  const agentish = String(a.type || '').startsWith('agent-') || String(b.type || '').startsWith('agent-') || String(a.source || '').startsWith('agent:') || String(b.source || '').startsWith('agent:');

  // Secrets: different credential types/values must never merge just because boilerplate titles look alike.
  if (a.category === 'secrets' || b.category === 'secrets') {
    if (a.category !== b.category) return false;
    if (sameValue) return true;
    if (!nearLine) return false;
    if (sameType) return true;
    if (agentish) return titlesSimilar(a.title, b.title);
    return false;
  }

  if (a.category !== b.category) {
    const related = [['secrets', 'auth'], ['api', 'endpoints'], ['config', 'api']];
    if (!related.some(([x, y]) => (a.category === x && b.category === y) || (a.category === y && b.category === x))) {
      return false;
    }
  }
  // An agent-submitted DOM XSS reported at the same line as a postMessage handler finding is the same issue.
  const pair = [a.type, b.type].sort().join('|');
  if (nearLine && agentish && (pair === 'dom-xss|postmessage-no-origin' || pair === 'dom-xss-eval|postmessage-no-origin')) return true;

  // Client-side injection flows: two flows are the same only when the source AND sink (and location) match.
  const sinkish = (t) => /^dom-xss/.test(String(t || ''));
  if (sinkish(a.type) || sinkish(b.type)) {
    if (a.category !== 'xss' || b.category !== 'xss') return false;
    const norm = (v) => String(v || '').toLowerCase().replace(/\s+/g, '');
    // Compare the sink property (e.g. results.innerHTML vs document.getElementById().innerHTML → innerhtml).
    const sinkKey = (v) => norm(v).split('.').pop().replace(/\(\)$/, '');
    const sameSink = Boolean(a.evidence?.sink && b.evidence?.sink && sinkKey(a.evidence.sink) === sinkKey(b.evidence.sink));
    const sameSource = Boolean(a.evidence?.source && b.evidence?.source && norm(a.evidence.source) === norm(b.evidence.source));
    if (sinkish(a.type) && sinkish(b.type)) {
      if (!sameSink || !sameSource) return false;
      // The same code analysed once from the bundle and once from its source-map original is one flow.
      return nearLine || sameFile || mapRelated;
    }
    if (nearLine && agentish) return sameSink || sameSource || titlesSimilar(a.title, b.title);
    return false;
  }

  if (nearLine && (sameType || agentish || !a.type || !b.type)) return true;
  if (sameType && titlesSimilar(a.title, b.title) && (sameFile || mapRelated)) return true;
  if (sameEndpoint && sameType) return true;
  if (agentish && titlesSimilar(a.title, b.title)) return true;
  return false;
}
