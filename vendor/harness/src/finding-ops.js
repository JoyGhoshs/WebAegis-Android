import { SEVERITY_RANK, normalizeSeverity, maskSecret } from './findings.js';

function parsePath(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  try {
    if (/^https?:\/\//i.test(s)) return new URL(s).pathname || '/';
    const u = new URL(s, 'https://local.invalid');
    return u.pathname || '';
  } catch { return s.split(/[?#]/)[0] || ''; }
}

function originOf(scan) {
  try { return new URL(scan?.config?.target || scan?.target || '').origin; } catch { return ''; }
}

function resolveUrl(scan, raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/^https?:\/\//i.test(s)) return s;
  const origin = originOf(scan);
  if (!origin) return s;
  try { return new URL(s, origin).href; } catch { return s; }
}

function allFindings(scan) {
  return [...(scan?.findings || []), ...(scan?.candidates || [])];
}

export function locateFinding(scan, id) {
  const key = String(id || '').trim();
  if (!key) return null;
  for (const bucket of ['findings', 'candidates']) {
    const arr = scan?.[bucket] || [];
    const idx = arr.findIndex((f) => f && (f.id === key || f.fingerprint === key));
    if (idx >= 0) return { bucket, index: idx, finding: arr[idx] };
  }
  const lower = key.toLowerCase();
  for (const bucket of ['findings', 'candidates']) {
    const arr = scan?.[bucket] || [];
    const idx = arr.findIndex((f) => f && String(f.title || '').toLowerCase().includes(lower));
    if (idx >= 0) return { bucket, index: idx, finding: arr[idx] };
  }
  return null;
}

function pathMatches(a, b) {
  const pa = parsePath(a);
  const pb = parsePath(b);
  if (!pa || !pb) return false;
  if (pa === pb) return true;
  return pa.length > 2 && pb.length > 2 && (pa.endsWith(pb) || pb.endsWith(pa));
}

function matchingEvents(scan, finding) {
  const ev = finding?.evidence || {};
  const refs = [ev.endpoint, ev.file, finding?.validation?.pocUrl, finding?.pocUrl].filter(Boolean);
  const requests = (scan.requests || []).filter((r) => refs.some((x) => pathMatches(x, r.url)));
  const probes = (scan.probes || []).filter((p) => refs.some((x) => pathMatches(x, p.url)));
  const samples = (scan.apiSamples || []).filter((s) => refs.some((x) => pathMatches(x, s.url)));
  const browser = (scan.browserActions || []).filter((a) => refs.some((x) => String(a.input || '').includes(String(x)) || String(a.summary || '').includes(parsePath(x))));
  const screenshots = (scan.screenshots || []).filter((s) => s && (s.findingId === finding.id || (Array.isArray(finding.screenshots) && finding.screenshots.includes(s.id))));
  return { requests, probes, samples, browser, screenshots };
}

function normalizeSteps(v) {
  if (Array.isArray(v)) return v.map((x) => String(x || '').trim()).filter(Boolean).slice(0, 20);
  const s = String(v || '').trim();
  if (!s) return [];
  return s.split(/\r?\n/).map((x) => x.replace(/^\s*(?:[-*+]|\d+[.)])\s*/, '').trim()).filter(Boolean).slice(0, 20);
}

function deriveSteps(scan, finding, ctx) {
  const explicit = normalizeSteps(finding.stepsToReproduce || finding.steps_to_reproduce || finding.reproductionSteps);
  if (explicit.length) return explicit;
  const ev = finding.evidence || {};
  const url = resolveUrl(scan, finding.validation?.pocUrl || ev.endpoint || (String(ev.file || '').startsWith('http') ? ev.file : '')) || scan.config?.target || '';
  const method = ctx.requests[0]?.method || ctx.samples[0]?.method || 'GET';
  const auth = scan.authStatus?.ok ? 'Use the authenticated test session captured during this assessment.' : 'Start without privileges (or with the lowest-privileged test account available).';
  const steps = [
    `Open the authorized target application and prepare the test context: ${auth}`,
    `Navigate to or send a ${method} request to ${url || 'the affected endpoint'}.`,
  ];
  if (finding.validation?.payload || ev.param || ev.sink) {
    const detail = finding.validation?.payload || ev.param || ev.sink;
    steps.push(`Apply or inspect the proof input: ${String(detail).slice(0, 300)}.`);
  } else if (ev.snippet) {
    steps.push(`Use the captured evidence at ${ev.file || ev.endpoint || 'the target'}: ${String(ev.snippet).replace(/\s+/g, ' ').slice(0, 240)}.`);
  } else {
    steps.push('Replay the recorded request or perform the described manipulation on the affected parameter, object id or workflow field.');
  }
  const marker = finding.validation?.marker || finding.validation?.canary || finding.validation?.pocUrl;
  if (marker) steps.push(`Observe the proof marker or redirect: ${String(marker).slice(0, 260)}.`);
  else steps.push('Observe the response difference or unauthorized behavior described in the summary and impact sections (status, field names, DOM marker or state change).');
  steps.push('Compare against the expected baseline behavior and record the exact request/response or screenshot as proof.');
  return steps;
}

function deriveDetection(scan, finding) {
  if (finding.detectionMethodology) return String(finding.detectionMethodology);
  const ev = finding.evidence || {};
  const source = finding.source || 'static';
  const method = finding.validation?.method || '';
  const bits = [];
  if (String(source).startsWith('agent:')) bits.push(`Agent-driven analysis by ${finding.agent || source.replace(/^agent:/, '')}`);
  else if (source === 'probe:access-control') bits.push('Behavioral authorization probe (same-origin read-only comparison against a controlled neighbor object)');
  else if (source === 'crawler') bits.push('Browser/runtime observation during crawl');
  else bits.push('Static analyzer / web-logic heuristic pass');
  if (method) bits.push(`validation method: ${method}`);
  const tags = (finding.tags || []).filter(Boolean);
  if (tags.length) bits.push(`signals: ${tags.slice(0, 10).join(', ')}`);
  const detail = [];
  if (ev.source || ev.sink) detail.push(`source-to-sink flow ${ev.source || 'n/a'} -> ${ev.sink || 'n/a'}`);
  if (ev.param) detail.push(`parameter ${ev.param}`);
  if (ev.key) detail.push(`key ${ev.key}`);
  if (finding.cwe) detail.push(finding.cwe);
  return `${bits.join('; ')}${detail.length ? `. Detection detail: ${detail.join('; ')}.` : '.'}`;
}

export function findingDetail(scan, finding) {
  const ctx = matchingEvents(scan, finding);
  const steps = deriveSteps(scan, finding, ctx);
  const detection = deriveDetection(scan, finding);
  const ev = finding.evidence || {};
  const recorded = [...ctx.requests, ...ctx.probes, ...ctx.samples];
  const path = parsePath(ev.endpoint || ev.file || finding.validation?.pocUrl);
  const statuses = recorded.map((r) => Number(r.status)).filter((n) => Number.isFinite(n) && n > 0);
  const warnings = [];
  if (statuses.length && statuses.every((s) => s >= 400)) warnings.push(`Recorded PoC request(s) for ${path || 'the cited endpoint'} returned HTTP ${[...new Set(statuses)].join('/')} — likely a false positive; verify or delete/update this finding.`);
  else if (statuses.includes(404) && !statuses.some((s) => s >= 200 && s < 400)) warnings.push(`PoC endpoint returned HTTP 404 in recorded evidence — reproduce the exact URL or mark as false positive.`);
  if (finding.validation?.state === 'confirmed' && !matchedAgentEvidence(scan, finding) && String(finding.validation?.method || '').startsWith('agent-')) warnings.push('Verification method cites an agent action, but no matching successful recorded request/browser proof was found in scan.requests/probes/apiSamples.');
  if (warnings.length) finding.pocWarnings = warnings;
  const reqEvidence = finding.requestEvidence || {
    method: ctx.requests[0]?.method || ctx.samples[0]?.method || '',
    url: ctx.requests[0]?.url || ctx.samples[0]?.url || resolveUrl(scan, ev.endpoint || ev.file || ''),
    headers: ctx.requests[0]?.headers || ctx.samples[0]?.requestHeaders || undefined,
    body: ctx.samples[0]?.requestBodyPreview || ctx.requests[0]?.bodyPreview || '',
  };
  const respEvidence = finding.responseEvidence || {
    status: ctx.requests[0]?.status || ctx.probes[0]?.status || ctx.samples[0]?.status || finding.validation?.status || '',
    contentType: ctx.requests[0]?.contentType || ctx.probes[0]?.contentType || ctx.samples[0]?.contentType || '',
    length: ctx.requests[0]?.length || ctx.probes[0]?.length || ctx.samples[0]?.responseSize || '',
    preview: ctx.samples[0]?.responsePreview || ctx.requests[0]?.bodyPreview || finding.validation?.responsePreview || '',
  };
  return {
    ...finding,
    pocContext: {
      method: reqEvidence.method || 'GET',
      url: reqEvidence.url || resolveUrl(scan, ev.endpoint || ev.file || finding.validation?.pocUrl || '') || scan.config?.target || '',
      endpointPath: path,
      stepsToReproduce: steps,
      detectionMethodology: detection,
      requestEvidence: reqEvidence,
      responseEvidence: respEvidence,
      matchingRequests: ctx.requests.slice(-10),
      matchingProbes: ctx.probes.slice(-10),
      matchingApiSamples: ctx.samples.slice(-10).map((s) => ({ id: s.id, method: s.method, url: s.url, status: s.status, contentType: s.contentType, requestBodyPreview: s.requestBodyPreview, responsePreview: String(s.responsePreview || '').slice(0, 1200) })),
      browserActions: ctx.browser.slice(-10),
      screenshots: ctx.screenshots.map((s) => ({ id: s.id, name: s.name, url: s.url, caption: s.caption || '', pageUrl: s.pageUrl || '', at: s.at || '' })),
      warnings,
    },
  };
}

function matchedAgentEvidence(scan, finding) {
  const ev = finding.evidence || {};
  const path = parsePath(ev.endpoint || ev.file);
  if (!path) return true;
  const recs = [...(scan.requests || []), ...(scan.probes || []), ...(scan.apiSamples || [])].filter((r) => pathMatches(r.url, path));
  if (recs.some((r) => Number(r.status) >= 200 && Number(r.status) < 400)) return true;
  return (scan.browserActions || []).some((a) => a && a.ok && (String(a.input || '').includes(path) || String(a.summary || '').includes(path)));
}

function asArr(v) {
  if (Array.isArray(v)) return v.map((x) => String(x)).filter(Boolean);
  if (typeof v === 'string' && v.trim()) return v.split(/\r?\n|,/).map((x) => x.trim()).filter(Boolean);
  return [];
}

export function updateFinding(scan, id, patch = {}, { agent = 'agent' } = {}) {
  const hit = locateFinding(scan, id);
  if (!hit) return { error: `Finding '${id}' not found.` };
  const f = hit.finding;
  const before = JSON.stringify({ title: f.title, severity: f.severity, summary: f.summary, impact: f.impact, poc: f.poc, remediation: f.remediation, status: f.status, tags: f.tags });
  const allowText = ['title', 'summary', 'impact', 'poc', 'remediation', 'cwe', 'type'];
  for (const k of allowText) {
    if (patch[k] !== undefined) f[k] = String(patch[k]).slice(0, k === 'title' ? 220 : 6000);
  }
  if (patch.severity !== undefined) {
    const sev = normalizeSeverity(patch.severity);
    if (SEVERITY_RANK[sev] !== undefined) {
      f.severity = sev;
      if (f.bounty && typeof f.bounty === 'object') f.bounty = { ...f.bounty, priority: { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4', info: 'P5' }[sev] || f.bounty.priority };
    }
  }
  if (patch.category !== undefined) f.category = String(patch.category).slice(0, 60);
  if (patch.status !== undefined) {
    const st = String(patch.status).trim().toLowerCase();
    if (['open', 'confirmed', 'false_positive', 'fixed', 'triaged', 'duplicate'].includes(st)) f.status = st;
  }
  if (patch.confidence !== undefined) f.confidence = String(patch.confidence).trim().toLowerCase().slice(0, 20);
  if (patch.tags !== undefined) f.tags = [...new Set([...(f.tags || []), ...asArr(patch.tags)])].slice(0, 40);
  if (patch.references !== undefined) f.references = [...new Set([...asArr(patch.references)])].slice(0, 30);
  if (patch.stepsToReproduce !== undefined || patch.steps_to_reproduce !== undefined) f.stepsToReproduce = normalizeSteps(patch.stepsToReproduce ?? patch.steps_to_reproduce);
  if (patch.detectionMethodology !== undefined || patch.detection_methodology !== undefined) f.detectionMethodology = String(patch.detectionMethodology ?? patch.detection_methodology).slice(0, 4000);
  if (patch.pocUrl !== undefined || patch.poc_url !== undefined) { f.validation = { ...(f.validation || {}), pocUrl: String(patch.pocUrl ?? patch.poc_url).slice(0, 1000) }; }
  if (patch.evidence && typeof patch.evidence === 'object') {
    const ev = { ...(f.evidence || {}) };
    for (const k of ['file', 'endpoint', 'snippet', 'key', 'value', 'source', 'sink', 'param']) {
      if (patch.evidence[k] !== undefined) ev[k] = String(patch.evidence[k]).slice(0, k === 'snippet' ? 4000 : 1000);
    }
    if (patch.evidence.line !== undefined) ev.line = Number(patch.evidence.line) || 0;
    if (ev.value) ev.masked = maskSecret(ev.value);
    f.evidence = ev;
  }
  if (patch.requestEvidence !== undefined) f.requestEvidence = patch.requestEvidence && typeof patch.requestEvidence === 'object' ? patch.requestEvidence : String(patch.requestEvidence).slice(0, 4000);
  if (patch.responseEvidence !== undefined) f.responseEvidence = patch.responseEvidence && typeof patch.responseEvidence === 'object' ? patch.responseEvidence : String(patch.responseEvidence).slice(0, 4000);
  f.updatedAt = new Date().toISOString();
  f.updatedBy = agent;
  f.editHistory = [...(f.editHistory || []), { at: f.updatedAt, by: agent, before: before.slice(0, 1000) }].slice(-10);
  return { ok: true, bucket: hit.bucket, finding: findingDetail(scan, f) };
}

export function deleteFinding(scan, id, { reason = '', agent = 'agent' } = {}) {
  const hit = locateFinding(scan, id);
  if (!hit) return { error: `Finding '${id}' not found.` };
  const f = hit.finding;
  scan[hit.bucket] = (scan[hit.bucket] || []).filter((x) => x && x.id !== f.id);
  scan.deletedFindings = [...(scan.deletedFindings || []), {
    id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity,
    bucket: hit.bucket, reason: String(reason || '').slice(0, 500), deletedBy: agent, deletedAt: new Date().toISOString(),
    evidence: { file: f.evidence?.file || '', endpoint: f.evidence?.endpoint || '', line: f.evidence?.line || 0 },
  }].slice(-100);
  return { ok: true, deleted: { id: f.id, title: f.title, bucket: hit.bucket }, reason: String(reason || '') };
}

export function incrementFinding(scan, id, { by = 1, evidence = null, note = '', source = '', agent = 'agent' } = {}) {
  const hit = locateFinding(scan, id);
  if (!hit) return { error: `Finding '${id}' not found.` };
  const f = hit.finding;
  const inc = Math.max(1, Math.min(1000, Math.trunc(Number(by) || 1)));
  const base = Math.max(1, Math.trunc(Number(f.occurrences) || 1));
  f.occurrences = base + inc;
  const rec = { at: new Date().toISOString(), by: agent, source: String(source || '').slice(0, 120), note: String(note || '').slice(0, 500) };
  if (evidence && typeof evidence === 'object') {
    for (const k of ['file', 'endpoint', 'snippet', 'value', 'key', 'param']) if (evidence[k] !== undefined) rec[k] = String(evidence[k]).slice(0, k === 'snippet' ? 1500 : 600);
    if (evidence.line !== undefined) rec.line = Number(evidence.line) || 0;
    if (rec.value) rec.masked = maskSecret(rec.value);
  }
  f.occurrencesList = [...(f.occurrencesList || []), rec].slice(-30);
  if (f.evidence) {
    if (!f.evidence.snippet && rec.snippet) f.evidence.snippet = rec.snippet;
    if (!f.evidence.endpoint && rec.endpoint) f.evidence.endpoint = rec.endpoint;
  }
  f.updatedAt = new Date().toISOString();
  f.updatedBy = agent;
  return { ok: true, bucket: hit.bucket, occurrences: f.occurrences, finding: findingDetail(scan, f) };
}

export function mergeFindings(scan, primaryId, duplicateIds = [], { agent = 'agent', note = '' } = {}) {
  const primaryHit = locateFinding(scan, primaryId);
  if (!primaryHit) return { error: `Primary finding '${primaryId}' not found.` };
  const prim = primaryHit.finding;
  const dupList = Array.isArray(duplicateIds) ? duplicateIds : [duplicateIds];
  const merged = [];
  const skipped = [];
  for (const rawId of dupList.map((x) => String(x || '').trim()).filter(Boolean)) {
    if (rawId === prim.id) { skipped.push({ id: rawId, reason: 'primary' }); continue; }
    const hit = locateFinding(scan, rawId);
    if (!hit) { skipped.push({ id: rawId, reason: 'not found' }); continue; }
    const dup = hit.finding;
    prim.occurrences = Math.max(1, Number(prim.occurrences) || 1) + Math.max(1, Number(dup.occurrences) || 1);
    prim.mergedFrom = [...(prim.mergedFrom || []), { id: dup.id, title: dup.title, source: dup.source || '', at: new Date().toISOString() }].slice(-50);
    prim.occurrencesList = [...(prim.occurrencesList || []), ...(dup.occurrencesList || []), {
      at: new Date().toISOString(), by: agent, source: dup.source || '', note: `merged duplicate ${dup.id}`,
      endpoint: dup.evidence?.endpoint || '', file: dup.evidence?.file || '', snippet: String(dup.evidence?.snippet || '').slice(0, 1200),
    }].slice(-50);
    prim.tags = [...new Set([...(prim.tags || []), ...(dup.tags || []), 'merged'])].slice(0, 50);
    prim.references = [...new Set([...(prim.references || []), ...(dup.references || [])])].slice(0, 40);
    prim.screenshots = [...new Set([...(prim.screenshots || []), ...(dup.screenshots || [])])];
    if (!prim.summary && dup.summary) prim.summary = dup.summary;
    if (!prim.impact && dup.impact) prim.impact = dup.impact;
    if (!prim.poc && dup.poc) prim.poc = dup.poc;
    if (!prim.remediation && dup.remediation) prim.remediation = dup.remediation;
    if (!prim.evidence?.snippet && dup.evidence?.snippet) prim.evidence = { ...(prim.evidence || {}), ...dup.evidence };
    if ((SEVERITY_RANK[dup.severity] || 0) > (SEVERITY_RANK[prim.severity] || 0)) prim.severity = dup.severity;
    if (dup.validation?.state === 'confirmed' && prim.validation?.state !== 'confirmed') { prim.validation = dup.validation; prim.verified = true; prim.confidence = 'confirmed'; }
    scan[hit.bucket] = (scan[hit.bucket] || []).filter((x) => x && x.id !== dup.id);
    scan.mergedFindings = [...(scan.mergedFindings || []), { primaryId: prim.id, duplicateId: dup.id, duplicateTitle: dup.title, by: agent, note: String(note || '').slice(0, 400), at: new Date().toISOString() }].slice(-100);
    merged.push(dup.id);
  }
  prim.updatedAt = new Date().toISOString();
  prim.updatedBy = agent;
  return { ok: true, primaryId: prim.id, mergedIds: merged, skipped, occurrences: prim.occurrences || 1, finding: findingDetail(scan, prim) };
}

export function findingsForReport(scan) {
  return (scan.findings || []).map((f) => findingDetail(scan, f));
}

export { parsePath, resolveUrl, normalizeSteps };
