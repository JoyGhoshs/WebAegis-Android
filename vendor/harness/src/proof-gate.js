import { parsePath } from './finding-ops.js';

function normPath(raw) {
  const p = parsePath(raw || '');
  if (!p) return '';
  return p.length > 1 ? p.replace(/\/+$/, '') : p;
}

function statusOk(status) {
  if (status === undefined || status === null || status === '') return true;
  const n = Number(status);
  return !Number.isFinite(n) || (n >= 200 && n < 400);
}

export function selectProofMatch({ scan = {}, agentEvidence = [], evidence = {}, requestEvidence = null } = {}) {
  const citedPath = normPath(evidence.endpoint || evidence.file || '');
  const citedMethod = String(evidence.method || requestEvidence?.method || '').toUpperCase();
  const candidates = [];
  for (const ev of Array.isArray(agentEvidence) ? agentEvidence : []) {
    if (!ev || !ev.path) continue;
    candidates.push({
      source: ev.source || 'agent-evidence', path: normPath(ev.path), url: ev.url || ev.path,
      method: String(ev.method || '').toUpperCase(), status: ev.status, at: ev.at || '', recordId: ev.id || '',
    });
  }
  for (const r of [...(scan.requests || []), ...(scan.probes || [])]) {
    if (!r || !r.url) continue;
    candidates.push({
      source: scan.probes?.includes(r) ? 'probe' : 'http_request', path: normPath(r.url), url: r.url,
      method: String(r.method || (scan.probes?.includes(r) ? 'GET' : '')).toUpperCase(), status: r.status, at: r.at || '', recordId: r.id || '',
    });
  }
  const scored = [];
  for (const c of candidates) {
    if (!c.path) continue;
    const exact = citedPath && c.path.toLowerCase() === citedPath.toLowerCase();
    const suffix = citedPath && !exact && (c.path.toLowerCase().endsWith(citedPath.toLowerCase()) || citedPath.toLowerCase().endsWith(c.path.toLowerCase()));
    if (citedPath && !exact && !suffix) continue;
    const methodMatch = citedMethod && c.method ? c.method === citedMethod : null;
    if (citedMethod && c.method && c.method !== citedMethod && exact) {
      // Prefer exact path + method; keep as fallback only if no method-matching proof exists.
    }
    const ok = statusOk(c.status);
    let score = 0;
    if (exact) score += 100;
    else score += 20;
    if (methodMatch === true) score += 40;
    if (methodMatch === false) score -= 10;
    if (ok) score += 15; else score -= 80;
    if (c.source === 'http_get' || c.source === 'http_request') score += 5;
    if (c.status >= 200 && c.status < 300) score += 5;
    if (c.at) score += 1;
    scored.push({ ...c, score, exact, methodMatch, success: ok });
  }
  scored.sort((a, b) => b.score - a.score || String(b.at || '').localeCompare(String(a.at || '')));
  let best = scored[0] || null;
  if (best && citedMethod && best.method && best.method !== citedMethod) best = null;
  const exactMatches = scored.filter((x) => x.exact);
  const recordedMatches = exactMatches.length ? exactMatches : scored;
  return {
    citedPath, citedMethod,
    matched: best && best.score > 0 ? best : null,
    exactMatches,
    recordedMatches,
    allCandidates: scored,
  };
}
