import { isValidFinding } from './findings.js';

function isReplaySafe(f) {
  const req = f.requestEvidence || f.pocContext?.requestEvidence || {};
  const method = String(req.method || '').toUpperCase();
  if (!['GET', 'HEAD'].includes(method)) return { ok: false, reason: 'non-idempotent or unspecified method' };
  const url = String(req.url || f.evidence?.endpoint || '').trim();
  if (!/^https?:\/\//i.test(url)) return { ok: false, reason: 'no absolute request URL' };
  return { ok: true, method, url, headers: req.headers && typeof req.headers === 'object' ? req.headers : {} };
}

export async function replayConfirmedFindings(scan, { requestClient, log = () => {}, emit = () => {} } = {}) {
  if (!scan || !requestClient) return { checked: 0, failed: 0, skipped: 0 };
  const findings = (scan.findings || []).filter(isValidFinding);
  let checked = 0;
  let failed = 0;
  let skipped = 0;
  for (const f of findings) {
    const safe = isReplaySafe(f);
    if (!safe.ok) {
      skipped++;
      f.validation = { ...(f.validation || {}), replay: { at: new Date().toISOString(), skipped: true, reason: safe.reason } };
      continue;
    }
    try {
      const res = await requestClient.request({ method: safe.method, url: safe.url, headers: safe.headers, reason: `Post-scan proof replay for ${f.id}` });
      checked++;
      const status = Number(res.status) || 0;
      const expected = Number(f.responseEvidence?.status || f.pocContext?.responseEvidence?.status || 0);
      const statusMismatch = expected && status && status !== expected;
      const gone = status === 404 || status === 410;
      const ok = !gone && !(status >= 500);
      f.validation = {
        ...(f.validation || {}),
        replay: { at: new Date().toISOString(), ok, status, expectedStatus: expected || null, statusMismatch, requestId: res.id || '' },
      };
      if (!ok) {
        failed++;
        f.verified = false;
        f.validation = {
          ...f.validation, state: 'deferred', method: 'proof-replay',
          note: `Post-scan replay for ${safe.method} ${safe.url} returned HTTP ${status}; finding downgraded to candidate pending re-verification. ${String(f.validation?.note || '').slice(0, 260)}`.trim(),
        };
        log('warn', `Proof replay failed for ${f.id} (${f.title}): HTTP ${status} -> downgraded.`);
        emit('finding_update', f);
      } else if (statusMismatch) {
        log('warn', `Proof replay status changed for ${f.id}: expected HTTP ${expected}, got ${status} (kept confirmed; marked for review).`);
      }
    } catch (e) {
      skipped++;
      f.validation = { ...(f.validation || {}), replay: { at: new Date().toISOString(), skipped: true, error: String(e.message || e).slice(0, 200) } };
    }
  }
  if (checked || skipped) log('info', `Post-scan proof replay: checked=${checked}, failed=${failed}, skipped=${skipped}.`);
  return { checked, failed, skipped };
}
