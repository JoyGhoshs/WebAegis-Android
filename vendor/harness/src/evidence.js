import crypto from 'node:crypto';

function hashText(v) {
  return crypto.createHash('sha256').update(String(v ?? '')).digest('hex').slice(0, 16);
}

export function attachEvidenceBundles(scan = {}) {
  const all = [...(scan.findings || []), ...(scan.candidates || [])];
  const valid = all.filter((f) => ['confirmed', 'observed'].includes(f.validation?.state || (f.verified ? 'confirmed' : 'unproven')));
  const requests = scan.requests || [];
  const probes = scan.probes || [];
  const samples = scan.apiSamples || [];
  const actions = scan.browserActions || [];
  const bundles = [];
  for (const f of valid) {
    const e = f.evidence || {};
    const needle = String(e.endpoint || e.file || '').split('?')[0].split('#')[0].split(':')[0];
    const matches = (u) => needle && String(u || '').includes(needle);
    const exchangeReqs = requests.filter((r) => matches(r.url)).slice(-4).map((r) => ({ id: r.id, method: r.method, url: r.url, status: r.status, contentType: r.contentType, location: r.location || '', length: r.length, at: r.at }));
    const exchangeProbes = probes.filter((p) => matches(p.url)).slice(-3).map((p) => ({ id: p.id, url: p.url, status: p.status, contentType: p.contentType, length: p.length, at: p.at }));
    const exchangeSamples = samples.filter((s) => matches(s.url)).slice(-3).map((s) => ({ id: s.id, method: s.method, url: s.url, status: s.status, contentType: s.contentType, requestBodyPreview: String(s.requestBodyPreview || '').slice(0, 300), responsePreview: String(s.responsePreview || '').slice(0, 500), at: s.at }));
    const browser = actions.filter((a) => matches(a.input) || matches(a.summary)).slice(-3).map((a) => ({ id: a.id, tool: a.tool, input: a.input, ok: a.ok, summary: a.summary, at: a.at }));
    bundles.push({
      id: `evb_${f.id}`, findingId: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity,
      validation: { state: f.validation?.state || 'unproven', method: f.validation?.method || '', marker: f.validation?.marker || '', payload: f.validation?.payload || '', pocUrl: f.validation?.pocUrl || '', canary: f.validation?.canary || '' },
      asset: { file: e.file || '', endpoint: e.endpoint || '', line: e.line || 0, snippetHash: hashText(e.snippet || ''), valueHash: e.value ? hashText(e.value) : '', maskedValue: e.masked || '' },
      exchanges: { requests: exchangeReqs, probes: exchangeProbes, apiSamples: exchangeSamples, browserActions: browser },
      artifactHashes: { requestCount: exchangeReqs.length + exchangeProbes.length + exchangeSamples.length, snippet: hashText(e.snippet || ''), capturedAt: new Date().toISOString() },
    });
  }
  scan.evidenceBundles = bundles.slice(-200);
  return scan.evidenceBundles;
}
