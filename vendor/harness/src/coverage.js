import { isValidFinding } from './findings.js';

const CLASSES = [
  { id: 'access-control', label: 'Access control (IDOR/BOLA/BFLA)', match: (f) => /access-control|idor|bola|bfla|authz/i.test(`${f.category} ${f.type} ${f.kind || ''} ${(f.tags || []).join(' ')}`) },
  { id: 'xss', label: 'Client-side / XSS / DOM', match: (f) => /xss|dom|postmessage/i.test(`${f.category} ${f.type} ${f.title} ${(f.tags || []).join(' ')}`) },
  { id: 'auth', label: 'Authentication / session / JWT / OAuth', match: (f) => /auth|session|jwt|oauth|login|mfa|password/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
  { id: 'secrets', label: 'Secrets / API keys / exposure', match: (f) => /secret|api-key|aws-key|token|credential|key/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
  { id: 'logic', label: 'Business logic / tampering', match: (f) => /logic|price|mass|tamper|feature|hidden|coupon|quantity/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
  { id: 'api', label: 'API surface / data exposure', match: (f) => /api|data-exposure|graphql|cors|swagger|openapi/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
  { id: 'config', label: 'Config / infra / source maps', match: (f) => /config|source-map|headers|cookie|firebase/i.test(`${f.category} ${f.type} ${f.title}`) },
  { id: 'supply-chain', label: 'Vulnerable dependencies / CVEs', match: (f) => /supply|dependency|cve|cve-candidate|version/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
  { id: 'cve-poc', label: 'CVE verification / safe PoC validation', match: () => false },
  { id: 'ssrf-redirect', label: 'SSRF / open redirect', match: (f) => /ssrf|redirect/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
  { id: 'upload-rce', label: 'Upload / LFI / RCE / SSTI / XXE', match: (f) => /upload|lfi|rce|ssti|xxe|command|injection/i.test(`${f.category} ${f.type} ${f.title} ${f.kind || ''}`) },
];

export function computeCoverage(scan = {}) {
  const findings = [...(scan.findings || []), ...(scan.candidates || [])];
  const leads = scan.leads || [];
  const endpoints = scan.endpoints || [];
  const params = new Set();
  for (const e of endpoints) {
    try { for (const k of new URL(e.url).searchParams.keys()) params.add(k); } catch { }
    for (const t of e.tags || []) if (/param|query|id/i.test(t)) params.add(String(t));
  }
  for (const f of scan.forms || []) for (const i of f.inputs || []) if (i?.name) params.add(i.name);
  for (const s of scan.apiSamples || []) {
    try { for (const k of new URL(s.url).searchParams.keys()) params.add(k); } catch { }
    const m = String(s.requestBodyPreview || '').match(/"([A-Za-z_][A-Za-z0-9_-]{1,40})"\s*:/g) || [];
    for (const x of m) params.add(x.replace(/["':\s]/g, ''));
  }
  const classes = [];
  for (const def of CLASSES) {
    let included = false;
    if (def.id === 'cve-poc') included = Boolean((scan.cveAnalysis?.cves || []).length || (scan.cveReviews || []).length || (scan.pocs || []).length);
    const leadMatches = leads.filter((l) => def.match(l));
    const findingMatches = findings.filter((f) => def.match(f));
    const validCount = findingMatches.filter(isValidFinding).length;
    const candCount = findingMatches.length - validCount;
    const tested = included || findingMatches.length > 0 || leadMatches.length > 0 || ((def.id === 'api' || def.id === 'secrets') && (endpoints.length > 0 || (scan.apiKeySignals || []).length > 0)) || (def.id === 'config' && (scan.scripts || []).length > 0);
    classes.push({
      id: def.id, label: def.label, tested, valid: validCount, candidates: candCount, leads: leadMatches.length,
      coverage: tested ? (validCount > 0 ? 'verified' : 'tested') : 'gap',
    });
  }
  const testedClasses = classes.filter((c) => c.tested).length;
  const gaps = classes.filter((c) => !c.tested);
  const recommendations = gaps.slice(0, 6).map((g) => {
    const map = {
      'access-control': 'Create two accounts (temp_mail + browser_fill_form) and test object/function authorization (two-account/adjacent object checks).',
      xss: 'Trace DOM/reflected/stored sources→sinks and verify with a harmless browser marker.',
      auth: 'Test login, default/documented credentials, session/JWT/OAuth/password reset flows with controlled accounts.',
      secrets: 'Inspect api_key_signals and captured JS/config for live secrets (masked evidence) and verify context/scope safely.',
      logic: 'Replay observed requests tampering price/role/plan/quantity/hidden fields; compare before/after state with test data.',
      api: 'Map API docs/traffic/GraphQL/shadow API routes and test authz, data exposure and version behavior.',
      config: 'Review source maps, cookies/CORS/headers, exposed config/debug/docs and source integrity.',
      'supply-chain': 'Verify detected versions/CVEs with CVE2PoC + verify_cve; run safe PoC workflow only with Reviewer approval.',
      'cve-poc': 'If versioned technology exists, verify CVEs with verify_cve and run requirements → Developer → Reviewer → Assessor safe PoC workflow.',
      'ssrf-redirect': 'Test URL/fetch/callback/redirect params with controlled in-scope canaries and Location/status proof.',
      'upload-rce': 'Test upload/path/template/command inputs with harmless safe markers (no destructive payloads).',
    };
    return { classId: g.id, recommendation: map[g.id] || `Test ${g.label} with skill_apply and live evidence.` };
  });
  return {
    surface: {
      pages: (scan.pages || []).length, scripts: (scan.scripts || []).length, endpoints: endpoints.length, params: params.size,
      forms: (scan.forms || []).length, apiSamples: (scan.apiSamples || []).length, requests: (scan.requests || []).length,
      probes: (scan.probes || []).length, browserActions: (scan.browserActions || []).length, toolRuns: (scan.toolRuns || []).length,
      auth: scan.authStatus?.ok ? 'authenticated' : scan.authStatus?.configured ? 'configured_not_confirmed' : 'public',
      skillsUsed: [...new Set((scan.skillUsage || []).map((x) => x.skillId))],
    },
    classes,
    coveragePct: Math.round((testedClasses / classes.length) * 100),
    testedClasses, totalClasses: classes.length, gaps: gaps.map((g) => g.id), recommendations,
  };
}

export function formatCoverage(scan) {
  const c = computeCoverage(scan);
  const lines = [`COVERAGE: ${c.coveragePct}% classes tested (${c.testedClasses}/${c.totalClasses}) | surface: ${c.surface.endpoints} endpoints, ${c.surface.params} params, ${c.surface.forms} forms, ${c.surface.apiSamples} API samples, auth=${c.surface.auth}, skills=${c.surface.skillsUsed.join(',') || 'none'}`];
  lines.push('CLASSES: ' + c.classes.map((x) => `${x.id}=${x.coverage}[${x.valid}v/${x.candidates}c/${x.leads}l]`).join(' | '));
  if (c.recommendations.length) {
    lines.push('COVERAGE GAPS / NEXT RECOMMENDED:');
    for (const r of c.recommendations) lines.push(`- [${r.classId}] ${r.recommendation}`);
  }
  return lines.join('\n');
}
