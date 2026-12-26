const PRODUCT_MAP = [
  [/nginx/i, 'nginx', 'nginx'],
  [/apache-coyote|apache httpd|httpd|apache\/|^apache$/i, 'apache', 'http_server'],
  [/tomcat/i, 'apache', 'tomcat'],
  [/php/i, 'php', 'php'],
  [/wordpress/i, 'wordpress', 'wordpress'],
  [/drupal/i, 'drupal', 'drupal'],
  [/joomla/i, 'joomla', 'joomla'],
  [/jquery/i, 'jquery', 'jquery'],
  [/bootstrap/i, 'getbootstrap', 'bootstrap'],
  [/lodash/i, 'lodash', 'lodash'],
  [/moment/i, 'momentjs', 'moment'],
  [/axios/i, 'axios', 'axios'],
  [/react/i, 'facebook', 'react'],
  [/vue/i, 'vuejs', 'vue'],
  [/angular/i, 'angular', 'angular'],
  [/express/i, 'expressjs', 'express'],
  [/django/i, 'djangoproject', 'django'],
  [/rails/i, 'rubyonrails', 'rails'],
  [/laravel/i, 'laravel', 'laravel'],
  [/magento/i, 'magento', 'magento'],
  [/openssl/i, 'openssl', 'openssl'],
  [/internet information services|\biis\b/i, 'microsoft', 'internet_information_services'],
];

const cveCache = new Map();
const CVE_RE = /\bCVE-\d{4}-\d{4,}\b/gi;
const URL_RE = /https?:\/\/(?:github\.com|raw\.githubusercontent\.com|www\.exploit-db\.com|exploit-db\.com|www\.rapid7\.com|packetstormsecurity\.com)[^\s"'<>)]+/gi;

function stripAnsi(text) {
  return String(text || '').replace(/\u001b\[[0-9;]*m/g, '');
}

export function normalizeVersion(raw) {
  const s = String(raw || '').trim();
  const m = s.match(/\d+(?:\.\d+){1,3}/);
  return m ? m[0] : '';
}

export function cpeForTech(tech = {}) {
  const name = String(tech.name || '').replace(/^(?:Server|X-Powered-By|X-Generator|X-AspNet-Version):\s*/i, '').trim();
  const version = normalizeVersion(tech.version);
  if (!name || !version) return null;
  const hit = PRODUCT_MAP.find(([re]) => re.test(name));
  if (!hit) return null;
  return `cpe:2.3:a:${hit[1]}:${hit[2]}:${version}:*:*:*:*:*:*:*`;
}

export function requirementsFromTechProfile(scan) {
  const seen = new Set();
  const out = [];
  for (const tech of scan.techProfile?.technologies || []) {
    if (!tech || !tech.version) continue;
    const cpe = cpeForTech(tech);
    if (!cpe || seen.has(cpe)) continue;
    seen.add(cpe);
    out.push({ tech: tech.name, version: normalizeVersion(tech.version), cpe });
  }
  return out;
}

export function parseCveIds(text) {
  return [...new Set((stripAnsi(text).match(CVE_RE) || []).map((c) => c.toUpperCase()))];
}

export function parsePocLinks(text) {
  const clean = stripAnsi(text);
  const urls = [...new Set((clean.match(URL_RE) || []).map((u) => u.replace(/[.,;]+$/, '')))];
  const pocs = urls.slice(0, 10);
  if (!pocs.length) {
    for (const line of clean.split('\n')) {
      const m = line.match(/(https?:\/\/\S+)/);
      if (m && /github|exploit-db|packetstorm|rapid7/i.test(m[1])) pocs.push(m[1].replace(/[.,;]+$/, ''));
      if (pocs.length >= 10) break;
    }
  }
  return [...new Set(pocs)];
}

function leadForCve({ cve, req, pocs, description }) {
  const hasPocs = pocs.length > 0;
  return {
    id: `lead_cve_${cve.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
    kind: 'cve-candidate',
    title: `CVE candidate: ${cve} matched to ${req.tech} ${req.version}`,
    description: `Version-based CVE candidate ${cve} for ${req.tech} ${req.version} (${req.cpe}).${hasPocs ? ` CVE2PoC found ${pocs.length} public PoC link(s): ${pocs.slice(0, 3).join(' | ')}` : ' No public PoC link was returned by CVE2PoC yet.'}${description ? ` ${description.slice(0, 240)}` : ''}`,
    why: 'Detected software version maps to a known CVE. Validate the version-specific issue in the live application using the safe PoC workflow (requirements -> developer creates/recreates PoC -> code reviewer approves -> assessor executes the safe-harbor copy and confirms live with HTTP/browser evidence).',
    suggestedTest: `Use cve_intel action=pocs|description|mitigations for ${cve}; create requirements with poc_requirements; have Developer write/recreate a minimal PoC in workspace from the issue details/PoC repo using file_* tools; prepare safe harbor with safe_harbor_prepare; Reviewer checks match and approves with poc_review; Assessor runs the approved safe copy with poc_test and verifies the live impact with http_request/browser before submit_finding.`,
    priority: hasPocs ? 'high' : 'medium',
    confidence: 'medium',
    evidence: { file: req.cpe, endpoint: '', line: 0, snippet: `${cve} | ${req.tech} ${req.version} | ${req.cpe}${pocs[0] ? ` | poc: ${pocs[0]}` : ''}`, key: `cve:${cve}` },
    tags: ['cve', 'poc-workflow', cve],
  };
}

export async function runCveAnalysis(scan, { runner, log = () => {}, maxProducts = 3, maxCves = 3, timeoutMs = 20000 } = {}) {
  const requirements = requirementsFromTechProfile(scan);
  scan.cveAnalysis = {
    ranAt: new Date().toISOString(), requirements,
    candidates: [], cves: [], errors: [], skipped: '',
  };
  if (!requirements.length) {
    scan.cveAnalysis.skipped = 'No versioned technology matched a known CPE mapping';
    log('info', 'CVE analysis: no versioned technology mapped to a CPE; nothing to query.');
    return { ran: false, leads: [], analysis: scan.cveAnalysis };
  }
  if (!runner || !runner.runBinary) {
    scan.cveAnalysis.skipped = 'Kali workspace/CVE2PoC runner unavailable';
    log('warn', 'CVE analysis: Kali CVE2PoC runner is not configured; version requirements recorded for agents.');
    return { ran: false, leads: [], analysis: scan.cveAnalysis };
  }
  const targets = requirements.slice(0, Math.max(1, maxProducts));
  const cveToReq = new Map();
  for (const req of targets) {
    try {
      const cacheKey = `cpe:${req.cpe}`;
      let res = cveCache.get(cacheKey);
      if (!res) {
        res = await runner.runBinary('cve2poc', ['--cpe2cve', req.cpe, '--no-banner'], { timeoutMs });
        cveCache.set(cacheKey, res);
      }
      const ids = parseCveIds(res.output || '');
      req.cveIds = ids.slice(0, 10);
      scan.cveAnalysis.candidates.push({ product: req.tech, version: req.version, cpe: req.cpe, cveIds: req.cveIds, ok: Boolean(res.ok), error: res.ok ? '' : String(res.output || '').slice(0, 200) });
      for (const cve of ids) if (!cveToReq.has(cve)) cveToReq.set(cve, req);
      log(res.ok ? 'info' : 'warn', `CVE analysis: ${req.tech} ${req.version} (${req.cpe}) -> ${ids.length} CVE(s)${res.ok ? '' : ' (CVE2PoC lookup issue)'}`);
    } catch (e) {
      const msg = String(e.message || e).slice(0, 200);
      scan.cveAnalysis.errors.push({ cpe: req.cpe, error: msg });
      scan.cveAnalysis.candidates.push({ product: req.tech, version: req.version, cpe: req.cpe, cveIds: [], ok: false, error: msg });
      log('warn', `CVE analysis: CPE lookup failed for ${req.cpe}: ${msg}`);
    }
  }
  const selected = [...cveToReq.keys()].slice(0, Math.max(1, maxCves));
  const leads = [];
  let cursor = 0;
  const worker = async () => {
    while (cursor < selected.length) {
      const cve = selected[cursor++];
      const req = cveToReq.get(cve);
      let pocs = [];
      let raw = '';
      let ok = false;
      try {
        const cacheKey = `cve:${cve}`;
        let res = cveCache.get(cacheKey);
        if (!res) {
          res = await runner.runBinary('cve2poc', [cve, '--limit', '5', '--no-banner'], { timeoutMs });
          cveCache.set(cacheKey, res);
        }
        raw = stripAnsi(res.output || '');
        pocs = parsePocLinks(raw);
        ok = Boolean(res.ok);
      } catch (e) {
        scan.cveAnalysis.errors.push({ cve, error: String(e.message || e).slice(0, 200) });
      }
      let description = '';
      const m = raw.match(new RegExp(`${cve}[^\\n]{0,20}\\n?([^\\n]{25,400})`, 'i'));
      if (m) description = m[1].replace(/\s+/g, ' ').trim();
      const entry = { cve, product: req.tech, version: req.version, cpe: req.cpe, pocs, description, ok, outputPreview: raw.replace(/\s+/g, ' ').slice(0, 2400) };
      scan.cveAnalysis.cves.push(entry);
      leads.push(leadForCve({ cve, req, pocs, description }));
      log(ok ? 'info' : 'warn', `CVE analysis: ${cve} (${req.tech} ${req.version}) PoC links: ${pocs.length}${pocs[0] ? ` e.g. ${pocs[0]}` : ''}`);
    }
  };
  await Promise.all([worker(), worker()]);
  return { ran: true, leads, analysis: scan.cveAnalysis };
}

export function formatCveAnalysis(cveAnalysis) {
  if (!cveAnalysis) return '';
  const lines = [];
  if (cveAnalysis.requirements?.length) {
    lines.push('Detected versioned technologies mapped to CPE:');
    for (const r of cveAnalysis.requirements.slice(0, 8)) lines.push(`- ${r.tech} ${r.version} -> ${r.cpe}`);
  }
  if (cveAnalysis.cves?.length) {
    lines.push('CVE2PoC results:');
    for (const c of cveAnalysis.cves.slice(0, 8)) {
      lines.push(`- ${c.cve} | ${c.product} ${c.version} | PoCs: ${c.pocs?.length || 0}${c.pocs?.[0] ? ` | ${c.pocs[0]}` : ''}`);
    }
  } else if (cveAnalysis.skipped) {
    lines.push(`CVE analysis: ${cveAnalysis.skipped}`);
  }
  return lines.join('\n');
}
