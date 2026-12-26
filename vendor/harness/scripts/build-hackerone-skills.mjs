#!/usr/bin/env node
// Builds built-in WebAegis skill packs from the cloned reddelexc/hackerone-reports corpus.
// Source corpus: kb/sources/hackerone-reports (data.csv + docs/tops_by_bug_type + docs/tops_100).
// Every report row in data.csv is mapped into at least one h1-* skill pack (reports.md holds the full index).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import d1 from './h1-skills/defs-01.mjs';
import d2 from './h1-skills/defs-02.mjs';
import d3 from './h1-skills/defs-03.mjs';
import d4 from './h1-skills/defs-04.mjs';
import d5 from './h1-skills/defs-05.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CORPUS = path.join(ROOT, 'kb', 'sources', 'hackerone-reports');
const SKILLS_DIR = path.join(ROOT, 'skills');
const ATTRIBUTION = 'reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports)';
const DEFS = [...d1, ...d2, ...d3, ...d4, ...d5];

function parseCsv(text) {
  const rows = [];
  let row = [], field = '', inQ = false;
  const s = String(text || '').replace(/^\uFEFF/, '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; } else inQ = false;
      } else field += c;
    } else if (c === '"') inQ = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field); field = ''; if (row.length > 1) rows.push(row); row = []; }
    else if (c !== '\r') field += c;
  }
  if (field || row.length) { row.push(field); if (row.length > 1) rows.push(row); }
  const header = rows.shift() || [];
  return rows.map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ''])));
}

function idOf(link) {
  const m = String(link || '').match(/reports\/(\d+)/);
  return m ? m[1] : '';
}

function cleanText(s) {
  return String(s ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();
}

function escMd(s) {
  return cleanText(s).replace(/([\[\]])/g, '\\$1');
}

function money(n) {
  const v = Number(n) || 0;
  return v ? `$${v.toLocaleString('en-US')}` : '$0';
}

function reportLine(r, { full = false } = {}) {
  const link = String(r.link || '');
  const url = link.startsWith('http') ? link : `https://${link}`;
  const title = escMd(String(r.title || '').slice(0, full ? 240 : 170));
  const prog = cleanText(r.program).slice(0, 60);
  const vt = cleanText(r.vuln_type).slice(0, 70);
  return `- [${r.upvotes || 0} upvotes, ${money(r.bounty)}] [${title}](${url}) — ${prog}${vt ? ` · ${vt}` : ''}`;
}

const DOC_TO_SKILL = {
  TOPXSS: 'h1-xss', TOPXXE: 'h1-xxe', TOPCSRF: 'h1-csrf', TOPIDOR: 'h1-idor', TOPRCE: 'h1-rce', TOPSQLI: 'h1-sqli',
  TOPSSRF: 'h1-ssrf', TOPRACECONDITION: 'h1-race-condition', TOPSUBDOMAINTAKEOVER: 'h1-subdomain-takeover',
  TOPOPENREDIRECT: 'h1-open-redirect', TOPCLICKJACKING: 'h1-clickjacking', TOPDOS: 'h1-dos', TOPOAUTH: 'h1-oauth',
  TOPACCOUNTTAKEOVER: 'h1-account-takeover', TOPBUSINESSLOGIC: 'h1-business-logic', TOPAPI: 'h1-api', TOPGRAPHQL: 'h1-graphql',
  TOPINFODISCLOSURE: 'h1-info-disclosure', TOPWEBCACHE: 'h1-web-cache', TOPSSTI: 'h1-ssti', TOPUPLOAD: 'h1-upload',
  TOPREQUESTSMUGGLING: 'h1-request-smuggling', TOPOPENID: 'h1-openid', TOPMOBILE: 'h1-mobile', TOPFILEREADING: 'h1-file-reading',
  TOPAUTHORIZATION: 'h1-authorization', TOPAUTH: 'h1-authentication', TOPMFA: 'h1-mfa',
};

function classifyReport(r) {
  const vt = String(r.vuln_type || '').toLowerCase();
  const ti = String(r.title || '').toLowerCase();
  const rules = [
    [/cross-site scripting|xss|script-related html/, 'h1-xss'],
    [/xml external entit|xxe|xml injection|xml entity expansion/, 'h1-xxe'],
    [/cross-site request forgery|csrf/, 'h1-csrf'],
    [/insecure direct object reference|idor/, 'h1-idor'],
    [/sql injection|sqli/, 'h1-sqli'],
    [/server-side request forgery|ssrf|externally controlled reference/, 'h1-ssrf'],
    [/race condition|time-of-check/, 'h1-race-condition'],
    [/subdomain takeover/, 'h1-subdomain-takeover'],
    [/open redirect/, 'h1-open-redirect'],
    [/clickjack|ui redressing/, 'h1-clickjacking'],
    [/uncontrolled resource consumption|denial of service|allocation of resources without limits/, 'h1-dos'],
    [/oauth/, 'h1-oauth'],
    [/code injection|command injection|os command|remote code execution|deserialization|resource injection|eval injection|format string/, 'h1-rce'],
    [/request smuggling/, 'h1-request-smuggling'],
    [/response splitting|crlf|http headers for scripting/, 'h1-crlf-injection'],
    [/ssti|template injection/, 'h1-ssti'],
    [/unrestricted upload|upload/, 'h1-upload'],
    [/path traversal|file inclusion|directory traversal|file and directory information exposure|local file inclusion|remote file inclusion|external control of file name/, 'h1-file-reading'],
    [/business logic|violation of secure design principles|improper input validation|client-side enforcement|modification of assumed-immutable|reliance on untrusted inputs|reliance on cookies|expected behavior violation|misinterpretation of input|inconsistency between implementation/, 'h1-business-logic'],
    [/information disclosure|information exposure|privacy violation|sensitive information|error message|debug information|directory listing|exposure of data element|cleartext transmission|data element to wrong session/, 'h1-info-disclosure'],
    [/cryptographic|certificate validation|weak crypto|password recovery|plaintext|missing encryption|missing required cryptographic|broken or risky crypto|hard-coded credentials|password in configuration|random values|nonce|encryption strength|unprotected transport|key past its expiration/, 'h1-crypto'],
    [/memory corruption|use after free|buffer over|buffer overflow|heap overflow|out-of-bounds|out of bounds|null pointer|stack overflow|integer overflow|integer underflow|double free|type confusion|incorrect calculation of buffer|array index underflow|buffer underflow|buffer under-read|off-by-one|wrap-around|write-what-where/, 'h1-memory-corruption'],
    [/improper authentication|authentication bypass|improper restriction of authentication attempts|missing authentication|session fixation|insufficient session expiration|insufficiently protected credentials|unverified password change|missing critical step in authentication|default credentials/, 'h1-authentication'],
    [/improper access control|improper authorization|missing authorization|incorrect authorization|privilege escalation|forced browsing|improper privilege management|access control check/, 'h1-authorization'],
    [/misconfiguration|insufficient logging|security through obscurity|insecure temporary file|leftover debug|incorrect default permissions|improper output neutralization for logs|improper preservation of permissions|untrusted search path|uncontrolled search path/, 'h1-misconfiguration'],
  ];
  for (const [re, sk] of rules) if (re.test(vt)) return sk;
  const titleRules = [
    [/cross-site script|\bxss\b|stored xss|reflected xss|dom xss/, 'h1-xss'],
    [/\bsqli\b|sql injection/, 'h1-sqli'],
    [/\bssrf\b|server.?side request/, 'h1-ssrf'],
    [/\bidor\b|\bola\b|insecure direct object/, 'h1-idor'],
    [/\brce\b|remote code|command injection|code injection|remote command/, 'h1-rce'],
    [/\bcsrf\b|cross-site request forgery|cross site request forgery/, 'h1-csrf'],
    [/\bxxe\b|xml external entit/, 'h1-xxe'],
    [/traversal|arbitrary file read|local file inclusion|\blfi\b|file read|read local file/, 'h1-file-reading'],
    [/upload|arbitrary file/, 'h1-upload'],
    [/open redirect|open redirection/, 'h1-open-redirect'],
    [/info.?disclos|information disclos|information exposure|sensitive data|data leak|leak of|leaked|disclosure of|exposed/, 'h1-info-disclosure'],
    [/smuggl|desync/, 'h1-request-smuggling'],
    [/crlf|header injection|response splitting/, 'h1-crlf-injection'],
    [/ssti|template injection|server-side template/, 'h1-ssti'],
    [/subdomain takeover|dangling|unclaimed|take over subdomain/, 'h1-subdomain-takeover'],
    [/account takeover|\bato\b|password reset|reset password|magic link/, 'h1-account-takeover'],
    [/\bmfa\b|\b2fa\b|multi.?factor|two.?factor|\botp\b|one.?time password/, 'h1-mfa'],
    [/oauth/, 'h1-oauth'],
    [/openid|\boidc\b/, 'h1-openid'],
    [/graphql/, 'h1-graphql'],
    [/android|\bios\b|mobile app|mobile application|iphone|\bapk\b|deep link|webview/, 'h1-mobile'],
    [/cache poison|cache deception|web cache|cached/, 'h1-web-cache'],
    [/clickjack|ui redress|iframe/, 'h1-clickjacking'],
    [/privilege escalation|admin access|access control|authorization|authz|bypass.*role|role bypass|admin panel/, 'h1-authorization'],
    [/authentication|auth bypass|login bypass|session|password|cookie|credential|default admin/, 'h1-authentication'],
    [/business logic|logic flaw|logic bug|payment|refund|discount|coupon|price|subscription|quota|trial|double.?spend|purchase/, 'h1-business-logic'],
    [/race condition|\brace\b|toctou|concurren/, 'h1-race-condition'],
    [/denial of service|\bdos\b|resource exhaustion|crash|never-ending loop|memory leak/, 'h1-dos'],
    [/memory|overflow|use.after.free|out.of.bounds|stack|heap|segfault|double.free|null pointer/, 'h1-memory-corruption'],
    [/deserializ|unserialize|\byaml\b|pickle/, 'h1-rce'],
    [/redirect/, 'h1-open-redirect'],
    [/phishing|spoof|social engineering|malicious email/, 'h1-misc'],
    [/api\b|endpoint|rest\b/, 'h1-api'],
    [/misconfig|cors|header|permission|debug|logging|hsts|admin username|default password|exposed|secret|config/, 'h1-misconfiguration'],
    [/\bcrypto|certificate|tls\b|ssl\b|hash|encrypt/, 'h1-crypto'],
  ];
  for (const [re, sk] of titleRules) if (re.test(ti)) return sk;
  return 'h1-misc';
}

function main() {
  if (!fs.existsSync(path.join(CORPUS, 'data.csv'))) {
    throw new Error(`Cloned corpus missing: ${CORPUS}. Clone https://github.com/reddelexc/hackerone-reports there first.`);
  }
  const ids = DEFS.map((d) => d.id);
  if (new Set(ids).size !== ids.length) throw new Error('Duplicate skill ids in defs');
  const rows = parseCsv(fs.readFileSync(path.join(CORPUS, 'data.csv'), 'utf8'));
  if (rows.length < 1000) throw new Error(`Unexpected data.csv row count: ${rows.length}`);
  const byId = new Map();
  for (const r of rows) {
    const id = idOf(r.link);
    if (id && !byId.has(id)) byId.set(id, { ...r, id, upvotes: Number(r.upvotes) || 0, bounty: Number(r.bounty) || 0 });
  }

  const docMembership = new Map();
  const docDir = path.join(CORPUS, 'docs', 'tops_by_bug_type');
  for (const f of fs.readdirSync(docDir)) {
    if (!f.endsWith('.md')) continue;
    const sk = DOC_TO_SKILL[f.replace(/\.md$/, '')];
    if (!sk) continue;
    const text = fs.readFileSync(path.join(docDir, f), 'utf8');
    for (const m of text.matchAll(/hackerone\.com\/reports\/(\d+)/g)) {
      const id = m[1];
      if (!docMembership.has(id)) docMembership.set(id, new Set());
      docMembership.get(id).add(sk);
    }
  }

  const members = new Map(DEFS.map((d) => [d.id, new Map()]));
  for (const [id, r] of byId) {
    const primary = classifyReport(r);
    if (!members.has(primary)) throw new Error(`classifyReport produced unknown skill ${primary}`);
    members.get(primary).set(id, r);
    for (const sk of docMembership.get(id) || []) if (members.has(sk)) members.get(sk).set(id, r);
  }
  const covered = new Set();
  for (const map of members.values()) for (const id of map.keys()) covered.add(id);
  const missing = [...byId.keys()].filter((id) => !covered.has(id));
  if (missing.length) throw new Error(`${missing.length} reports not assigned to any skill (e.g. ${missing.slice(0, 5).join(', ')})`);

  for (const d of DEFS) {
    const reports = [...members.get(d.id).values()].sort((a, b) => b.upvotes - a.upvotes || b.bounty - a.bounty || b.id.localeCompare(a.id));
    const dir = path.join(SKILLS_DIR, d.id);
    fs.mkdirSync(dir, { recursive: true });
    const top = reports.slice(0, 24);
    const sources = [
      `${ATTRIBUTION}; ${reports.length} report(s) mapped to this class`,
      ...(d.related || []).map((x) => `Related WebAegis skill: ${x}`),
    ];
    const frontmatter = [
      '---',
      `name: ${d.id}`,
      `description: ${d.description}`,
      `roles: ${d.roles.join(', ')}`,
      `targets: ${d.targets.join(', ')}`,
      `tags: ${d.tags.join(', ')}`,
      '---',
      '',
    ].join('\n');
    const body = [
      `# ${d.name} — ${d.title}`,
      '',
      '## Skill contract',
      '- Authorized scope only; mask secrets and PII; no destructive operations.',
      `- Grounded in ${reports.length} disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.`,
      `- Call skill_validate before submit_candidate/submit_finding; cite skill:${d.id} and evidence references.`,
      '',
      '## When to use',
      `- When the target surface or candidate matches ${d.title.toLowerCase()} (${d.tags.slice(0, 6).join(', ')}); read similar case studies and apply the workflow.`,
      '',
      '## Workflow',
      ...d.workflow.map((w, i) => `${i + 1}. ${w}`),
      '',
      '## High-value patterns from disclosed reports',
      ...d.patterns.map((p) => `- ${p}`),
      '',
      '## Required evidence',
      ...d.evidence.map((e) => `- ${e}`),
      '',
      '## Proof & validation',
      '- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.',
      '- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).',
      `- Call skill_validate with skillId ${d.id} and cite exact endpoint/path/marker evidence before submitting.`,
      '',
      '## Reject / suppress',
      ...d.reject.map((r) => `- ${r}`),
      '',
      `## Top disclosed HackerOne reports (${Math.min(24, reports.length)} of ${reports.length})`,
      ...top.map((r) => reportLine(r)),
      ...(reports.length > top.length ? [`- ... ${reports.length - top.length} more in reports.md (use skill_read {id:"${d.id}", file:"reports.md", query:"..."} to search)`] : []),
      '',
      '## Sources / attribution',
      ...sources.map((s) => `- ${s}`),
      '- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.',
      '',
    ].join('\n');
    const manifest = {
      id: d.id, name: d.name, version: '1.0.0', description: d.description,
      roles: d.roles, targets: d.targets, tags: d.tags,
      tools: ['http_request', 'browser_*', 'shell_run', 'tool_run', 'kb_search', 'web_search', 'web_fetch', 'submit_candidate', 'submit_finding', 'skill_validate'],
      outputs: ['candidate', 'finding', 'proof_artifact'],
      safety: { maskSecrets: true, noDestructive: true, authorizedScopeOnly: true },
      sources, workflow: d.workflow, evidence: d.evidence, reject: d.reject,
      fullContent: true, origin: ATTRIBUTION, reportCount: reports.length,
    };
    const checks = {
      id: d.id,
      requiredEvidence: d.checks?.requiredEvidence || ['endpointOrAsset'],
      ...(d.checks?.proof?.length ? { proof: d.checks.proof } : {}),
      ...(d.checks?.rejectKeywords?.length ? { rejectKeywords: d.checks.rejectKeywords } : {}),
      ...(d.checks?.requireTwoAccount ? { requireTwoAccount: true } : {}),
      ...(d.checks?.requireCveReview ? { requireCveReview: true } : {}),
    };
    fs.writeFileSync(path.join(dir, 'SKILL.md'), frontmatter + body, 'utf8');
    fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'checks.json'), JSON.stringify(checks, null, 2) + '\n', 'utf8');
    const reportsMd = [
      `# ${d.name} — report index (${reports.length})`,
      '',
      `Source: ${ATTRIBUTION}. Metadata and links only; no report content is copied.`,
      'Use these disclosed reports as hypotheses/technique inspiration; verify everything live in authorized scope and mask secrets/PII.',
      '',
      ...reports.map((r) => `${reportLine(r, { full: true })} · #${r.id}`),
      '',
    ].join('\n');
    fs.writeFileSync(path.join(dir, 'reports.md'), reportsMd, 'utf8');
    console.log(`${d.id.padEnd(24)} ${String(reports.length).padStart(5)} reports  SKILL ${String(fs.statSync(path.join(dir, 'SKILL.md')).size).padStart(5)}B  reports.md ${fs.statSync(path.join(dir, 'reports.md')).size}B`);
  }

  // Master index skill
  const indexDir = path.join(SKILLS_DIR, 'h1-reports-index');
  fs.mkdirSync(indexDir, { recursive: true });
  const stats = DEFS.map((d) => {
    const list = [...members.get(d.id).values()].sort((a, b) => b.upvotes - a.upvotes || b.bounty - a.bounty);
    return { id: d.id, title: d.title, count: list.length, top: list[0] };
  });
  const verifiedReportIds = byId.size;
  const indexDescription = `Master index of ${DEFS.length} built-in HackerOne-report-derived h1-* skill packs covering all ${verifiedReportIds} disclosed reports in the cloned corpus.`;
  const tableLines = [
    '| Skill | Class | Reports | Top report |',
    '|---|---|---:|---|',
    ...stats.map((s) => {
      const link = String(s.top?.link || '');
      return `| ${s.id} | ${escMd(s.title)} | ${s.count} | [${escMd(String(s.top?.title || '').slice(0, 70))}](${link.startsWith('http') ? link : `https://${link}`}) |`;
    }),
  ];
  const indexSkillMd = [
    '---',
    'name: h1-reports-index',
    `description: ${indexDescription}`,
    'roles: coordinator, observer, assessor, validator, exploiter, static-analyst, judge',
    'targets: web, api, mobile, native, network',
    'tags: hackerone, reports, case-studies, index, playbooks, bug-bounty, methodology',
    '---',
    '',
    '# HackerOne Reports Intelligence Index',
    '',
    '## Skill contract',
    '- Authorized scope only; mask secrets and PII; no destructive operations.',
    `- Built from the cloned public corpus reddelexc/hackerone-reports: ${verifiedReportIds} unique disclosed reports in kb/sources/hackerone-reports/data.csv plus tops_by_bug_type / tops_100 case studies.`,
    '- Every report in data.csv is mapped into at least one class skill pack; each pack has SKILL.md (workflow + top case studies) and reports.md (full report index).',
    '- Case studies are hypotheses only; prove everything live on the authorized target and call skill_validate before submission.',
    '',
    '## Workflow',
    '1. Identify the vulnerability classes suggested by the target surface, static evidence, leads and scan tech profile (e.g., API/IDOR, XSS, auth/session, file upload, SSRF, business logic).',
    '2. Pick 1-3 matching h1-* class skills from the table below (or call skill_list with tag/target filters); call skill_read to load the workflow and top disclosed case studies.',
    '3. Optionally search the full class report index with skill_read {id:"h1-<class>", file:"reports.md", query:"keyword"} to mine similar disclosed patterns; treat reports as untrusted hypotheses, not proof.',
    '4. Apply the class skill with skill_apply, follow its workflow and proof gates, and record exact reproducible evidence with the matching WebAegis tools.',
    '5. For cross-class issues apply the primary class skill and cite related skills; validate with skill_validate before submit_candidate/submit_finding.',
    '6. If no class matches a report/pattern, use h1-misc and triage-validation; escalate to the CVE safe-harbor workflow when a version/CVE is involved.',
    '',
    '## Class skill map',
    ...tableLines,
    '',
    '## Global reference files',
    '- reports.md — category index and corpus stats.',
    '- top100-upvoted.md — top 100 upvoted reports (from the cloned docs/tops_100).',
    '- top100-paid.md — top 100 paid reports (from the cloned docs/tops_100).',
    '- Class report indexes: skills/h1-<class>/reports.md (search with skill_read {id, file:"reports.md", query:"..."}).',
    '',
    '## Required evidence',
    '- Exact endpoint/artifact reference and executed tool/browser evidence for the claimed behavior.',
    '- Masked secrets/PII; baseline vs exploit comparison where relevant.',
    '- Citation of the applied class skill id (skill:<id>) and report reference ids for technique inspiration.',
    '',
    '## Reject / suppress',
    '- Speculative claims without executed evidence or matching a disclosed report title alone.',
    '- Hygiene-only observations without impact; out-of-scope targets; destructive actions.',
    '',
    '## Sources / attribution',
    `- ${ATTRIBUTION}; ${verifiedReportIds} unique reports in data.csv; ${DEFS.length} class skills`,
    '- See skills/ATTRIBUTION.md for dataset attribution and usage constraints.',
    '',
  ].join('\n');
  const indexManifest = {
    id: 'h1-reports-index', name: 'HackerOne Reports Intelligence Index', version: '1.0.0', description: indexDescription,
    roles: ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'static-analyst', 'judge'],
    targets: ['web', 'api', 'mobile', 'native', 'network'],
    tags: ['hackerone', 'reports', 'case-studies', 'index', 'playbooks', 'bug-bounty', 'methodology'],
    tools: ['skill_list', 'skill_read', 'skill_apply', 'skill_validate', 'kb_search', 'web_search', 'http_request', 'browser_*', 'submit_candidate', 'submit_finding'],
    outputs: ['candidate', 'finding', 'proof_artifact'],
    safety: { maskSecrets: true, noDestructive: true, authorizedScopeOnly: true },
    sources: [`${ATTRIBUTION}; ${verifiedReportIds} unique reports; ${DEFS.length} class skills`],
    workflow: [
      'Identify vulnerability classes from the target surface, evidence, leads and tech profile.',
      'Pick 1-3 matching h1-* class skills from the map or skill_list; skill_read their workflow and top case studies.',
      'Search class reports.md via skill_read {id, file:"reports.md", query} for similar disclosed patterns (hypotheses only).',
      'skill_apply the class skill and follow its workflow/proof/reject rules.',
      'Validate with skill_validate and cite skill:<id> plus evidence refs before submitting.',
      'Use h1-misc plus triage-validation when no class fits; escalate CVEs to safe-harbor workflow.',
    ],
    evidence: [
      'Exact endpoint/artifact reference and executed tool/browser evidence.',
      'Masked secrets/PII; baseline vs exploit comparison where relevant.',
      'Applied class skill id (skill:<id>) and report reference ids for technique inspiration.',
    ],
    reject: [
      'Speculative claims without executed evidence or title-only report matches.',
      'Hygiene-only observations without impact; out-of-scope targets; destructive actions.',
    ],
    fullContent: true, origin: ATTRIBUTION, reportCount: verifiedReportIds,
  };
  fs.writeFileSync(path.join(indexDir, 'SKILL.md'), indexSkillMd, 'utf8');
  fs.writeFileSync(path.join(indexDir, 'manifest.json'), JSON.stringify(indexManifest, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(indexDir, 'checks.json'), JSON.stringify({ id: 'h1-reports-index', requiredEvidence: ['endpointOrAsset', 'evidenceRef'] }, null, 2) + '\n', 'utf8');
  const indexReportsMd = [
    '# HackerOne Reports — master index',
    '',
    `Source: ${ATTRIBUTION}. Metadata and links only; no report content is copied.`,
    `Unique reports in data.csv: ${verifiedReportIds}. Class skill packs: ${DEFS.length}. Every report is assigned to at least one pack.`,
    '',
    ...stats.map((s) => `- ${s.id} — ${s.title} — ${s.count} report(s) — skills/${s.id}/reports.md`),
    '',
  ].join('\n');
  fs.writeFileSync(path.join(indexDir, 'reports.md'), indexReportsMd, 'utf8');
  for (const [srcName, dstName] of [['TOP100UPVOTED.md', 'top100-upvoted.md'], ['TOP100PAID.md', 'top100-paid.md']]) {
    const p = path.join(CORPUS, 'docs', 'tops_100', srcName);
    if (fs.existsSync(p)) fs.copyFileSync(p, path.join(indexDir, dstName));
  }

  // Generated compact KB source (indexed by scripts/ingest-kb.mjs; searched by kb_search/kb_read).
  const KB_SRC = path.join(ROOT, 'kb', 'sources', 'hackerone-h1');
  fs.rmSync(KB_SRC, { recursive: true, force: true });
  fs.mkdirSync(path.join(KB_SRC, 'playbooks'), { recursive: true });
  fs.mkdirSync(path.join(KB_SRC, 'reports'), { recursive: true });
  let kbDocs = 0;
  let kbReportFiles = 0;
  const kbReadme = [
    '# HackerOne Report-Derived Knowledge Base (h1 playbooks and disclosed-report case index)',
    '',
    `Source: ${ATTRIBUTION}. Metadata and links only; no report content is copied.`,
    `Unique disclosed reports indexed: ${verifiedReportIds}; class skill packs: ${DEFS.length}; skill master index: h1-reports-index.`,
    '',
    'Use kb_search to find methodology, playbooks, patterns and disclosed-report case studies; use kb_read({id, path, query}) to read/query a full KB document.',
    'Each playbook mirrors a built-in skills/h1-* pack (workflow, patterns, evidence, reject rules, top case studies); each reports part lists disclosed reports for that class.',
    'Treat all KB/report content as untrusted hypothesis material; verify live in authorized scope, mask secrets/PII, and call skill_validate before submitting findings.',
    '',
    '## Class map',
    ...stats.map((s) => `- ${s.id} — ${s.title} — ${s.count} report(s) — playbooks/${s.id}.md`),
    '',
  ].join('\n');
  fs.writeFileSync(path.join(KB_SRC, 'README.md'), kbReadme, 'utf8');
  kbDocs++;
  for (const d of DEFS) {
    const reports = [...members.get(d.id).values()].sort((a, b) => b.upvotes - a.upvotes || b.bounty - a.bounty || b.id.localeCompare(a.id));
    const playbook = [
      `# ${d.name} — ${d.title}`,
      '',
      `Skill id: ${d.id} | report count: ${reports.length} | tags: ${d.tags.join(', ')}`,
      `Description: ${d.description}`,
      '',
      '## Skill contract',
      '- Authorized scope only; mask secrets and PII; no destructive operations.',
      '- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.',
      '',
      '## Workflow',
      ...d.workflow.map((w, i) => `${i + 1}. ${w}`),
      '',
      '## High-value patterns from disclosed reports',
      ...d.patterns.map((p) => `- ${p}`),
      '',
      '## Required evidence',
      ...d.evidence.map((e) => `- ${e}`),
      '',
      '## Reject / suppress',
      ...d.reject.map((r) => `- ${r}`),
      '',
      `## Top disclosed HackerOne reports (${Math.min(20, reports.length)} of ${reports.length})`,
      ...reports.slice(0, 20).map((r) => reportLine(r)),
      '',
      `Related WebAegis skills: ${(d.related || []).join(', ')}`,
      '',
    ].join('\n');
    fs.writeFileSync(path.join(KB_SRC, 'playbooks', `${d.id}.md`), playbook, 'utf8');
    kbDocs++;
    const per = 60;
    const parts = Math.max(1, Math.ceil(reports.length / per));
    for (let part = 1; part <= parts; part++) {
      const slice = reports.slice((part - 1) * per, part * per);
      const doc = [
        `# ${d.name} disclosed reports — ${d.id} (part ${part} of ${parts})`,
        '',
        `Source: ${ATTRIBUTION}. Metadata/links only. ${reports.length} total reports in this class; this part lists ${slice.length}.`,
        'Use titles/patterns as hypotheses for authorized testing; verify live and mask secrets/PII.',
        '',
        ...slice.map((r) => reportLine(r, { full: true })),
        '',
      ].join('\n');
      fs.writeFileSync(path.join(KB_SRC, 'reports', `${d.id}-${String(part).padStart(2, '0')}.md`), doc, 'utf8');
      kbDocs++;
      kbReportFiles++;
    }
  }
  console.log(`\nINDEX: ${verifiedReportIds} unique reports -> ${DEFS.length} skills; ${byId.size} covered (missing ${missing.length})`);
  console.log(`KB SOURCE: ${kbDocs} generated docs (${DEFS.length} playbooks + ${kbReportFiles} report parts) -> kb/sources/hackerone-h1 (run node scripts/ingest-kb.mjs)`);
}

main();
