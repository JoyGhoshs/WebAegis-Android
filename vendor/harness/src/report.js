import { SEVERITY_META, SEVERITY_RANK, sortFindings, severityCounts, maskSecret } from './findings.js';
import { findingDetail } from './finding-ops.js';
import { getReportConfig } from './scope-ops.js';

function safeConfig(config = {}) {
  const out = { ...config };
  if (out.provider) {
    out.provider = { ...out.provider };
    delete out.provider.apiKey;
    delete out.provider.headers;
  }
  if (Array.isArray(out.accounts)) out.accounts = out.accounts.map((a) => ({ label: String(a?.label || ''), role: String(a?.role || '') }));
  if (out.oob && typeof out.oob === 'object') { const o = { ...out.oob }; delete o.token; out.oob = o; }
  if (out.auth) {
    const a = { ...out.auth };
    for (const k of ['password', 'username', 'cookies', 'headers', 'headersText', 'usernameSelector', 'passwordSelector', 'submitSelector', 'tokenField']) delete a[k];
    delete a.usernameField; delete a.passwordField;
    out.auth = a;
  }
  return out;
}

function fmtEvidence(f) {
  const e = f.evidence || {};
  let loc = e.file || e.endpoint || '(not specified)';
  if (e.line) loc += `:${e.line}`;
  return loc;
}

function fenced(text, lang = '') {
  const body = String(text || '').replace(/```/g, '``\u200b`');
  return `\`\`\`${lang}\n${body}\n\`\`\``;
}

export function buildMarkdown(scan) {
  const findings = sortFindings(scan.findings || []);
  const counts = severityCounts(findings);
  const cfg = scan.config || {};
  const reportCfg = getReportConfig(scan);
  const synthesis = scan.synthesis || {};
  const pages = scan.pages || [];
  const scripts = scan.scripts || [];
  const endpoints = scan.endpoints || [];
  const sourceMaps = scan.sourceMaps || [];
  const lines = [];
  const host = (() => { try { return new URL(cfg.target).host; } catch { return cfg.target || 'target'; } })();

  lines.push(`# ${reportCfg.title || `WebAegis Web Application Assessment — ${host}`}`);
  lines.push('');
  if (reportCfg.client) lines.push(`**Client / organization:** ${reportCfg.client}`);
  if (reportCfg.preparedBy) lines.push(`**Prepared by:** ${reportCfg.preparedBy}`);
  if (reportCfg.assessmentType) lines.push(`**Assessment type:** ${reportCfg.assessmentType}`);
  lines.push(`**Target:** ${cfg.target}`);
  lines.push(`**Generated:** ${new Date().toISOString()}`);
  lines.push(`**Scan mode:** ${cfg.mode || 'offline'} · **Crawler:** ${scan.crawlerMode || 'n/a'} · **Scripts analyzed:** ${scripts.length}`);
  const auth = scan.authStatus || {};
  lines.push(`**Authenticated session:** ${auth.ok ? 'Yes — logged in; protected pages/APIs were crawled' : auth.configured ? 'Configured but login was NOT confirmed' : 'No credentials/login configured'}`);
  if (auth.ok && auth.note) lines.push(`**Session note:** ${String(auth.note).replace(/\s+/g, ' ').slice(0, 240)}`);
  lines.push(`**Authorization:** ${cfg.authorized ? 'Operator confirmed authorization to test this target' : 'Not confirmed'}`);
  const scopeInc = Array.isArray(cfg.scopeInclude) ? cfg.scopeInclude.filter(Boolean) : [];
  const scopeExc = Array.isArray(cfg.scopeExclude) ? cfg.scopeExclude.filter(Boolean) : [];
  if (scopeInc.length) lines.push(`**Scope include:** ${scopeInc.join(', ')}`);
  if (scopeExc.length) lines.push(`**Scope exclude:** ${scopeExc.join(', ')}`);
  if (reportCfg.scopeNotes) { lines.push(''); lines.push(`**Scope notes:** ${reportCfg.scopeNotes.replace(/\n/g, '  \n')}`); }
  lines.push('');
  lines.push('> This report was produced by an automated Web assessment harness for authorized security testing. Verify every finding manually before submission. Priority (P1-P5) reflects severity.');
  lines.push('');
  lines.push('## Executive summary');
  lines.push('');
  if (synthesis.executiveSummary) lines.push(synthesis.executiveSummary);
  else lines.push(`${findings.length} finding(s): ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low, ${counts.info} info across ${pages.length} page(s), ${scripts.length} script(s) and ${endpoints.length} endpoint(s).`);
  lines.push('');
  lines.push(`| Severity | Count |`);
  lines.push(`|---|---|`);
  for (const sev of ['critical', 'high', 'medium', 'low', 'info']) lines.push(`| ${SEVERITY_META[sev].label} | ${counts[sev] || 0} |`);
  lines.push('');

  if (Array.isArray(synthesis.chains) && synthesis.chains.length) {
    lines.push('### Attack chains & escalation candidates');
    lines.push('');
    for (const c of synthesis.chains) {
      lines.push(`- **${c.title}**${c.priority ? ` (${c.priority})` : ''} — ${c.impact}${c.findingIds?.length ? ` _Findings: ${c.findingIds.join(', ')}_` : ''}`);
    }
    lines.push('');
  }

  if (Array.isArray(synthesis.priorities) && synthesis.priorities.length) {
    lines.push('### Priorities');
    lines.push('');
    synthesis.priorities.forEach((p, i) => lines.push(`${i + 1}. ${p}`));
    lines.push('');
  }

  lines.push('## Findings');
  lines.push('');
  if (!findings.length) {
    lines.push('No findings were produced for this scan.');
    lines.push('');
  }

  findings.forEach((f0, i) => {
    const f = findingDetail(scan, f0);
    const pctx = f.pocContext || {};
    const meta = SEVERITY_META[f.severity] || SEVERITY_META.info;
    lines.push(`### ${i + 1}. [${meta.label}] ${f.title}`);
    lines.push('');
    lines.push(`- **Category:** ${f.category}${f.type ? ` (${f.type})` : ''}`);
    lines.push(`- **Severity / confidence:** ${meta.label} / ${f.confidence}${f.verified ? ' · **behaviorally verified**' : ''}`);
    lines.push(`- **Validation:** ${f.validation?.state || (f.verified ? 'confirmed' : 'unproven')}${f.validation?.method ? ` via ${f.validation.method}` : ''}${f.validation?.note ? ` — ${String(f.validation.note).replace(/\s+/g, ' ').slice(0, 260)}` : ''}`);
    if (f.verified && (f.validation?.pocUrl || f.validation?.payload || f.validation?.canary || f.validation?.marker)) {
      lines.push(`- **PoC proof:** ${[f.validation.pocUrl, f.validation.payload ? `payload=\`${f.validation.payload}\`` : '', f.validation.canary ? `canary=${f.validation.canary}` : '', f.validation.marker ? `marker=${f.validation.marker}` : ''].filter(Boolean).join(' · ')}`);
    }
    if (f.judgeNote) lines.push(`- **Judge note:** ${String(f.judgeNote).replace(/\s+/g, ' ').slice(0, 260)}`);
    lines.push(`- **CWE:** ${f.cwe || 'n/a'}${f.cvss?.vector ? ` · **CVSS:** ${f.cvss.score} \`${f.cvss.vector}\`` : ''}`);
    lines.push(`- **Priority:** ${meta.priority} (${meta.label})`);
    lines.push(`- **Affected asset:** \`${fmtEvidence(f)}\`${f.evidence?.endpoint ? ` · endpoint \`${f.evidence.endpoint}\`` : ''}`);
    lines.push(`- **Source:** ${f.source}${f.agent ? ` (${f.agent})` : ''} · **Finding id:** \`${f.id}\``);
    lines.push('');
    if (f.occurrences && f.occurrences > 1) lines.push(`- **Occurrences:** ${f.occurrences}`);
    if (pctx.warnings?.length) { lines.push(`- **Verification warnings:** ${pctx.warnings.join(' | ')}`); }
    lines.push('');
    if (f.summary) { lines.push(`**Summary.** ${f.summary}`); lines.push(''); }
    if (f.impact) { lines.push(`**Impact.** ${f.impact}`); lines.push(''); }
    const steps = pctx.stepsToReproduce || [];
    if (steps.length) { lines.push('**Steps to reproduce.**'); lines.push(''); steps.forEach((s, si) => lines.push(`${si + 1}. ${s}`)); lines.push(''); }
    if (pctx.detectionMethodology) { lines.push(`**Detection methodology.** ${pctx.detectionMethodology}`); lines.push(''); }
    const reqEv = pctx.requestEvidence || {};
    const respEv = pctx.responseEvidence || {};
    if (pctx.url || reqEv.url || reqEv.method || respEv.status) {
      lines.push('**Proof of Concept (request/response).**');
      lines.push('');
      lines.push(`- **URL:** \`${pctx.url || reqEv.url || ''}\` (${pctx.method || reqEv.method || 'GET'})`);
      if (respEv.status) lines.push(`- **Response:** HTTP ${respEv.status}${respEv.contentType ? `, ${respEv.contentType}` : ''}${respEv.length ? `, ${respEv.length} bytes` : ''}`);
      lines.push('');
      lines.push(fenced(`${reqEv.method || pctx.method || 'GET'} ${reqEv.url || pctx.url || ''}${reqEv.body ? `\n\n${String(reqEv.body).slice(0, 1500)}` : ''}`, 'http'));
      if (respEv.preview) { lines.push(''); lines.push(fenced(String(respEv.preview).slice(0, 2500), 'http')); }
      lines.push('');
    }
    if (f.evidence?.snippet || f.evidence?.value) {
      lines.push('**Evidence.**');
      lines.push('');
      if (f.evidence?.sink || f.evidence?.source) lines.push(`_Source:_ \`${f.evidence.source || 'n/a'}\` → _Sink:_ \`${f.evidence.sink || 'n/a'}\``);
      lines.push('');
      const snippet = f.evidence?.snippet || '';
      lines.push(fenced(snippet, 'text'));
      if (f.evidence?.value) {
        lines.push('');
        lines.push(`Matched value (masked): \`${f.evidence.masked || maskSecret(f.evidence.value)}\` — full value omitted from the report; inspect locally in the harness.`);
      }
      lines.push('');
    }
    if (f.llm?.rationale) { lines.push(`**AI analyst note (${f.llm.agentName || f.llm.agent || 'agent'}).** ${f.llm.rationale}`); lines.push(''); }
    if (f.poc) { lines.push(`**Verification / PoC.** ${f.poc}`); lines.push(''); }
    if (pctx.screenshots?.length && reportCfg.includeScreenshots !== false) {
      lines.push('**Screenshots.**');
      lines.push('');
      for (const s of pctx.screenshots) lines.push(`- ${s.caption || s.pageTitle || 'captured screenshot'} — ${s.url}`);
      lines.push('');
    }
    if (f.remediation) { lines.push(`**Remediation.** ${f.remediation}`); lines.push(''); }
    if (f.references?.length) {
      lines.push('**References.**');
      lines.push('');
      for (const r of f.references) lines.push(`- ${r}`);
      lines.push('');
    }
  });

  const candidates = reportCfg.includeCandidates === false ? [] : (scan.candidates || []);
  if (candidates.length) {
    lines.push('## Candidates — unproven (NOT valid findings)');
    lines.push('');
    lines.push('These static hypotheses did **not** pass a PoC/proof gate and are **excluded from the valid finding count**. They are listed for transparency: prove them with a safe test before reporting, or discard.');
    lines.push('');
    for (const c of candidates.slice(0, 60)) {
      lines.push(`- **[${String(c.severity || 'info').toUpperCase()}] ${c.title}** (\`${c.type || c.category}\`, ${c.category}) — validation: **${c.validation?.state || 'unproven'}**${c.validation?.method ? ` via ${c.validation.method}` : ''}${c.validation?.note ? ` — ${String(c.validation.note).replace(/\s+/g, ' ').slice(0, 220)}` : ''} · evidence \`${fmtEvidence(c)}\``);
    }
    lines.push('');
  }

  const leads = reportCfg.includeLeads === false ? [] : (scan.leads || []);
  if (leads.length) {
    lines.push('## Web & logic leads (verify impact before reporting)');
    lines.push('');
    lines.push('These are high-signal verification leads produced from the web structure, client-side logic and access-control analysis. They are **not confirmed findings** — confirm server-side enforcement with a controlled account before reporting, or discard if authorised behaviour.');
    lines.push('');
    leads.forEach((l, i) => {
      lines.push(`### L${i + 1}. [${String(l.priority || 'medium').toUpperCase()}] ${l.title}`);
      lines.push('');
      lines.push(`- **Kind:** \`${l.kind}\` · **Confidence:** ${l.confidence || 'medium'}`);
      if (l.evidence?.file || l.evidence?.endpoint) lines.push(`- **Where:** \`${l.evidence.file || ''}${l.evidence.line ? ':' + l.evidence.line : ''}\`${l.evidence.endpoint ? ` · endpoint \`${l.evidence.endpoint}\`` : ''}`);
      lines.push('');
      if (l.description) lines.push(`${l.description}`, '');
      if (l.why) lines.push(`**Why it matters.** ${l.why}`, '');
      if (l.suggestedTest) lines.push(`**Suggested test.** ${l.suggestedTest}`, '');
      if (l.evidence?.snippet) { lines.push(fenced(l.evidence.snippet, 'text')); lines.push(''); }
    });
  }

  if (reportCfg.includeSurface !== false) {
  lines.push('## Attack surface');
  lines.push('');
  lines.push('### Pages crawled');
  lines.push('');
  if (pages.length) {
    for (const p of pages) lines.push(`- ${p.url}${p.title ? ` — ${p.title}` : ''}${p.status ? ` (HTTP ${p.status})` : ''}`);
  } else lines.push('- none');
  lines.push('');
  lines.push('### Scripts captured');
  lines.push('');
  if (scripts.length) {
    for (const s of scripts.slice(0, 80)) lines.push(`- \`${s.id}\` [${s.kind}] ${s.url} (${s.size} bytes, ${s.lines} lines)`);
    if (scripts.length > 80) lines.push(`- … ${scripts.length - 80} more`);
  } else lines.push('- none');
  lines.push('');
  if (sourceMaps.length) {
    lines.push('### Source maps');
    lines.push('');
    for (const m of sourceMaps) lines.push(`- ${m.exposed ? '**EXPOSED**' : 'not accessible'} — ${m.url}${m.sourcesCount ? ` (${m.sourcesCount} sources)` : ''}`);
    lines.push('');
  }
  lines.push('### Noteworthy endpoints');
  lines.push('');
  const notable = endpoints.filter((e) => e.interesting || ['graphql', 'storage', 'websocket'].includes(e.kind));
  if (notable.length) {
    lines.push('| Method | Kind | URL | Tags | Source |');
    lines.push('|---|---|---|---|---|');
    for (const e of notable.slice(0, 60)) {
      lines.push(`| ${e.method} | ${e.kind} | \`${String(e.url).replace(/\|/g, '%7C')}\` | ${(e.tags || []).join(', ')} | ${e.sources?.[0]?.file || ''}:${e.sources?.[0]?.line || 0} |`);
    }
  } else lines.push('No notable endpoints extracted.');
  lines.push('');
  lines.push(`All endpoints: ${endpoints.length}.`);
  lines.push('');

  const forms = scan.forms || [];
  if (forms.length) {
    lines.push('### Forms discovered');
    lines.push('');
    for (const f of forms.slice(0, 30)) {
      lines.push(`- **${f.method}** \`${f.action}\`${f.hasPassword ? ' _(password form)_' : ''} — fields: ${(f.inputs || []).map((x) => `${x.name || '(unnamed)'}:${x.type}${x.hidden ? ':hidden' : ''}`).join(', ') || 'none'} (page \`${f.pageUrl || ''}\`)`);
    }
    lines.push('');
  }

  const samples = scan.apiSamples || [];
  if (samples.length) {
    lines.push('### Observed API samples (authenticated/unauthenticated browser traffic)');
    lines.push('');
    lines.push('| Method | URL | Status | Type | Request body (redacted) |');
    lines.push('|---|---|---|---|---|');
    for (const s of samples.slice(0, 40)) {
      lines.push(`| ${s.method} | \`${String(s.url).replace(/\|/g, '%7C')}\` | ${s.status} | ${String(s.contentType || '').replace(/\|/g, '/').slice(0, 40)} | ${String(s.requestBodyPreview || '').replace(/\|/g, '\\|').replace(/\s+/g, ' ').slice(0, 140)} |`);
    }
    lines.push('');
    lines.push('_Response bodies are not included in reports; only field names are cited in findings._');
    lines.push('');
  }

  if ((scan.probes || []).length) {
    lines.push('### Read-only verification probes (same-origin GET only)');
    lines.push('');
    lines.push('| URL | Status | Reason |');
    lines.push('|---|---|---|');
    for (const p of scan.probes) lines.push(`| \`${String(p.url).replace(/\|/g, '%7C')}\` | ${p.status} | ${String(p.reason || '').replace(/\|/g, '\\|').slice(0, 160)} |`);
    lines.push('');
  }

  const am = scan.appMap || {};
  const guards = [...(am.roleGuards || []), ...(am.featureGates || [])];
  if (guards.length) {
    lines.push('### Client-side gates observed');
    lines.push('');
    for (const g of guards.slice(0, 20)) lines.push(`- \`${g.file || ''}:${g.line || 0}\` — ${String(g.snippet || '').replace(/\s+/g, ' ').slice(0, 200)}`);
    lines.push('');
  }

  }

  if (reportCfg.includeMethodology !== false) {
  if (scan.blackboard?.length) {
    lines.push('## Swarm blackboard highlights');
    lines.push('');
    for (const e of scan.blackboard.slice(-30)) lines.push(`- **[${e.agentName} / ${e.kind}]** ${e.text}`);
    lines.push('');
  }
  if (scan.agents?.length) {
    lines.push('### Agents');
    lines.push('');
    lines.push('| Agent | Mode | Status | Steps | Tokens | Summary |');
    lines.push('|---|---|---|---|---|---|');
    for (const a of scan.agents) {
      lines.push(`| ${a.name} | ${a.mode || ''} | ${a.status} | ${a.steps || 0} | ${a.tokens || 0} | ${String(a.summary || '').replace(/\|/g, '\\|').replace(/\s+/g, ' ').slice(0, 240)} |`);
    }
    lines.push('');
    if (scan.usage?.totalTokens) lines.push(`Total LLM usage: ${scan.usage.totalTokens} tokens across ${scan.usage.llmCalls || '?'} call(s).`);
    lines.push('');
  }

  if (scan.plan?.steps?.length) {
    lines.push('## Dynamic assessment plan (Coordinator)');
    lines.push('');
    lines.push(`**Objective:** ${scan.plan.objective || ''}`);
    if (scan.plan.methodologyNotes) lines.push(`**Approach:** ${scan.plan.methodologyNotes}`);
    lines.push(`**Source:** ${scan.plan.source || 'llm'}${(scan.plan.rounds || []).length > 1 ? ` · replanned ${scan.plan.rounds.length - 1}×` : ''}`);
    lines.push('');
    for (const s of scan.plan.steps) lines.push(`- **${s.id} → ${s.agent}** — ${s.title} · _${s.status}_${s.resultSummary ? `: ${String(s.resultSummary).replace(/\s+/g, ' ').slice(0, 320)}` : ''}`);
    lines.push('');
  }
  if ((scan.interactions || []).length) {
    lines.push('### Deep crawl interactions');
    lines.push('');
    for (const it of scan.interactions.slice(0, 30)) lines.push(`- \`${it.pageUrl}\` — clicked <${String(it.tag || '').toLowerCase()}> "${it.text}"${it.urlChanged ? ' (URL changed)' : ''}${it.newScripts ? ` · +${it.newScripts} script(s)` : ''}${it.newApiCalls ? ` · +${it.newApiCalls} API call(s)` : ''}`);
    lines.push('');
  }
  if ((scan.browserActions || []).length) {
    lines.push('### Agent browser actions (audited)');
    lines.push('');
    for (const a of scan.browserActions.slice(0, 40)) lines.push(`- \`${a.tool}\` · ${a.ok ? 'ok' : 'refused/error'} — ${a.summary || a.input || ''}${a.reason ? ` _(${a.reason})_` : ''}`);
    lines.push('');
  }
  if ((scan.toolRuns || []).length) {
    lines.push('### Kali sandbox tool runs (argv-only, allowlisted)');
    lines.push('');
    lines.push('| Tool | Target | Exit | ms | Command | Output preview |');
    lines.push('|---|---|---|---|---|---|');
    for (const t of scan.toolRuns) lines.push(`| ${t.tool} | \`${String(t.target).replace(/\|/g, '%7C')}\` | ${t.exitCode}${t.timedOut ? ' (timeout)' : ''} | ${t.durationMs} | \`${String(t.argvPreview || '').replace(/\|/g, '\\|').slice(0, 120)}\` | ${String(t.outputPreview || '').replace(/\|/g, '\\|').replace(/\s+/g, ' ').slice(0, 160)} |`);
    lines.push('');
  }
  if ((scan.kbReferences || []).length) {
    lines.push('### Knowledge base references used');
    lines.push('');
    for (const k of scan.kbReferences.slice(0, 15)) {
      const refs = (k.results || []).map((r) => `${r.source}:${r.title}`).join('; ');
      lines.push(`- \`${k.query}\`${refs ? ` → ${refs}` : ''}`);
    }
    lines.push('');
  }

  lines.push('## Methodology');
  lines.push('');
  lines.push(`1. **Recon** — ${scan.crawlerMode === 'browser' ? 'loaded the target in a headless browser with deep safe UI interactions, capturing network responses, scripts, inline handlers, source maps, observed API traffic, forms, browser storage, cookies and headers.' : 'fetched HTML and referenced scripts over HTTP (browser execution unavailable or disabled).'}`);
  lines.push('2. **Static & web-logic analysis** — provider-specific secret detection, endpoint mining, acorn AST source→sink taint analysis, postMessage/origin checks, prototype-pollution heuristics, web/logic leads (access-control/logic/auth), excessive-data-exposure heuristics, CORS/source-map/cookie/storage checks and dependency fingerprinting. ALL heuristic detections are CANDIDATES only until an agent verifies impact with an executed proof and submits a confirmed finding.');
  lines.push('3. **PoC proof gate** — headless-browser proofs for DOM XSS/eval, postMessage, open redirect and prototype pollution; bounded read-only probes for IDOR/BOLA. Findings without a successful proof remain **candidates** and are excluded from the valid finding count.');
  lines.push(`4. **Agentic pentest loop** — mode \`${cfg.mode || 'offline'}\`${scan.usage?.totalTokens ? ` using ${scan.usage.totalTokens} LLM tokens` : ''}: a Coordinator dynamically plans KB-grounded steps (observe → assess → validate) with Observer/Assessor/Validator agents using browser, probe and Kali sandbox tools (or heuristic agents offline); the loop replans on new evidence and a Judge triages candidates, adjusts severity and synthesizes chains/priorities.`);
  lines.push('5. **Report** — valid findings (PoC/behaviour gated) are separated from unproven candidates and leads; severity, CVSS baseline and priority P1-P5 are included.');
  lines.push('');
  lines.push('**Limitations:** server-side vulnerabilities, business logic, and authenticated-only flows are not covered unless reached during crawling. Secret values are not actively validated. Priority reflects severity. Always test within program scope and report responsibly.');
  lines.push('');
  }

  return lines.join('\n');
}

export function buildJsonReport(scan) {
  const reportCfg = getReportConfig(scan);
  return {
    reportConfig: reportCfg,
    generator: 'WebAegis',
    version: '1.0.0',
    generatedAt: new Date().toISOString(),
    target: scan.config?.target,
    config: safeConfig(scan.config),
    authStatus: scan.authStatus || null,
    crawlerMode: scan.crawlerMode,
    status: scan.status,
    stats: scan.stats,
    synthesis: scan.synthesis || null,
    plan: scan.plan || null,
    judge: scan.judge || null,
    leads: (reportCfg.includeLeads === false ? [] : (scan.leads || [])).map((l) => ({ id: l.id, kind: l.kind, priority: l.priority, confidence: l.confidence, title: l.title, description: l.description, why: l.why, suggestedTest: l.suggestedTest, evidence: l.evidence, tags: l.tags })),
    candidates: (reportCfg.includeCandidates === false ? [] : (scan.candidates || [])).map((f) => ({
      id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity, confidence: f.confidence,
      validation: f.validation || null, summary: f.summary, evidence: { file: f.evidence?.file || '', line: f.evidence?.line || 0, endpoint: f.evidence?.endpoint || '', snippet: f.evidence?.snippet || '', value: f.evidence?.value ? maskSecret(f.evidence.value) : '' },
      tags: f.tags, source: f.source, agent: f.agent,
    })),
    interactions: scan.interactions || [],
    browserActions: scan.browserActions || [],
    toolRuns: (scan.toolRuns || []).map((t) => ({ id: t.id, tool: t.tool, title: t.title, target: t.target, argvPreview: t.argvPreview, ok: t.ok, exitCode: t.exitCode, timedOut: t.timedOut, durationMs: t.durationMs, outputPreview: t.outputPreview, reason: t.reason, at: t.at })),
    kbReferences: (scan.kbReferences || []).map((k) => ({ query: k.query, agent: k.agent, at: k.at, results: k.results })),
    proofSummary: scan.proofSummary || null,
    coverage: scan.coverage || null,
    chainCandidates: scan.chainCandidates || [],
    skillUsage: scan.skillUsage || [],
    evidenceBundles: (scan.evidenceBundles || []).map((b) => ({ id: b.id, findingId: b.findingId, title: b.title, validation: b.validation, asset: b.asset, artifactHashes: b.artifactHashes, exchanges: { requests: b.exchanges?.requests?.length || 0, probes: b.exchanges?.probes?.length || 0, apiSamples: b.exchanges?.apiSamples?.length || 0, browserActions: b.exchanges?.browserActions?.length || 0 } })),
    cveReviews: scan.cveReviews || [], supervisionRejected: (scan.supervisionRejected || []).map((r) => ({ title: r.title, type: r.type, reason: r.reason })),
    findings: sortFindings(scan.findings || []).map((f0) => {
      const f = findingDetail(scan, f0);
      return {
      id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity, confidence: f.confidence, verified: Boolean(f.verified),
      pocContext: f.pocContext || null, occurrences: f.occurrences || 1, occurrencesList: f.occurrencesList || [], mergedFrom: f.mergedFrom || [], screenshots: f.screenshots || [],
      validation: f.validation || null, cwe: f.cwe, cvss: f.cvss, priority: (SEVERITY_META[f.severity] || SEVERITY_META.info).priority, summary: f.summary, impact: f.impact,
      evidence: { ...f.evidence, value: f.evidence?.value ? maskSecret(f.evidence.value) : '' },
      poc: f.poc, remediation: f.remediation, references: f.references, tags: f.tags,
      source: f.source, agent: f.agent, llm: f.llm, status: f.status, createdAt: f.createdAt, updatedAt: f.updatedAt,
    };
    }),
    endpoints: (scan.endpoints || []).map((e) => ({ method: e.method, url: e.url, kind: e.kind, interesting: e.interesting, tags: e.tags, sources: e.sources })),
    pages: (reportCfg.includeSurface === false ? [] : (scan.pages || [])).map(({ html, ...meta }) => meta),
    forms: scan.forms || [],
    apiSamples: (scan.apiSamples || []).map((s) => ({ id: s.id, method: s.method, url: s.url, status: s.status, contentType: s.contentType, requestBodyPreview: s.requestBodyPreview, responseSize: s.responseSize, sameOrigin: s.sameOrigin })),
    probes: (scan.probes || []).map((p) => ({ id: p.id, method: p.method, url: p.url, status: p.status, contentType: p.contentType, reason: p.reason, at: p.at })),
    appMap: scan.appMap ? {
      technologies: scan.appMap.technologies, loginForms: scan.appMap.loginForms, roleGuards: scan.appMap.roleGuards,
      featureGates: scan.appMap.featureGates, privilegedRoutes: scan.appMap.privilegedRoutes, objectEndpoints: scan.appMap.objectEndpoints,
      sensitiveResponses: scan.appMap.sensitiveResponses, counts: scan.appMap.counts, auth: scan.appMap.auth,
    } : null,
    scripts: (scan.scripts || []).map(({ content, ...meta }) => meta),
    sourceMaps: scan.sourceMaps || [],
    swarm: {
      agents: (scan.agents || []).map((a) => ({ id: a.id, name: a.name, status: a.status, mode: a.mode, steps: a.steps, tokens: a.tokens, summary: a.summary })),
      blackboard: scan.blackboard || [],
      usage: scan.usage || null,
    },
    warnings: scan.warnings || [],
    disclaimer: 'Automated review output for authorized testing only. Verify findings manually; priority P1-P5 reflects severity.',
  };
}
