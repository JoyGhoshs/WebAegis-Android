import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './store.js';
import { findBrowser } from './crawl.js';
import { findingsForReport } from './finding-ops.js';
import { SEVERITY_META, severityCounts, redactSecretShapes } from './findings.js';
import { getReportConfig } from './scope-ops.js';

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function redact(text) {
  let s = String(text ?? '');
  s = redactSecretShapes(s);
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[email redacted]');
  s = s.replace(/\b(?:\+?\d[\d\s().-]{7,}\d)\b/g, (m) => (m.replace(/\D/g, '').length >= 8 ? '[number redacted]' : m));
  return s;
}

function fmtEv(f) {
  const e = f.evidence || {};
  const loc = e.endpoint || e.file || '';
  return e.line ? `${loc}:${e.line}` : loc;
}

function screenshotData(scan, shot) {
  const scanKey = String(scan.id || 'scan').replace(/[^A-Za-z0-9_-]/g, '_');
  const base = path.join(ROOT, 'data', 'scans', scanKey, 'screenshots');
  const candidates = [path.join(base, shot.name || ''), path.join(base, `${shot.id || ''}.png`)];
  for (const p of candidates) {
    try {
      if (p && fs.existsSync(p) && fs.statSync(p).isFile()) {
        const buf = fs.readFileSync(p);
        return `data:image/png;base64,${buf.toString('base64')}`;
      }
    } catch { }
  }
  return '';
}

function findingHtml(scan, f, index) {
  const detail = f.pocContext ? f : findingsForReport({ ...scan, findings: [f] })[0] || f;
  const ctx = detail.pocContext || {};
  const meta = SEVERITY_META[f.severity] || SEVERITY_META.info;
  const reportCfg = getReportConfig(scan);
  const shots = reportCfg.includeScreenshots === false ? [] : (ctx.screenshots || []).map((s) => ({ ...s, data: screenshotData(scan, s) })).filter((s) => s.data);
  const warnings = ctx.warnings || f.pocWarnings || [];
  const steps = ctx.stepsToReproduce || [];
  const req = ctx.requestEvidence || {};
  const resp = ctx.responseEvidence || {};
  const reqHeaders = req.headers && typeof req.headers === 'object' ? Object.entries(req.headers).map(([k, v]) => `${k}: ${String(v).slice(0, 200)}`).join('\n') : '';
  return `<section class="finding sev-${esc(f.severity || 'info')}">
    <div class="finding-head">
      <div class="finding-num">${index + 1}</div>
      <div>
        <h2>${esc(f.title)}</h2>
        <div class="meta-line"><span class="sev ${esc(f.severity || 'info')}">${esc(meta.label)}</span><span class="pill">${esc(f.category || '')}${f.type ? ` / ${esc(f.type)}` : ''}</span><span class="pill">${esc(f.confidence || '')} confidence</span><span class="pill">${esc(ctx.method || 'GET')} ${esc(f.validation?.state || 'candidate')}</span></div>
      </div>
    </div>
    <table class="meta-table">
      <tr><th>Finding ID</th><td>${esc(f.id)}${f.occurrences && f.occurrences > 1 ? ` <span class="pill">${esc(f.occurrences)} occurrences</span>` : ''}</td><th>Priority / CVSS</th><td>${esc(meta.priority)} / ${esc(f.cvss?.score ?? '-')} ${f.cvss?.vector ? `<span class="mono">${esc(f.cvss.vector)}</span>` : ''}</td></tr>
      <tr><th>CWE</th><td>${esc(f.cwe || 'n/a')}</td><th>Status / Validation</th><td>${esc(f.status || 'open')} / ${esc(f.validation?.state || 'unproven')}${f.validation?.method ? ` via ${esc(f.validation.method)}` : ''}</td></tr>
      <tr><th>Affected asset</th><td colspan="3">${esc(fmtEv(f))}</td></tr>
      <tr><th>Source</th><td>${esc(f.source || 'static')}${f.agent ? ` (${esc(f.agent)})` : ''}</td><th>Updated</th><td>${esc(f.updatedAt || f.createdAt || '')}</td></tr>
    </table>
    ${warnings.length ? `<div class="warnings"><b>Verification warnings:</b><ul>${warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div>` : ''}
    ${f.summary ? `<h3>Summary</h3><p>${esc(f.summary)}</p>` : ''}
    ${f.impact ? `<h3>Impact</h3><p>${esc(f.impact)}</p>` : ''}
    <h3>Steps to reproduce</h3>
    <ol class="steps">${steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
    <h3>Detection methodology</h3>
    <p>${esc(ctx.detectionMethodology || f.detectionMethodology || '')}</p>
    <h3>Proof of Concept</h3>
    <table class="poc-table">
      <tr><th>URL</th><td class="mono">${esc(ctx.url || req.url || '')}</td></tr>
      <tr><th>Method</th><td>${esc(ctx.method || req.method || 'GET')}</td></tr>
      <tr><th>Request</th><td><pre>${esc(`${req.method || ctx.method || 'GET'} ${req.url || ctx.url || ''}${reqHeaders ? `\n${reqHeaders}` : ''}${req.body ? `\n\n${String(req.body).slice(0, 2000)}` : ''}`)}</pre></td></tr>
      <tr><th>Response</th><td><pre>${esc(`Status: ${resp.status ?? '-'}\nContent-Type: ${resp.contentType || '-'}\nLength: ${resp.length ?? '-'}\n\n${redact(String(resp.preview || '').slice(0, 3000))}`)}</pre></td></tr>
      ${f.poc ? `<tr><th>PoC detail</th><td>${esc(f.poc)}</td></tr>` : ''}
      ${f.validation?.payload ? `<tr><th>Payload</th><td class="mono">${esc(f.validation.payload)}</td></tr>` : ''}
      ${f.validation?.marker || f.validation?.canary ? `<tr><th>Marker / Canary</th><td class="mono">${esc(f.validation.marker || f.validation.canary)}</td></tr>` : ''}
    </table>
    ${shots.length ? `<h3>Visual proof (screenshots)</h3>${shots.map((s) => `<figure class="shot"><img src="${s.data}" alt="${esc(s.caption || s.pageTitle || 'screenshot')}"/><figcaption>${esc(s.caption || s.pageTitle || s.pageUrl || 'Captured screenshot')}${s.pageUrl ? ` — ${esc(s.pageUrl)}` : ''}</figcaption></figure>`).join('')}` : '<p class="muted">No screenshot attached to this finding. The Proof of Concept above contains the recorded request/response evidence.</p>'}
    ${f.evidence?.snippet ? `<h3>Evidence excerpt</h3><pre>${esc(String(f.evidence.snippet).slice(0, 4000))}</pre>` : ''}
    ${f.remediation ? `<h3>Remediation</h3><p>${esc(f.remediation)}</p>` : ''}
    ${Array.isArray(f.references) && f.references.length ? `<h3>References</h3><ul>${f.references.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
    ${Array.isArray(f.occurrencesList) && f.occurrencesList.length ? `<h3>Additional occurrences</h3><ul>${f.occurrencesList.slice(-10).map((o) => `<li>${esc(o.endpoint || o.file || '')}${o.note ? ` — ${esc(o.note)}` : ''} <span class="muted">${esc(o.at || '')}</span></li>`).join('')}</ul>` : ''}
  </section>`;
}

export function buildPdfHtml(scan) {
  const cfg = scan.config || {};
  const reportCfg = getReportConfig(scan);
  const findings = findingsForReport(scan);
  const counts = severityCounts(findings);
  const host = (() => { try { return new URL(cfg.target).host; } catch { return cfg.target || 'target'; } })();
  const synthesis = scan.synthesis || {};
  const auth = scan.authStatus || {};
  const shots = reportCfg.includeScreenshots === false ? [] : (Array.isArray(scan.screenshots) ? scan.screenshots : []);
  const candidates = reportCfg.includeCandidates === false ? [] : (scan.candidates || []);
  const leads = reportCfg.includeLeads === false ? [] : (scan.leads || []);
  const planSteps = reportCfg.includeMethodology === false ? [] : (scan.plan?.steps || []);
  const agents = reportCfg.includeMethodology === false ? [] : (scan.agents || []);
  const toolRuns = reportCfg.includeMethodology === false ? [] : (scan.toolRuns || []);
  return `<!doctype html><html><head><meta charset="utf-8"/><title>${esc(reportCfg.title || `WebAegis Assessment - ${host}`)}</title>
<style>
@page { size: A4; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", Arial, sans-serif; color: #1f2937; font-size: 11px; line-height: 1.5; margin: 0; }
h1 { font-size: 24px; margin: 0 0 6px; color: #111827; }
h2 { font-size: 16px; margin: 0 0 6px; color: #111827; }
h3 { font-size: 12px; margin: 14px 0 4px; color: #111827; text-transform: uppercase; letter-spacing: .04em; }
p { margin: 0 0 8px; }
ul, ol { margin: 4px 0 8px; padding-left: 20px; }
li { margin: 2px 0; }
.cover { border-bottom: 4px solid #7c5cff; padding-bottom: 16px; margin-bottom: 18px; }
.cover-meta { display: grid; grid-template-columns: 1fr 1fr; gap: 4px 18px; margin-top: 10px; font-size: 10.5px; }
.cover-meta b { color: #4b5563; }
.summary-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin: 12px 0; }
.summary-card { border: 1px solid #d1d5db; border-radius: 8px; padding: 8px; text-align: center; }
.summary-card b { display: block; font-size: 18px; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 9.5px; font-weight: 700; text-transform: uppercase; border: 1px solid #d1d5db; margin-right: 4px; }
.sev.critical, .finding.sev-critical .sev { background: #fee2e2; color: #991b1b; border-color: #fecaca; }
.sev.high, .finding.sev-high .sev { background: #ffedd5; color: #9a3412; border-color: #fed7aa; }
.sev.medium, .finding.sev-medium .sev { background: #fef9c3; color: #854d0e; border-color: #fde68a; }
.sev.low, .finding.sev-low .sev { background: #e0f2fe; color: #075985; border-color: #bae6fd; }
.sev.info, .finding.sev-info .sev { background: #f1f5f9; color: #475569; border-color: #e2e8f0; }
.finding { border: 1px solid #d1d5db; border-radius: 10px; padding: 12px 14px; margin: 0 0 14px; page-break-inside: avoid; }
.finding-head { display: flex; gap: 10px; align-items: flex-start; margin-bottom: 8px; }
.finding-num { width: 24px; height: 24px; border-radius: 50%; background: #7c5cff; color: #fff; display: flex; align-items: center; justify-content: center; font-weight: 700; flex: 0 0 auto; }
.meta-line { margin-top: 4px; }
.meta-table, .poc-table { width: 100%; border-collapse: collapse; margin: 6px 0 8px; }
.meta-table th, .meta-table td, .poc-table th, .poc-table td { border: 1px solid #e5e7eb; padding: 5px 7px; text-align: left; vertical-align: top; font-size: 10.5px; }
.meta-table th, .poc-table th { background: #f3f4f6; width: 16%; font-weight: 600; color: #374151; }
pre { background: #0f172a; color: #e2e8f0; border-radius: 6px; padding: 8px 10px; font-family: Consolas, Menlo, monospace; font-size: 9.5px; white-space: pre-wrap; word-break: break-word; margin: 0; max-height: 260px; overflow: hidden; }
.mono { font-family: Consolas, Menlo, monospace; }
.muted { color: #6b7280; }
.pill { display: inline-block; border: 1px solid #d1d5db; border-radius: 999px; padding: 1px 7px; font-size: 9.5px; margin-right: 4px; color: #374151; }
.warnings { background: #fffbeb; border: 1px solid #fcd34d; color: #92400e; border-radius: 6px; padding: 8px 10px; margin: 6px 0 10px; }
.steps li { margin: 3px 0; }
.shot { margin: 8px 0 12px; page-break-inside: avoid; }
.shot img { max-width: 100%; max-height: 420px; border: 1px solid #d1d5db; border-radius: 6px; }
.shot figcaption { font-size: 9.5px; color: #6b7280; margin-top: 3px; }
table.list { width: 100%; border-collapse: collapse; margin: 8px 0 14px; }
table.list th, table.list td { border: 1px solid #d1d5db; padding: 4px 6px; text-align: left; font-size: 10px; vertical-align: top; }
table.list th { background: #f3f4f6; }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.eyebrow { font-size: 10px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; color: #7c5cff; }
.page-break { page-break-before: always; }
</style></head><body>
<div class="cover">
  <div class="eyebrow">${esc(reportCfg.assessmentType || 'WebAegis Security Assessment Report')}</div>
  <h1>${esc(reportCfg.title || host)}</h1>
  <div class="cover-meta">
    ${reportCfg.client ? `<div><b>Client / organization:</b> ${esc(reportCfg.client)}</div>` : ''}
    ${reportCfg.preparedBy ? `<div><b>Prepared by:</b> ${esc(reportCfg.preparedBy)}</div>` : ''}
    <div><b>Target:</b> ${esc(cfg.target || '')}</div>
    <div><b>Generated:</b> ${esc(new Date().toISOString())}</div>
    <div><b>Mode:</b> ${esc(cfg.mode || 'offline')}</div>
    <div><b>Crawler:</b> ${esc(scan.crawlerMode || 'n/a')}</div>
    <div><b>Authorization:</b> ${cfg.authorized ? 'Operator confirmed authorization' : 'Not confirmed'}</div>
    <div><b>Authenticated session:</b> ${auth.ok ? 'Yes' : auth.configured ? 'Configured, login not confirmed' : 'No'}</div>
    <div><b>Scan status:</b> ${esc(scan.status || '')}</div>
    <div><b>Findings:</b> ${findings.length} valid / ${candidates.length} candidates / ${leads.length} leads</div>
    ${(Array.isArray(cfg.scopeInclude) && cfg.scopeInclude.length) ? `<div><b>Scope include:</b> ${esc(cfg.scopeInclude.join(', '))}</div>` : ''}
    ${(Array.isArray(cfg.scopeExclude) && cfg.scopeExclude.length) ? `<div><b>Scope exclude:</b> ${esc(cfg.scopeExclude.join(', '))}</div>` : ''}
  </div>
</div>
<h2>Executive summary</h2>
<p>${esc(synthesis.executiveSummary || `${findings.length} valid finding(s) across ${(scan.pages || []).length} page(s), ${(scan.endpoints || []).length} endpoint(s) and ${(scan.scripts || []).length} script(s).`)}</p>
<div class="summary-grid">${['critical', 'high', 'medium', 'low', 'info'].map((s) => `<div class="summary-card"><b>${counts[s] || 0}</b><span class="sev ${s} badge">${SEVERITY_META[s].label}</span></div>`).join('')}</div>
<h2>Scope and methodology</h2>
<p>Authorized assessment of <b>${esc(cfg.target || '')}</b>. Recon combined browser crawling, script/source-map analysis, endpoint and API traffic mining, passive historical URL discovery (waybackurls), active crawling (katana), HTTP header fingerprinting (http_probe), vulnerability classification intelligence (vulnx) and agent-led multi-step validation. Heuristic detections are candidates only; findings in this report passed an executed proof/agent verification with a concrete impact statement.</p>${reportCfg.scopeNotes ? `<p><b>Scope notes:</b> ${esc(reportCfg.scopeNotes).replace(/\n/g, '<br/>')}</p>` : ''}
${planSteps.length ? `<h3>Assessment plan</h3><table class="list"><thead><tr><th>Step</th><th>Agent</th><th>Status</th><th>Result</th></tr></thead><tbody>${planSteps.map((s) => `<tr><td>${esc(s.id)} ${esc(s.title)}</td><td>${esc(s.agent)}</td><td>${esc(s.status)}</td><td>${esc(String(s.resultSummary || '').slice(0, 300))}</td></tr>`).join('')}</tbody></table>` : ''}
${agents.length ? `<h3>Agents</h3><table class="list"><thead><tr><th>Agent</th><th>Mode</th><th>Status</th><th>Steps</th><th>Summary</th></tr></thead><tbody>${agents.map((a) => `<tr><td>${esc(a.name)}</td><td>${esc(a.mode || '')}</td><td>${esc(a.status || '')}</td><td>${esc(a.steps || 0)}</td><td>${esc(String(a.summary || '').slice(0, 300))}</td></tr>`).join('')}</tbody></table>` : ''}
<h2 class="page-break">Verified findings</h2>
${findings.length ? findings.map((f, i) => findingHtml(scan, f, i)).join('') : '<p class="muted">No valid findings were produced for this assessment.</p>'}
${candidates.length ? `<h2 class="page-break">Candidates (not valid findings)</h2><table class="list"><thead><tr><th>Severity</th><th>Title</th><th>Category / Type</th><th>Validation</th></tr></thead><tbody>${candidates.slice(0, 80).map((c) => `<tr><td><span class="sev ${esc(c.severity || 'info')} badge">${esc(c.severity || 'info')}</span></td><td>${esc(c.title)}</td><td>${esc(c.category || '')} / ${esc(c.type || '')}</td><td>${esc(c.validation?.state || 'unproven')}</td></tr>`).join('')}</tbody></table>` : ''}
${leads.length ? `<h2>Leads requiring verification</h2><table class="list"><thead><tr><th>Priority</th><th>Kind</th><th>Title</th><th>Suggested test</th></tr></thead><tbody>${leads.slice(0, 60).map((l) => `<tr><td>${esc(l.priority || '')}</td><td>${esc(l.kind || '')}</td><td>${esc(l.title || '')}</td><td>${esc(String(l.suggestedTest || '').slice(0, 260))}</td></tr>`).join('')}</tbody></table>` : ''}
${shots.length ? `<h2>Assessment screenshots</h2>${shots.slice(0, 30).map((s) => { const data = screenshotData(scan, s); return data ? `<figure class="shot"><img src="${data}" alt="${esc(s.caption || s.pageTitle || 'screenshot')}"/><figcaption>${esc(s.caption || s.reason || s.pageTitle || '')} — ${esc(s.pageUrl || '')}</figcaption></figure>` : ''; }).join('')}` : ''}
${toolRuns.length ? `<h2>Tooling audit</h2><table class="list"><thead><tr><th>Tool</th><th>Target</th><th>Exit</th><th>Preview</th></tr></thead><tbody>${toolRuns.slice(-60).map((t) => `<tr><td>${esc(t.tool)}</td><td>${esc(String(t.target || '').slice(0, 120))}</td><td>${esc(t.exitCode)}${t.timedOut ? ' timeout' : ''}</td><td>${esc(String(t.outputPreview || '').slice(0, 180))}</td></tr>`).join('')}</tbody></table>` : ''}
<p class="muted">Generated by WebAegis for authorized security testing. Verify findings manually before external submission; secrets and personal data are redacted. Report id ${esc(scan.id || '')}.</p>
</body></html>`;
}

export async function generatePdfBuffer(scan) {
  const executablePath = findBrowser();
  if (!executablePath) throw new Error('PDF export requires Chromium/Chrome. Install Chromium or enable the headless browser.');
  const { chromium } = await import('playwright-core');
  const browser = await chromium.launch({ headless: true, executablePath, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  try {
    const page = await browser.newPage();
    await page.setContent(buildPdfHtml(scan), { waitUntil: 'load', timeout: 30000 });
    const pdf = await page.pdf({ format: 'A4', printBackground: true, margin: { top: '14mm', bottom: '16mm', left: '12mm', right: '12mm' }, displayHeaderFooter: true, headerTemplate: '<div></div>', footerTemplate: '<div style="width:100%;font-size:8px;color:#6b7280;padding:0 12mm;display:flex;justify-content:space-between"><span>WebAegis security assessment</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>' });
    return Buffer.from(pdf);
  } finally {
    await browser.close().catch(() => { });
  }
}
