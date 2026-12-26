import { icon } from './icons.js';
import { state, esc, safeHref, SEV_COLORS, CAT_LABELS, fmtDate, validationStateOf, isValidFindingUi, priorityForFinding } from './core.js';
import { severityBadge, catBadge, sourceBadge, infoDot } from './ui.js';
import { renderMarkdown, renderMarkdownText } from './markdown.js';

function validationBadgeHtml(vstate) {
  if (vstate === 'confirmed') return '<span class="pill v-confirmed">' + icon('check', 10) + ' PoC verified</span>';
  if (vstate === 'observed') return '<span class="pill v-observed">' + icon('eye', 10) + ' directly observed</span>';
  if (vstate === 'failed') return '<span class="pill v-failed">' + icon('x', 10) + ' not reproduced · candidate</span>';
  return '<span class="pill v-candidate">' + icon('clock', 10) + ' candidate · needs PoC</span>';
}

export function renderDrawer() {
  const root = document.getElementById('drawer-root');
  if (!root) return;
  const d = state.ui.drawer;
  if (!d || !d.finding) { root.innerHTML = ''; return; }
  const f = d.finding;
  const sev = f.severity || 'info';
  const e = f.evidence || {};
  const loc = [e.file || e.endpoint || '', e.line ? ':' + e.line : ''].join('');
  const statusLabel = { open: 'Open', confirmed: 'Confirmed', false_positive: 'False positive', fixed: 'Fixed' }[f.status || 'open'] || 'Open';
  const triageBtn = (status, label, ic) => `<button type="button" class="btn btn-sm ${f.status === status ? 'btn-primary' : ''}" data-action="triage" data-status="${status}">${icon(ic, 13)} ${label}</button>`;
  const vstate = validationStateOf(f);
  const isValid = isValidFindingUi(f);
  const val = f.validation || {};
  const scanObj = state.scan && state.scan.id === d.scanId ? state.scan : ((state.findingsCache && state.findingsCache.get && state.findingsCache.get(d.scanId)) || null);
  const shots = (scanObj?.screenshots || []).filter((s) => (f.screenshots || []).includes(s.id) || f.id === s.findingId);
  const valNotes = {
    confirmed: 'This finding is counted as VALID: a PoC/proof or verification actually executed successfully.',
    observed: 'Legacy observed heuristic state: NOT counted as a valid finding until an agent verifies impact with an executed proof and confirmation.',
    failed: 'This candidate is NOT a valid finding: a proof was attempted but did not reproduce. It is excluded from valid findings, chains and severity counts until proven.',
    unproven: 'This candidate is NOT a valid finding: it is a static hypothesis with no executed PoC/proof yet. It is excluded from valid findings, chains and severity counts until proven.',
  };

  const evidenceBits = [];
  if (e.source || e.sink) {
    evidenceBits.push(`<div class="flow-chips"><span>source</span><span class="flow-chip">${esc(e.source || 'n/a')}</span><span>${icon('arrowRight', 12)}</span><span>sink</span><span class="flow-chip sink">${esc(e.sink || 'n/a')}</span></div>`);
  }
  if (e.snippet) evidenceBits.push(`<pre class="code-block">${esc(e.snippet)}</pre>`);
  if (e.value) {
    const shown = state.ui.revealSecret ? e.value : (e.masked || '••••••••');
    evidenceBits.push(`<div class="secret-row">${icon('key', 13)}<span class="val">${esc(shown)}</span><button type="button" class="btn btn-sm btn-ghost" data-action="reveal-secret">${icon('eye', 12)} ${state.ui.revealSecret ? 'Hide value' : 'Reveal value'}</button></div><div class="tiny dim" style="margin-top:6px">Matched value is masked in reports and exports. Revealing is local to this drawer.</div>`);
  }

  root.innerHTML = `<div class="drawer-overlay" data-action="close-drawer"></div>
  <aside class="drawer" style="--sev:${SEV_COLORS[sev] || '#8b5cf6'}" role="dialog" aria-modal="true" aria-label="Finding details">
    <div class="drawer-head">
      <button type="button" class="btn btn-icon drawer-close" data-action="close-drawer" title="Close (Esc)" aria-label="Close">${icon('x', 16)}</button>
      <div class="drawer-badges">
        ${severityBadge(sev)}
        ${catBadge(f.category)}
        ${validationBadgeHtml(vstate)}
        <span class="pill">${esc(f.confidence || 'medium')} confidence</span>
        ${sourceBadge(f)}
        <span class="pill status-${esc(f.status || 'open')}">${esc(statusLabel)}</span>
      </div>
      <div class="drawer-title">${esc(f.title)}</div>
      <div class="flex wrap gap-6 mt-12">
        ${(f.tags || []).slice(0, 8).map((t) => `<span class="tag ${String(t).startsWith('escalation') || String(t).startsWith('chain') ? 'hot' : ''}">${esc(t)}</span>`).join('')}
      </div>
    </div>
    <div class="drawer-body">
      <div class="risk-grid">
        <div class="meta-card"><div class="k">Confidence</div><div class="v">${esc(f.confidence || 'medium')}</div></div>
        <div class="meta-card"><div class="k">CWE</div><div class="v">${esc(f.cwe || 'n/a')}</div></div>
        <div class="meta-card"><div class="k">CVSS</div><div class="v">${f.cvss?.score ?? '—'}<small>${esc(f.cvss?.vector || '')}</small></div></div>
        <div class="meta-card priority ${priorityForFinding(f).toLowerCase()}"><div class="k">Priority</div><div class="v">${priorityForFinding(f)}</div></div>
      </div>
      <div class="validation-box ${isValid ? 'valid' : 'candidate'}">
        <div class="val-head">${validationBadgeHtml(vstate)} ${val.method ? `<span class="pill">${esc(val.method)}</span>` : ''}${!isValid ? '<span class="tiny dim">not counted as a valid finding</span>' : ''}</div>
        <div class="val-text">${esc(valNotes[vstate] || '')} ${infoDot('Confirmed = executed proof; observed = captured runtime evidence; candidates are excluded from valid counts until proven.')}</div>
        ${val.note ? `<div class="val-note">${esc(val.note)}</div>` : ''}
        ${(val.pocUrl || val.payload || val.canary || val.marker) ? `<div class="val-proof">${val.pocUrl ? `<div><b>PoC URL:</b> <span class="mono">${esc(val.pocUrl)}</span></div>` : ''}${val.payload ? `<div><b>Payload:</b> <span class="mono">${esc(val.payload)}</span></div>` : ''}${val.canary ? `<div><b>Canary navigation:</b> <span class="mono">${esc(val.canary)}</span></div>` : ''}${val.marker ? `<div><b>Verified marker:</b> <span class="mono">${esc(val.marker)}</span></div>` : ''}</div>` : ''}
        ${val.attempts ? `<div class="tiny dim">Browser proof attempts: ${esc(val.attempts)}</div>` : ''}
        ${f.verified && isValid ? `<div class="tiny dim" style="margin-top:6px">Human reproduction is still recommended before submission.</div>` : ''}
        ${!isValid ? `<div class="tiny dim" style="margin-top:6px">To become valid, this needs a successful PoC/proof (e.g. read-only boundary GET with matching evidence, browser proof, or runtime observation). Ask the Validator/agent or verify manually with controlled accounts.</div>` : ''}
      </div>
      ${f.judgeNote ? `<div class="ai-note"><div class="who">${icon('layers', 12)} Judge note</div>${renderMarkdown(f.judgeNote)}</div>` : ''}
      ${f.summary ? `<div class="drawer-section"><h4>${icon('fileText', 13)} Summary</h4>${renderMarkdown(f.summary)}</div>` : ''}
      ${f.impact ? `<div class="drawer-section"><h4>${icon('zap', 13)} Impact</h4>${renderMarkdown(f.impact)}</div>` : ''}
      ${f.llm?.rationale ? `<div class="ai-note"><div class="who">${icon('sparkles', 12)} AI analyst note${f.llm.agentName ? ' - ' + esc(f.llm.agentName) : ''}</div>${renderMarkdown(f.llm.rationale)}</div>` : ''}
      ${evidenceBits.length || loc ? `<div class="drawer-section">
        <h4>${icon('code', 13)} Evidence</h4>
        ${loc ? `<div class="evidence-loc">${esc(loc)}${e.column ? `:${esc(e.column)}` : ''}</div>` : ''}
        ${e.endpoint && e.endpoint !== e.file ? `<div class="evidence-loc">endpoint: ${esc(e.endpoint)}</div>` : ''}
        ${evidenceBits.join('')}
      </div>` : ''}
      ${f.poc ? `<div class="drawer-section"><h4>${icon('target', 13)} Verification / PoC</h4>${renderMarkdown(f.poc)}</div>` : ''}
      ${shots.length ? `<div class="drawer-section"><h4>${icon('eye', 13)} Screenshots</h4>${shots.map((s) => `<figure class="drawer-shot"><img src="${esc(s.url)}" alt="${esc(s.caption || s.pageTitle || 'screenshot')}" loading="lazy"/><figcaption>${esc(s.caption || s.reason || s.pageTitle || '')}${s.pageUrl ? ` — ${esc(s.pageUrl)}` : ''}</figcaption></figure>`).join('')}</div>` : ''}
      ${f.remediation ? `<div class="drawer-section"><h4>${icon('shield', 13)} Remediation</h4><p>${esc(f.remediation)}</p></div>` : ''}
      ${Array.isArray(f.references) && f.references.length ? `<div class="drawer-section"><h4>${icon('external', 13)} References</h4><div class="refs-list">${f.references.map((r) => `<a href="${safeHref(r)}" target="_blank" rel="noopener noreferrer">${icon('external', 12)}<span>${esc(r)}</span></a>`).join('')}</div></div>` : ''}
      <div class="triage-row">
        ${triageBtn('confirmed', 'Confirm', 'check')}
        ${triageBtn('false_positive', 'False positive', 'x')}
        ${triageBtn('fixed', 'Mark fixed', 'shield')}
        ${triageBtn('open', 'Reopen', 'refresh')}
        <span class="spacer"></span>
        <button type="button" class="btn btn-sm" data-action="retest-finding" data-scan-id="${esc(d.scanId || '')}" data-finding-id="${esc(f.id)}">${icon('refresh', 13)} Retest</button>
        <button type="button" class="btn btn-sm" data-action="copy-finding-md">${icon('copy', 13)} Copy Markdown</button>
        <button type="button" class="btn btn-sm btn-danger" data-action="delete-finding" data-scan-id="${esc(d.scanId || '')}" data-finding-id="${esc(f.id)}">${icon('trash', 13)} Delete</button>
      </div>
      <div class="tiny dim">Finding <span class="mono">${esc(f.id)}</span> · source ${esc(f.source || 'static')}${f.agent ? ' · agent ' + esc(f.agent) : ''}${f.createdAt ? ' · ' + esc(fmtDate(f.createdAt)) : ''}</div>
    </div>
  </aside>`;
}

export function buildFindingMarkdown(f) {
  const sev = f.severity || 'info';
  const e = f.evidence || {};
  const lines = [];
  lines.push(`### [${sev.toUpperCase()}] ${f.title}`);
  lines.push('');
  lines.push(`- **Category:** ${CAT_LABELS[f.category] || f.category}${f.type ? ` (${f.type})` : ''}`);
  lines.push(`- **Severity / confidence:** ${sev} / ${f.confidence || 'medium'}`);
  { const v = f.validation || {}; const st = v.state || (f.verified ? 'confirmed' : 'unproven'); lines.push(`- **Validation:** ${st}${v.method ? ` via ${v.method}` : ''}${v.pocUrl ? ` — PoC: ${v.pocUrl}` : ''}${v.payload ? ` — payload: \`${v.payload}\`` : ''}${v.canary ? ` — canary: ${v.canary}` : ''}${v.note ? ` — ${v.note}` : ''}`); }
  lines.push(`- **CWE:** ${f.cwe || 'n/a'}${f.cvss?.vector ? ` · **CVSS:** ${f.cvss.score} ${f.cvss.vector}` : ''}`);
  lines.push(`- **Priority:** ${priorityForFinding(f)}`);
  lines.push(`- **Retest:** re-run this vulnerability with the agents from the Findings view or finding details.`);
  if (e.file || e.endpoint) lines.push(`- **Affected asset:** \`${e.file || e.endpoint}${e.line ? ':' + e.line : ''}\`${e.endpoint && e.endpoint !== e.file ? ` · endpoint \`${e.endpoint}\`` : ''}`);
  lines.push(`- **Source:** ${f.source || 'static'}${f.agent ? ` (${f.agent})` : ''} · **Finding id:** \`${f.id}\``);
  lines.push('');
  if (f.summary) { lines.push(`**Summary.** ${f.summary}`, ''); }
  if (f.impact) { lines.push(`**Impact.** ${f.impact}`, ''); }
  if (e.source || e.sink) { lines.push(`_Source:_ \`${e.source || 'n/a'}\` → _Sink:_ \`${e.sink || 'n/a'}\``, ''); }
  if (e.snippet) { lines.push('**Evidence.**', '', '```text', String(e.snippet).replace(/```/g, '``\u200b`'), '```', ''); }
  if (e.value) { lines.push(`Matched value (masked): \`${e.masked || '••••'}\` — full value omitted from the report.`, ''); }
  if (f.llm?.rationale) { lines.push(`**AI analyst note (${f.llm.agentName || f.agent || 'agent'}).** ${f.llm.rationale}`, ''); }
  if (f.poc) { lines.push(`**Verification / PoC.** ${f.poc}`, ''); }
  if (f.remediation) { lines.push(`**Remediation.** ${f.remediation}`, ''); }
  if (Array.isArray(f.references) && f.references.length) { lines.push('**References.**', '', ...f.references.map((r) => `- ${r}`), ''); }
  return lines.join('\n');
}
