import { icon } from './icons.js';
import { state, esc, timeAgo, shortTarget, SEV_ORDER, SEV_COLORS, ROLE_ICONS, parseHeaders, lines, isValidFindingUi, LLM_ROLES, fmtTokens } from './core.js';
import { modePill, statusPill, findingCard, sevRank, infoDot } from './ui.js';

/* ==========================================================================
   Overview
   ========================================================================== */
function thMessage(ok) {
  if (ok) return 'connected';
  const configured = state.config?.tools?.configured;
  return configured ? 'configured' : 'optional / not configured';
}

export function renderOverviewView() {
  const scans = state.scans;
  const totals = { findings: 0, scripts: 0, endpoints: 0, pages: 0, candidates: 0, verified: 0, tokens: 0, tokensIn: 0, tokensOut: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
  for (const s of scans) {
    totals.findings += s.stats?.findings || 0;
    totals.scripts += s.stats?.scripts || 0;
    totals.endpoints += s.stats?.endpoints || 0;
    totals.pages += s.stats?.pages || 0;
    totals.candidates += s.stats?.candidates || 0;
    totals.verified += s.stats?.verified || 0;
    totals.tokens += Number(s.usage?.totalTokens) || 0;
    totals.tokensIn += Number(s.usage?.inputTokens) || 0;
    totals.tokensOut += Number(s.usage?.outputTokens) || 0;
    for (const k of SEV_ORDER) totals.bySeverity[k] += s.stats?.bySeverity?.[k] || 0;
  }
  const critical = totals.bySeverity.critical;
  const high = totals.bySeverity.high;
  const kb = state.config?.kb || {};
  const browserOk = state.config?.browser?.available;
  const toolsOk = state.config?.tools?.configured;

  const stats = `<div class="grid-5 stat-grid">
    <div class="card stat-card"><div class="stat-top"><span class="stat-label">Valid findings ${infoDot('Findings that passed the PoC/proof gate or were directly observed. Candidates awaiting proof are excluded.')}</span><span class="stat-icon">${icon('shield', 16)}</span></div><div class="stat-value">${totals.findings}</div><div class="stat-sub">${totals.verified} verified · ${totals.candidates} candidates</div></div>
    <div class="card stat-card"><div class="stat-top"><span class="stat-label">Critical / High ${infoDot('Valid findings rated critical or high severity (P1 / P2).')}</span><span class="stat-icon red">${icon('alert', 16)}</span></div><div class="stat-value">${critical + high}</div><div class="stat-sub">${critical} critical · ${high} high</div></div>
    <div class="card stat-card"><div class="stat-top"><span class="stat-label">Surface mapped ${infoDot('Unique endpoints, scripts and pages captured across assessments.')}</span><span class="stat-icon">${icon('radar', 16)}</span></div><div class="stat-value">${totals.endpoints}</div><div class="stat-sub">${totals.scripts} scripts · ${totals.pages} pages</div></div>
    <div class="card stat-card token-card"><div class="stat-top"><span class="stat-label">Tokens used ${infoDot('Total LLM tokens consumed across all assessments (input + output).')}</span><span class="stat-icon">${icon('cpu', 16)}</span></div><div class="stat-value">${fmtTokens(totals.tokens)}</div><div class="stat-sub">${fmtTokens(totals.tokensIn)} in · ${fmtTokens(totals.tokensOut)} out</div></div>
    <div class="card stat-card"><div class="stat-top"><span class="stat-label">Knowledge base ${infoDot('Documents indexed for offline retrieval.')}</span><span class="stat-icon">${icon('brain', 16)}</span></div><div class="stat-value">${kb.available ? `${kb.documents}` : '—'}</div><div class="stat-sub">${kb.available ? 'docs' : 'not built'}</div></div>
  </div>`;

  const profiles = state.llmProfiles || [];
  const connectedLlms = profiles.filter((p) => state.llmStatus?.[p.id]?.state === 'connected');
  const activeLlm = profiles.find((p) => p.id === state.llmActiveId) || connectedLlms[0] || profiles[0] || null;
  const activeLlmState = activeLlm ? (state.llmStatus?.[activeLlm.id]?.state || 'idle') : 'none';
  const llmText = activeLlm
    ? `${activeLlm.label || activeLlm.model || 'LLM'} · ${activeLlmState === 'connected' ? 'connected' : activeLlmState === 'error' ? 'needs key / check' : activeLlmState === 'testing' ? 'testing' : 'not tested'}`
    : 'not configured';
  const readiness = `<div class="card card-pad readiness-strip">
    <div class="flex wrap gap-6" style="align-items:center">
      <span class="ready-label">System ${infoDot('LLM connections are stored in this browser. Kali sandbox is optional. Keyless research and the knowledge base work offline. Chromium is used for browser proofs and agent browser tools.')}</span>
      <span class="pill ${activeLlmState === 'connected' ? 'v-confirmed' : activeLlmState === 'error' ? 'v-candidate' : ''}">${icon('cpu', 12)} LLM: ${esc(llmText)}</span>
      <span class="pill ${toolsOk ? 'v-confirmed' : ''}">${icon('terminal', 12)} Kali: ${thMessage(toolsOk)}</span>
      <span class="pill v-confirmed">${icon('globe', 12)} Research + KB</span>
      <span class="pill ${browserOk ? 'v-confirmed' : ''}">${icon('shield', 12)} Browser: ${browserOk ? 'Chromium' : 'static'}</span>
    </div>
  </div>`;

  if (!scans.length) {
    return `${stats}${readiness}
      <div class="card"><div class="empty">
        <div class="empty-icon">${icon('shield', 28)}</div>
        <div class="empty-title">No assessments yet</div>
        <div class="empty-text">Start an authorized assessment or run the demo lab.</div>
        <div class="empty-actions"><a class="btn btn-primary" href="#/new">${icon('plus', 15)} New assessment</a><button type="button" class="btn" data-action="start-demo">${icon('play', 14)} Demo lab</button></div>
      </div></div>`;
  }

  const totalSev = SEV_ORDER.reduce((a, k) => a + totals.bySeverity[k], 0);
  const R = 70; const C = 2 * Math.PI * R;
  let offset = 0;
  const donutSegs = SEV_ORDER.map((sev) => {
    const val = totals.bySeverity[sev] || 0;
    if (!val || !totalSev) return '';
    const dash = (val / totalSev) * C;
    const seg = `<circle cx="92" cy="92" r="${R}" fill="none" stroke="${SEV_COLORS[sev]}" stroke-width="15" stroke-dasharray="${dash.toFixed(2)} ${(C - dash).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"/>`;
    offset += dash;
    return seg;
  }).join('');
  const legend = SEV_ORDER.map((sev) => {
    const val = totals.bySeverity[sev] || 0;
    const pct = totalSev ? Math.max(2, Math.round((val / totalSev) * 100)) : 0;
    return `<div class="legend-row"><span class="legend-dot" style="background:${SEV_COLORS[sev]}"></span><span class="legend-name">${sev[0].toUpperCase() + sev.slice(1)}</span><span class="legend-count">${val}</span><span class="legend-bar"><i style="width:${pct}%;background:${SEV_COLORS[sev]}"></i></span></div>`;
  }).join('');
  const donut = `<div class="card card-pad">
    <div class="card-head"><div><div class="card-title">${icon('activity', 16)} Valid findings by severity</div><div class="card-sub">Unproven candidates are excluded from this chart</div></div></div>
    <div class="donut-wrap">
      <div class="donut-box">
        <svg width="184" height="184" viewBox="0 0 184 184" aria-hidden="true"><circle cx="92" cy="92" r="${R}" fill="none" stroke="rgba(15,23,42,.08)" stroke-width="15"/>${donutSegs}</svg>
        <div class="donut-center"><strong>${totalSev}</strong><span>findings</span></div>
      </div>
      <div class="legend">${legend}</div>
    </div>
  </div>`;

  const recentRows = scans.slice(0, 8).map((s) => {
    const hot = (s.stats?.bySeverity?.critical || 0) + (s.stats?.bySeverity?.high || 0);
    return `<tr class="clickable" data-action="open-scan" data-id="${esc(s.id)}">
      <td><div class="cell-target"><b>${esc(shortTarget(s))}</b><span>${esc(s.target || '')}</span></div></td>
      <td>${modePill(s.mode)}</td>
      <td>${statusPill(s.status)}</td>
      <td><span class="strong">${s.stats?.findings || 0}</span>${s.stats?.candidates ? ` <span class="tiny dim">+${s.stats.candidates} cand.</span>` : ''}</td>
      <td>${s.stats?.leads ? `<span class="pill">${s.stats.leads} leads</span>` : '<span class="dim">—</span>'}</td>
      <td>${hot ? `<span class="sev-badge high">${hot} hot</span>` : '<span class="dim">—</span>'}</td>
      <td class="nowrap dim">${esc(timeAgo(s.createdAt))}</td>
      <td class="row-actions"><button type="button" class="btn btn-icon btn-ghost row-delete" data-action="delete-assessment" data-id="${esc(s.id)}" title="Delete assessment" aria-label="Delete assessment">${icon('trash', 14)}</button></td>
    </tr>`;
  }).join('');

  const latestSummary = scans[0];
  const latest = state.latestDetail && state.latestDetail.id === latestSummary.id ? state.latestDetail : null;
  let latestBody;
  if (latest) {
    const top = [...(latest.findings || [])].sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
    latestBody = top.length
      ? `<div class="finding-list">${top.map((f) => findingCard(f, latest.id)).join('')}</div>`
      : '<div class="empty" style="padding:28px 10px"><div class="empty-text">No valid findings in the latest scan yet.</div></div>';
  } else {
    latestBody = '<div class="skeleton" style="height:84px;margin-bottom:9px"></div><div class="skeleton" style="height:84px;margin-bottom:9px"></div><div class="skeleton" style="height:84px"></div>';
  }
  const latestCard = `<div class="card card-pad latest-card">
    <div class="card-head"><div><div class="card-title">${icon('zap', 16)} Latest verified signals</div><div class="card-sub">${latest ? `From ${esc(shortTarget(latest))}` : 'Loading latest scan…'}</div></div><a class="card-link" href="#/scan/${encodeURIComponent(latestSummary.id)}">Open scan ${icon('arrowRight', 13)}</a></div>
    <div class="latest-scroll">${latestBody}</div>
  </div>`;

  return `${stats}${readiness}<div class="grid-2 mb-16">${donut}${latestCard}</div>
    <div class="card card-pad">
      <div class="card-head"><div><div class="card-title">${icon('clock', 16)} Recent assessments</div><div class="card-sub">Select an assessment to open its plan, findings and report.</div></div></div>
      <div class="table-wrap"><table class="table"><thead><tr><th>Target</th><th>Mode</th><th>Status</th><th>Valid</th><th>Leads</th><th>Hot</th><th>Started</th><th></th></tr></thead><tbody>${recentRows}</tbody></table></div>
    </div>`;
}

/* ==========================================================================
   New scan — modal wizard (5 steps)
   ========================================================================== */
export function initNewScan() {
  const d = { ...(state.config?.defaults || {}), ...(state.settings.defaults || {}) };
  const profiles = state.llmProfiles || [];
  const connected = profiles.filter((p) => state.llmStatus?.[p.id]?.state === 'connected');
  const activeId = [state.llmActiveId, connected[0]?.id, profiles[0]?.id].find((id) => id && profiles.some((p) => p.id === id)) || '';
  state.newScan = {
    step: 1,
    target: '', authorized: false,     mode: d.mode && d.mode !== 'offline' ? d.mode : 'swarm',
    useBrowser: d.useBrowser !== false, headless: d.headless !== false, sourceMaps: d.sourceMaps !== false,
    deepScan: d.deepScan !== false, maxInteractions: d.maxInteractions ?? 12,
    activeTools: d.activeTools !== false, maxToolRuns: d.maxToolRuns ?? 8,
    maxPages: d.maxPages || 20, maxDepth: d.maxDepth ?? 3, maxSteps: d.maxSteps || 10,
    swarmConcurrency: d.swarmConcurrency || 3, maxLlmCalls: d.maxLlmCalls || 64,
    maxBrowserActions: d.maxBrowserActions ?? 80, maxRequests: d.maxRequests ?? 80,
    probeLimit: d.probeLimit ?? 30, maxShellRuns: d.maxShellRuns ?? 60,
    customInstructions: d.customInstructions || '',
    llmProfileId: activeId,
    usePerRole: LLM_ROLES.some((role) => Boolean(state.llmRoleMap?.[role])),
    llmRoleMap: Object.fromEntries(LLM_ROLES.map((role) => [role, state.llmRoleMap?.[role] || ''])),
    scopeInclude: '', scopeExclude: '', extraTargets: '',
    auth: {
      mode: 'none', loginUrl: '', username: '', password: '',
      usernameField: 'username', passwordField: 'password', tokenField: '',
      successUrlIncludes: '', usernameSelector: '', passwordSelector: '', submitSelector: '',
      headersText: '', cookies: '', allowProbes: false,
    },
    error: '',
  };
}

export function resolveScanLlmSelection(n) {
  const profiles = state.llmProfiles || [];
  const connected = profiles.filter((p) => state.llmStatus?.[p.id]?.state === 'connected');
  const selectedId = [n.llmProfileId, state.llmActiveId, connected[0]?.id, profiles[0]?.id].find((id) => id && profiles.some((p) => p.id === id)) || '';
  const selected = profiles.find((p) => p.id === selectedId) || null;
  const roleMap = {};
  for (const role of LLM_ROLES) {
    const id = n.usePerRole ? (n.llmRoleMap?.[role] || '') : '';
    const p = id ? profiles.find((x) => x.id === id) : null;
    roleMap[role] = p ? p.id : (selected ? selected.id : '');
  }
  const used = new Map();
  if (selected && n.mode !== 'offline') used.set(selected.id, selected);
  if (n.mode !== 'offline') {
    for (const role of LLM_ROLES) {
      const p = profiles.find((x) => x.id === roleMap[role]);
      if (p) used.set(p.id, p);
    }
  }
  const toPayload = (p) => ({
    id: p.id, label: p.label || p.model || p.baseUrl || p.id, wire: p.wire === 'anthropic' ? 'anthropic' : 'openai',
    baseUrl: String(p.baseUrl || '').trim(), model: String(p.model || '').trim(), apiKey: p.apiKey || '',
    headers: parseHeaders(p.headersText), authStyle: p.authStyle || 'x-api-key',
    temperature: Number(p.temperature) || 0.2, maxTokens: Number(p.maxTokens) || 2048,
  });
  return { selected, roleMap, providers: [...used.values()].map(toPayload), providerPayload: selected && n.mode !== 'offline' ? toPayload(selected) : undefined };
}

export function buildScanPayload(n) {
  const llm = resolveScanLlmSelection(n);
  return {
    target: String(n.target || '').trim(),
    authorized: true,
    mode: n.mode,
    provider: llm.providerPayload,
    providers: llm.providers,
    roleProviders: llm.roleMap,
    auth: {
      mode: n.auth.mode,
      loginUrl: String(n.auth.loginUrl || '').trim(),
      username: n.auth.username || '',
      password: n.auth.password || '',
      usernameField: n.auth.usernameField || 'username',
      passwordField: n.auth.passwordField || 'password',
      tokenField: String(n.auth.tokenField || '').trim(),
      successUrlIncludes: String(n.auth.successUrlIncludes || '').trim(),
      usernameSelector: String(n.auth.usernameSelector || '').trim(),
      passwordSelector: String(n.auth.passwordSelector || '').trim(),
      submitSelector: String(n.auth.submitSelector || '').trim(),
      headers: parseHeaders(n.auth.headersText),
      cookies: n.auth.cookies || '',
      allowProbes: Boolean(n.auth.allowProbes),
    },
    useBrowser: Boolean(n.useBrowser),
    headless: Boolean(n.headless),
    sourceMaps: Boolean(n.sourceMaps),
    deepScan: Boolean(n.deepScan),
    maxInteractions: Number(n.maxInteractions) || 0,
    activeTools: Boolean(n.activeTools),
    maxToolRuns: Number(n.maxToolRuns) || 0,
    maxPages: Number(n.maxPages) || 20,
    maxDepth: n.maxDepth === '' ? 3 : Number(n.maxDepth),
    maxSteps: Number(n.maxSteps) || 10,
    swarmConcurrency: Number(n.swarmConcurrency) || 3,
    maxLlmCalls: Number(n.maxLlmCalls) || 64,
    maxBrowserActions: Number(n.maxBrowserActions) || 80,
    maxRequests: Number(n.maxRequests) || 80,
    probeLimit: Number(n.probeLimit) || 30,
    maxShellRuns: n.maxShellRuns === '' ? 60 : Number(n.maxShellRuns),
    customInstructions: String(n.customInstructions || '').slice(0, 6000),
    scopeInclude: lines(n.scopeInclude),
    scopeExclude: lines(n.scopeExclude),
    targets: lines(n.extraTargets),
  };
}

export function validateWizardStep(n, step) {
  const target = String(n.target || '').trim();
  if (step === 1) {
    if (!target) return 'Step 1: enter a target URL.';
    try {
      const u = new URL(target);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'Step 1: only http:// and https:// URLs are supported.';
    } catch { return 'Step 1: that does not look like a valid URL.'; }
    if (!n.authorized) return 'Step 1: confirm you are authorized to test this target.';
  }
  if (step === 2 && n.mode !== 'offline') {
    const profiles = state.llmProfiles || [];
    if (!profiles.length) return 'Step 2: add an LLM connection in Settings.';
    const llm = resolveScanLlmSelection(n);
    if (!llm.selected) return 'Step 2: select an LLM connection.';
    try { const u = new URL(llm.selected.baseUrl); if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'Step 2: the selected LLM base URL must use http:// or https://.'; } catch { return 'Step 2: the selected LLM connection has no valid base URL. Fix it in Settings.'; }
    if (!String(llm.selected.model || '').trim()) return 'Step 2: the selected LLM connection has no model. Edit it in Settings and load models.';
    if (n.usePerRole) {
      for (const role of LLM_ROLES) {
        const pid = n.llmRoleMap?.[role];
        if (!pid) continue;
        const p = profiles.find((x) => x.id === pid);
        if (!p) return `Step 2: the ${role} model selection is missing. Choose another or use the default connection.`;
        if (!String(p.model || '').trim() || !String(p.baseUrl || '').trim()) return `Step 2: the ${role} model selection is incomplete. Fix it in Settings or use the default connection.`;
      }
    }
  }
  if (step === 3 && n.auth.mode !== 'none') {
    const hasCreds = Boolean(String(n.auth.username || '').trim() || String(n.auth.password || '').trim());
    const hasManual = Boolean(String(n.auth.cookies || '').trim() || String(n.auth.headersText || '').trim());
    if (!hasCreds && !hasManual) return 'Step 3: provide a username and password, or manual auth headers/cookies, when authentication is enabled.';
    if (hasCreds && (!String(n.auth.username || '').trim() || !String(n.auth.password || '').trim())) return 'Step 3: both username and password are required for credential-based login.';
  }
  return '';
}

const STEPS = [
  { n: 1, label: 'Target', icon: 'target' },
  { n: 2, label: 'Mode & AI', icon: 'cpu' },
  { n: 3, label: 'Authentication', icon: 'lock' },
  { n: 4, label: 'Deep scan', icon: 'radar' },
  { n: 5, label: 'Review', icon: 'check' },
];

function stepTarget(n) {
  return `<div class="wizard-step-pane">
    <div class="wz-lead">${icon('target', 18)}<div><h3>Target ${infoDot('Enter the in-scope URL. An explicit authorization confirmation is required before any request is sent.')}</h3><p>In-scope URL and authorization.</p></div></div>
    <label class="field"><span class="field-label">Target URL <em>http:// or https://</em></span>
      <div class="input-wrap">${icon('globe', 16, 'icon')}<input class="input input-lg" id="target-input" type="url" spellcheck="false" placeholder="https://app.example.com/" data-scope="new" data-bind="target" value="${esc(n.target)}"></div>
    </label>
    <div class="flex wrap gap-6 mt-8"><button type="button" class="btn btn-sm btn-ghost" data-action="use-demo-target">${icon('sparkles', 13)} Use demo target</button><span class="tiny dim">Local lab at <span class="mono">/demo/</span></span></div>
    <label class="field" style="margin-top:14px"><span class="field-label">Additional in-scope targets <em>optional - one URL per line, auto-added to scope</em></span><textarea class="textarea" rows="2" spellcheck="false" placeholder="https://api.example.com/&#10;https://admin.example.com/" data-scope="new" data-bind="extraTargets">${esc(n.extraTargets || '')}</textarea></label>
    <label class="check-row ${n.authorized ? 'checked' : ''}" style="margin-top:18px"><input type="checkbox" data-scope="new" data-bind="authorized" ${n.authorized ? 'checked' : ''}><span class="check-text"><b>I confirm I am authorized to test this target.</b> ${infoDot('It is within a bug bounty scope, your own asset, or you have written permission. Stay within scope; avoid destructive actions (deletion, DoS, real payments) unless strictly needed for a proof.')}</span></label>
    <div class="wz-callout">${icon('shield', 15)}<span>Authorized testing only. Stay in scope; all actions are logged.</span></div>
  </div>`;
}

function wizardLlmHtml(n) {
  const profiles = state.llmProfiles || [];
  if (!profiles.length) {
    return `<div class="wizard-llm-empty wz-callout">${icon('cpu', 15)}<span>No LLM connection configured. Add a connection to run agents. <a href="#/settings" class="btn btn-sm btn-ghost" style="margin-left:8px">Configure LLM</a></span></div>`;
  }
  const connected = profiles.filter((p) => state.llmStatus?.[p.id]?.state === 'connected');
  const llm = resolveScanLlmSelection(n);
  const selected = llm.selected || profiles[0];
  const st = state.llmStatus?.[selected.id] || { state: 'idle' };
  const statusPill = st.state === 'connected' ? `<span class="pill v-confirmed">${icon('check', 11)} connected${st.latencyMs !== undefined ? ` · ${esc(st.latencyMs)}ms` : ''}</span>` : st.state === 'testing' ? `<span class="pill v-candidate">testing…</span>` : st.state === 'error' ? `<span class="pill v-failed">${icon('alert', 11)} needs attention</span>` : `<span class="pill">not tested yet</span>`;
  const options = profiles.map((p) => {
    const ps = state.llmStatus?.[p.id]?.state;
    return `<option value="${esc(p.id)}" ${p.id === selected.id ? 'selected' : ''}>${esc(p.label || p.model || p.baseUrl)} · ${esc(p.model || 'no model')}${ps === 'connected' ? ' · connected' : ps === 'error' ? ' · needs attention' : ''}</option>`;
  }).join('');
  const selectionRow = profiles.length === 1
    ? `<div class="wizard-llm-current"><div><b>${esc(selected.label || selected.model || selected.baseUrl)}</b><span class="tiny dim">${esc(selected.wire === 'anthropic' ? 'Anthropic' : 'OpenAI')} · ${esc(selected.model || 'no model')} · ${esc(selected.baseUrl || '')}</span></div>${statusPill}</div>`
    : `<div class="form-row"><label class="field"><span class="field-label">LLM connection <em>auto-selected from connected models</em></span><select class="select" id="wizard-llm-select" data-wizard-llm="default">${options}</select></label><div class="field"><span class="field-label">Status</span><div style="padding-top:8px">${statusPill}</div></div></div>`;
  const roleSelects = LLM_ROLES.map((role) => {
    const def = state.config?.roles?.find((r) => r.id === role);
    const cur = n.usePerRole ? (n.llmRoleMap?.[role] || '') : '';
    return `<label class="field"><span class="field-label">${icon(ROLE_ICONS[role] || 'sparkles', 12)} ${esc(def?.name || role)}</span><select class="select" data-wizard-role="${esc(role)}" ${n.usePerRole ? '' : 'disabled'}><option value="">Default connection</option>${profiles.map((p) => `<option value="${esc(p.id)}" ${cur === p.id ? 'selected' : ''}>${esc(p.label || p.model || p.baseUrl)}</option>`).join('')}</select></label>`;
  }).join('');
  const errLine = st.state === 'error' && st.error ? `<div class="wz-callout" style="margin-top:10px">${icon('alert', 15)}<span>${esc(String(st.error).slice(0, 300))} <a href="#/settings">Open Settings</a> to add the API key or adjust this connection.</span></div>` : '';
  return `<div class="wizard-llm">
    ${selectionRow}
    ${errLine}
    <div class="flex wrap gap-6" style="margin-top:10px"><a href="#/settings" class="btn btn-sm btn-ghost">${icon('settings', 13)} Manage LLM connections</a><span class="tiny dim">${profiles.length} connection(s), ${connected.length} connected. Auto-connect runs on load; the scan uses this selection automatically.</span></div>
    <details class="llm-role-details" ${n.usePerRole ? 'open' : ''}>
      <summary><span>Per-role models <span class="tiny dim">optional — assign a different LLM to each agent role</span></span></summary>
      <label class="check-row" style="margin-top:8px"><input type="checkbox" data-wizard-llm-toggle ${n.usePerRole ? 'checked' : ''}><span class="check-text">Use a different connection per role (roles left on default use the selected connection).</span></label>
      <div class="form-row-3" style="margin-top:10px">${roleSelects}</div>
    </details>
  </div>`;
}

function stepMode(n) {
  return `<div class="wizard-step-pane">
    <div class="wz-lead">${icon('cpu', 18)}<div><h3>Mode &amp; LLM ${infoDot('Choose how agents reason. A connected LLM is auto-selected; use per-role models if you want different LLMs for different agents.')}</h3><p>Choose how agents reason.</p></div></div>
    <div class="mode-grid">
      <button type="button" class="mode-card ${n.mode === 'solo' ? 'active' : ''}" data-action="set-mode" data-mode="solo"><div class="mode-top"><span class="mode-icon">${icon('brain', 16)}</span><span class="mode-check">${icon('check', 12)}</span></div><div class="mode-name">Solo review</div><div class="mode-desc">One planning pass and Judge triage.</div><div class="mode-tag">Faster</div></button>
      <button type="button" class="mode-card ${n.mode === 'swarm' ? 'active' : ''}" data-action="set-mode" data-mode="swarm"><div class="mode-top"><span class="mode-icon">${icon('swarm', 16)}</span><span class="mode-check">${icon('check', 12)}</span></div><div class="mode-name">Agent swarm</div><div class="mode-desc">Adaptive planning with replan rounds.</div><div class="mode-tag">Recommended</div></button>
    </div>
    ${wizardLlmHtml(n)}
  </div>`;
}

function stepAuth(n) {
  const a = n.auth;
  return `<div class="wizard-step-pane">
    <div class="wz-lead">${icon('lock', 18)}<div><h3>Authentication <span class="tiny dim" style="font-weight:500">optional</span> ${infoDot('A test account lets agents review protected pages, API traffic, object-level authorization and business logic. Login URL and selectors are auto-detected; credentials stay in memory and are scrubbed from reports and history.')}</h3><p>Optional test account for the protected surface. The crawler auto-detects the login page and form fields unless you provide overrides.</p></div></div>
    <div class="form-row">
      <label class="field"><span class="field-label">Login mode</span><select class="select" data-scope="new" data-bind="auth.mode"><option value="none" ${a.mode === 'none' ? 'selected' : ''}>No login (public surface only)</option><option value="api-json" ${a.mode === 'api-json' ? 'selected' : ''}>API login - JSON POST (auto-detects URL)</option><option value="api-form" ${a.mode === 'api-form' ? 'selected' : ''}>API login - form POST (auto-detects URL)</option><option value="browser-form" ${a.mode === 'browser-form' ? 'selected' : ''}>Browser form login (auto-detects page and fields)</option></select></label>
      <label class="field"><span class="field-label">Login URL <em>optional - auto-detected</em></span><input class="input" type="text" spellcheck="false" placeholder="leave blank to auto-detect, or /login" data-scope="new" data-bind="auth.loginUrl" value="${esc(a.loginUrl)}"></label>
    </div>
    ${a.mode !== 'none' ? `
    <div class="form-row">
      <label class="field"><span class="field-label">Username / email</span><input class="input" type="text" autocomplete="off" spellcheck="false" placeholder="tester@example.com" data-scope="new" data-bind="auth.username" value="${esc(a.username)}"></label>
      <label class="field"><span class="field-label">Password</span><input class="input" type="password" autocomplete="new-password" spellcheck="false" placeholder="••••••••" data-scope="new" data-bind="auth.password" value="${esc(a.password)}"></label>
    </div>
    ${a.mode === 'browser-form' ? `
    <div class="form-row-3" style="margin-top:14px">
      <label class="field"><span class="field-label">Username selector <em>optional</em></span><input class="input" type="text" spellcheck="false" placeholder="auto-detected" data-scope="new" data-bind="auth.usernameSelector" value="${esc(a.usernameSelector)}"></label>
      <label class="field"><span class="field-label">Password selector <em>optional</em></span><input class="input" type="text" spellcheck="false" placeholder="auto-detected" data-scope="new" data-bind="auth.passwordSelector" value="${esc(a.passwordSelector)}"></label>
      <label class="field"><span class="field-label">Submit selector <em>optional</em></span><input class="input" type="text" spellcheck="false" placeholder="auto-detected" data-scope="new" data-bind="auth.submitSelector" value="${esc(a.submitSelector)}"></label>
    </div>
    <label class="field" style="margin-top:14px"><span class="field-label">Success URL contains <em>optional</em></span><input class="input" type="text" spellcheck="false" placeholder="/account" data-scope="new" data-bind="auth.successUrlIncludes" value="${esc(a.successUrlIncludes)}"></label>
    ` : `
    <div class="form-row-3" style="margin-top:14px">
      <label class="field"><span class="field-label">Username field</span><input class="input" type="text" spellcheck="false" placeholder="username" data-scope="new" data-bind="auth.usernameField" value="${esc(a.usernameField)}"></label>
      <label class="field"><span class="field-label">Password field</span><input class="input" type="text" spellcheck="false" placeholder="password" data-scope="new" data-bind="auth.passwordField" value="${esc(a.passwordField)}"></label>
      <label class="field"><span class="field-label">Token field <em>optional JSON path</em></span><input class="input" type="text" spellcheck="false" placeholder="token / data.access_token" data-scope="new" data-bind="auth.tokenField" value="${esc(a.tokenField)}"></label>
    </div>
    `}` : ''}
    <div class="form-row" style="margin-top:14px">
      <label class="field"><span class="field-label">Manual auth headers <em>e.g. Authorization: Bearer …</em></span><textarea class="textarea" rows="2" spellcheck="false" placeholder="Authorization: Bearer …" data-scope="new" data-bind="auth.headersText">${esc(a.headersText)}</textarea></label>
      <label class="field"><span class="field-label">Manual cookies <em>raw Cookie header</em></span><textarea class="textarea" rows="2" spellcheck="false" placeholder="session=…; other=…" data-scope="new" data-bind="auth.cookies">${esc(a.cookies)}</textarea></label>
    </div>
    <div style="margin-top:8px">
      <div class="switch-row"><div class="switch-text"><b>Allow read-only GET probes ${infoDot('When logged in, agents may send up to 12 same-origin GET requests to verify authorization boundaries (own object vs one neighbour). Never state-changing or brute-force; every probe is logged and bodies are not stored or reported. Enable only with authorization.')}</b><span>Verify object boundaries with one adjacent GET.</span></div><label class="switch"><input type="checkbox" data-scope="new" data-bind="auth.allowProbes" ${a.allowProbes ? 'checked' : ''}><span class="track"></span></label></div>
    </div>
    <div class="flex wrap gap-6 mt-8"><button type="button" class="btn btn-sm btn-ghost" data-action="use-demo-auth">${icon('sparkles', 13)} Use demo login</button><span class="tiny dim">analyst / analyst123</span></div>
  </div>`;
}

function stepDeep(n) {
  const tools = state.config?.tools || {};
  const toggles = [
    ['deepScan', 'Deep crawl & UI interaction', 'Exercise links, tabs and buttons.', 'After each page, exercise links, tabs, buttons and interactive controls to reveal lazy chunks, workflows and API calls, and discover SPA routes from bundles. The agent browser additionally supports typing, form submission and JS evaluation.'],
    ['activeTools', 'Active Kali tools', 'Allow active scanners in the sandbox.', 'Permits active scanners in the Kali container (nuclei, ffuf, dalfox, sqlmap, nikto, katana) with structured options, low rate limits, scope pinning and a hard budget. Safe tools (whatweb/nmap/dig) stay available; shell_run/tool_install work independently.'],
    ['useBrowser', 'Headless browser crawling', 'Playwright + Chromium with static fallback.', 'Playwright + Chromium for execution, source maps, browser proofs, agent browser tools and API capture. Static HTTP fallback if unavailable.'],
    ['sourceMaps', 'Fetch source maps', 'Analyze original sourcesContent.', 'Download sourceMappingURL maps and analyse original sourcesContent.'],
    ['headless', 'Headless mode', 'Run Chromium without a visible window.'],
  ];
  return `<div class="wizard-step-pane">
    <div class="wz-lead">${icon('radar', 18)}<div><h3>Deep scan &amp; budgets ${infoDot('Agents are unrestricted in-scope: shell_run, tool_install, keyless web research, http_request and full browser interaction are always enabled. Tune crawl depth and budgets here.')}</h3><p>Depth, budgets and safety toggles.</p></div></div>
    <div class="wz-toggle-list">${toggles.map(([key, title, desc, detail]) => `<div class="switch-row"><div class="switch-text"><b>${title} ${infoDot(detail || desc)}</b><span>${desc}</span></div><label class="switch"><input type="checkbox" data-scope="new" data-bind="${key}" ${n[key] ? 'checked' : ''}><span class="track"></span></label></div>`).join('')}</div>
    <div class="wz-callout ok">${icon('zap', 15)}<span>${tools.configured ? 'Kali sandbox connected.' : 'Kali sandbox optional.'} Always on: shell, installer, research, HTTP, browser tools and KB. ${infoDot('Always-on tools: shell_run (any command), tool_install, keyless web_search/web_fetch, http_request (any method), agent browser (open/click/type/eval), and built-in KB RAG. No API keys required. The optional Kali sandbox adds allowlisted scanners (whatweb, nmap, nuclei, ffuf, dalfox, sqlmap, nikto, katana).')}</span></div>
    <div class="form-row-3" style="margin-top:16px">
      <label class="field"><span class="field-label">Max pages</span><input class="input" type="number" min="1" max="50" data-scope="new" data-bind="maxPages" value="${esc(n.maxPages)}"></label>
      <label class="field"><span class="field-label">Max link depth</span><input class="input" type="number" min="0" max="6" data-scope="new" data-bind="maxDepth" value="${esc(n.maxDepth)}"></label>
      <label class="field"><span class="field-label">Max interactions / page</span><input class="input" type="number" min="0" max="30" data-scope="new" data-bind="maxInteractions" value="${esc(n.maxInteractions)}"></label>
    </div>
    <div class="form-row-3" style="margin-top:14px">
      <label class="field"><span class="field-label">Max steps / agent</span><input class="input" type="number" min="2" max="20" data-scope="new" data-bind="maxSteps" value="${esc(n.maxSteps)}"></label>
      <label class="field"><span class="field-label">Max LLM calls / scan</span><input class="input" type="number" min="6" max="200" data-scope="new" data-bind="maxLlmCalls" value="${esc(n.maxLlmCalls)}"></label>
      <label class="field"><span class="field-label">Swarm concurrency <em>reserved</em></span><input class="input" type="number" min="1" max="6" data-scope="new" data-bind="swarmConcurrency" value="${esc(n.swarmConcurrency)}"></label>
    </div>
    <div class="form-row-3" style="margin-top:14px">
      <label class="field"><span class="field-label">Max Kali tool runs</span><input class="input" type="number" min="0" max="40" data-scope="new" data-bind="maxToolRuns" value="${esc(n.maxToolRuns)}"></label>
      <label class="field"><span class="field-label">Max shell runs <em>0 = unlimited</em></span><input class="input" type="number" min="0" max="500" data-scope="new" data-bind="maxShellRuns" value="${esc(n.maxShellRuns)}"></label>
      <label class="field"><span class="field-label">Max browser actions</span><input class="input" type="number" min="1" max="300" data-scope="new" data-bind="maxBrowserActions" value="${esc(n.maxBrowserActions)}"></label>
    </div>
    <div class="form-row" style="margin-top:14px">
      <label class="field"><span class="field-label">Max http_request calls</span><input class="input" type="number" min="1" max="500" data-scope="new" data-bind="maxRequests" value="${esc(n.maxRequests)}"></label>
      <label class="field"><span class="field-label">Max http_get probes</span><input class="input" type="number" min="1" max="200" data-scope="new" data-bind="probeLimit" value="${esc(n.probeLimit)}"></label>
    </div>
    <div class="form-row" style="margin-top:14px">
      <label class="field"><span class="field-label">Scope include ${infoDot('One pattern per line: regex, URL glob, or wildcard host like *.example.com (includes the base domain and all subdomains). Also widens browser, http_request and tool scope.')} <em>optional</em></span><textarea class="textarea" rows="2" spellcheck="false" placeholder="*.example.com or ^https://app\\.example\\.com/" data-scope="new" data-bind="scopeInclude">${esc(n.scopeInclude)}</textarea></label>
      <label class="field"><span class="field-label">Scope exclude ${infoDot('One pattern per line. Wildcards such as *.staging.example.com and regex are supported. Excluded paths and hosts are never requested.')} <em>optional</em></span><textarea class="textarea" rows="2" spellcheck="false" placeholder="/logout|/signout or *.staging.example.com" data-scope="new" data-bind="scopeExclude">${esc(n.scopeExclude)}</textarea></label>
    </div>
    <label class="field" style="margin-top:14px"><span class="field-label">Custom instructions for the agents <em>optional — appended to every agent prompt for this scan</em></span><textarea class="textarea" rows="3" spellcheck="false" placeholder="e.g. Focus on the /api/v2 checkout flow; test account is a free-tier user; do not touch billing endpoints." data-scope="new" data-bind="customInstructions">${esc(n.customInstructions || '')}</textarea></label>
  </div>`;
}

function stepReview(n) {
  const authLabel = n.auth.mode === 'none' ? (n.auth.cookies || n.auth.headersText ? 'Manual headers/cookies supplied' : 'No login (public surface only)') : `${n.auth.mode} @ ${n.auth.loginUrl || 'auto-detected'} (${n.auth.username ? `user: ${n.auth.username}` : 'manual session'})${n.auth.allowProbes ? ' · read-only probes ON' : ''}`;
  let llmLabel = 'Offline';
  if (n.mode !== 'offline') {
    const llm = resolveScanLlmSelection(n);
    const defaults = llm.selected ? `${llm.selected.label || llm.selected.model || llm.selected.baseUrl} (${llm.selected.model || 'no model'})` : 'none';
    const overrides = LLM_ROLES.filter((role) => {
      const pid = llm.roleMap[role];
      const p = (state.llmProfiles || []).find((x) => x.id === pid);
      return p && llm.selected && p.id !== llm.selected.id;
    }).map((role) => {
      const p = (state.llmProfiles || []).find((x) => x.id === llm.roleMap[role]);
      return `${role} → ${p.label || p.model}`;
    });
    llmLabel = overrides.length ? `${defaults} · ${overrides.join(', ')}` : defaults;
  }
  const row = (k, v) => `<div class="review-row"><span>${k}</span><b>${esc(v)}</b></div>`;
  const roles = state.config?.roles || [];
  return `<div class="wizard-step-pane">
    <div class="wz-lead">${icon('check', 18)}<div><h3>Review &amp; launch</h3><p>Confirm scope and settings.</p></div></div>
    <div class="review-grid">
      ${row('Target', n.target || '—')}
      ${row('Mode', n.mode === 'offline' ? 'Offline' : n.mode === 'solo' ? 'Solo review' : 'Agent swarm')}
      ${row('LLM routing', llmLabel)}
      ${row('Authentication', authLabel)}
      ${row('Deep crawl', n.deepScan ? `On · max ${n.maxInteractions} interactions/page` : 'Off')}
      ${row('Browser tools', n.useBrowser ? (n.headless ? 'Headless Chromium' : 'Headed Chromium') : 'Disabled (static HTTP)')}
      ${row('Kali tools', n.activeTools ? `Active scanners allowed · max ${n.maxToolRuns} runs` : `Safe tools only · max ${n.maxToolRuns} runs`)}
      ${row('Agent capabilities', 'shell_run + tool_install · keyless web_search/web_fetch · http_request (any method) · browser click/type/eval')}
      ${row('Prompt manager', `${(state.prompts?.keys || state.config?.roles || []).filter((k) => k.isCustom).length} custom prompt override(s) active · per-scan instructions ${n.customInstructions ? 'set' : 'none'}`)}
      ${row('Limits', `${n.maxPages} pages · depth ${n.maxDepth} · ${n.maxSteps} steps/agent · ${n.maxLlmCalls} LLM calls · ${n.maxShellRuns === '' ? 60 : n.maxShellRuns} shell runs · ${n.maxBrowserActions} browser actions · ${n.maxRequests} http requests`)}
      ${row('Knowledge base', state.config?.kb?.available ? `${state.config.kb.documents} docs` : 'Not built')}
      ${row('Authorization', n.authorized ? 'Confirmed by operator' : 'NOT CONFIRMED')}
    </div>
    <div class="wizard-roles">${roles.map((r) => `<div class="wz-role"><span class="wz-role-icon" style="color:${esc(r.color)};border-color:${esc(r.color)}55;background:${esc(r.color)}14">${icon(ROLE_ICONS[r.id] || 'sparkles', 15)}</span><div><b>${esc(r.name)}</b><span>${esc(r.focus.slice(0, 78))}${r.focus.length > 78 ? '…' : ''}</span></div></div>`).join('')}</div>
    <div class="wz-callout">${icon('shield', 15)}<span>Valid findings require proof. ${infoDot('Findings need a PoC/proof (browser proof, read-only probe, http_request check or runtime observation). Static hypotheses remain candidates until proven. Only test targets you are authorized to assess.')}</span></div>
  </div>`;
}

export function renderNewScanView() {
  if (!state.newScan) initNewScan();
  const n = state.newScan;
  const step = Math.min(5, Math.max(1, Number(n.step) || 1));
  let pane = '';
  if (step === 1) pane = stepTarget(n);
  else if (step === 2) pane = stepMode(n);
  else if (step === 3) pane = stepAuth(n);
  else if (step === 4) pane = stepDeep(n);
  else pane = stepReview(n);
  const stepsHtml = STEPS.map((s) => `<button type="button" class="wstep ${s.n === step ? 'active' : ''} ${s.n < step ? 'done' : ''}" data-action="wizard-goto" data-step="${s.n}"><span class="wstep-num">${s.n < step ? icon('check', 12) : s.n}</span><span class="wstep-label">${esc(s.label)}</span></button>`).join('<span class="wstep-line"></span>');
  return `<div class="wizard-overlay">
    <div class="wizard-modal" role="dialog" aria-modal="true" aria-label="New Assessment">
      <div class="wizard-head">
        <div class="wizard-head-top">
          <div><div class="eyebrow" style="margin-bottom:5px">New assessment</div><h2 class="wizard-title">Configure assessment</h2></div>
          <a class="btn btn-icon btn-ghost" href="#/overview" title="Close">${icon('x', 16)}</a>
        </div>
        <div class="wizard-steps">${stepsHtml}</div>
      </div>
      <div class="wizard-body" id="scan-form">${pane}</div>
      <div class="wizard-foot">
        <div class="wizard-foot-left">${step > 1 ? `<button type="button" class="btn btn-ghost" data-action="wizard-back">${icon('arrowLeft', 14)} Back</button>` : `<a href="#/overview" class="btn btn-ghost">Cancel</a>`}</div>
        <div class="wizard-foot-right">
          ${n.error ? `<span class="wizard-error">${icon('alert', 13)} ${esc(n.error)}</span>` : `<span class="tiny dim">Step ${step} of 5</span>`}
          ${step < 5
            ? `<button type="button" class="btn btn-primary" data-action="wizard-next">Next ${icon('arrowRight', 14)}</button>`
            : `<button type="button" class="btn btn-primary btn-lg" data-action="launch-scan" ${state.ui.launching ? 'disabled' : ''}>${state.ui.launching ? '<span class="spinner"></span> Starting…' : `${icon('play', 15)} Launch assessment`}</button>`}
        </div>
      </div>
    </div>
  </div>`;
}
