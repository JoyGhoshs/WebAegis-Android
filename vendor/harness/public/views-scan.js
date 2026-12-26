import { icon } from './icons.js';
import {
  state, esc, fmtTime, fmtBytes, fmtDate, timeAgo, shortTarget, truncMid, api,
  allScanFindings, isValidFindingUi, validationStateOf, ROLE_ICONS, fmtTokens,
} from './core.js';
import {
  modePill, statusPill, findingCard, filterFindings, severityChips, renderSynthesisCard,
  renderStepper, agentCardHtml, renderBlackboard, severityBadge, infoDot,
} from './ui.js';
import { renderMarkdown, renderMarkdownText } from './markdown.js';
import { renderExplorationTab } from './exploration.js';

export function renderScanView() {
  const id = state.route.id;
  const s = state.scan && state.scan.id === id ? state.scan : null;
  if (!s) {
    if (state.loadingScan) {
      return `<div class="page-head"><div><div class="eyebrow">Scan</div><h1 class="page-title">${esc(id)}</h1></div></div>
        <div class="card card-pad"><div class="flex gap-10"><span class="spinner"></span><span class="muted">Loading scan state…</span></div><div class="skeleton" style="height:120px;margin-top:16px"></div></div>`;
    }
    return `<div class="card"><div class="empty"><div class="empty-icon">${icon('search', 26)}</div><div class="empty-title">Scan not found</div><div class="empty-text">The scan may have been removed or the id is incorrect.</div><div class="empty-actions"><a class="btn btn-primary" href="#/overview">${icon('arrowLeft', 14)} Back to overview</a></div></div></div>`;
  }

  const running = s.status === 'running' || s.status === 'queued';
  const config = s.config || {};
  const provider = config.provider || {};
  const stats = s.stats || {};
  const usage = s.usage || {};
  const target = config.target || s.target || '';
  const all = allScanFindings(s);
  const valid = all.filter(isValidFindingUi);
  const candidates = all.filter((f) => !isValidFindingUi(f));
  const confirmedCount = valid.filter((f) => validationStateOf(f) === 'confirmed').length;
  const auth = s.authStatus || {};
  const authChip = auth.ok
    ? `<span class="pill v-confirmed">${icon('lock', 11)} authenticated</span>`
    : auth.configured ? '<span class="pill v-candidate">login not confirmed</span>' : '';
  const providersList = Array.isArray(config.providers) ? config.providers : [];
  const llmChip = config.mode !== 'offline'
    ? (providersList.length > 1
      ? `<span class="pill">${icon('cpu', 11)} ${providersList.length} LLM connections</span>`
      : provider.model ? `<span class="pill">${icon('cpu', 11)} ${esc(provider.wire || 'openai')} · ${esc(provider.model)}</span>` : '')
    : '';
  const metaChips = [
    modePill(config.mode),
    s.reconAnalysis?.ran ? `<span class="pill">${icon('radar', 11)} agent recon + analysis</span>` : '',
    `<span class="pill">${esc(s.crawlerMode === 'browser' ? 'Headless browser' : s.crawlerMode === 'static' ? 'Static HTTP' : 'Recon pending')}</span>`,
    authChip,
    config.deepScan !== false ? `<span class="pill">${icon('radar', 11)} deep ${(s.interactions || []).length} interactions</span>` : '',
    llmChip,
    usage.totalTokens ? `<span class="pill">${icon('cpu', 11)} ${fmtTokens(usage.totalTokens)} tokens</span>` : '',
    `<span class="pill scan-time">${icon('clock', 11)} ${esc(timeAgo(s.createdAt))}</span>`,
  ].filter(Boolean).join('');

  const skippedSteps = (s.plan?.steps || []).filter((st) => st.status === 'skipped' || st.status === 'error');
  const budgetHit = (s.logs || []).some((l) => /budget exhausted|exhausted/i.test(String(l.message || '')));
  const canContinue = !running;
  const continueNote = canContinue && (skippedSteps.length || budgetHit || (s.continuations || []).length) ? `<div class="card card-pad resume-banner">
      <div class="flex wrap gap-10" style="align-items:center;justify-content:space-between">
        <div>
          <div class="card-title">${icon('refresh', 15)} Continue where this assessment left off ${skippedSteps.length ? `<span class="pill v-candidate">${skippedSteps.length} unfinished step(s)</span>` : ''}</div>
          <div class="card-sub">${budgetHit || skippedSteps.length ? 'Budgets or steps ran out before coverage finished. ' : ''}Continue resumes the same assessment session and logs, retries unfinished/skipped steps and keeps completed evidence, with refreshed Kali tool, HTTP, browser, shell and LLM budgets.</div>
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-action="continue-scan" data-id="${esc(s.id)}" ${state.ui.continuing ? 'disabled' : ''}>${icon('play', 13)} ${state.ui.continuing ? 'Starting…' : 'Continue assessment'}</button>
      </div>
    </div>` : '';
  const header = `<a class="back-link" href="#/overview">${icon('arrowLeft', 13)} Overview</a>
    <div class="scan-head">
      <div>
        <div class="scan-title-row"><h1 class="scan-title">${esc(shortTarget({ config, target }))}</h1>${statusPill(s.status)}</div>
        <div class="scan-sub"><span class="mono">${esc(target)}</span><span class="dim">·</span>${metaChips}</div>
      </div>
      <div class="scan-actions">
        <button type="button" class="btn btn-icon" data-action="refresh-scan" title="Refresh scan state">${icon('refresh', 15)}</button>
        ${running ? `<button type="button" class="btn btn-danger btn-sm" data-action="cancel-scan">${icon('x', 13)} Cancel</button>` : `<button type="button" class="btn btn-primary btn-sm" data-action="continue-scan" data-id="${esc(s.id)}" ${state.ui.continuing ? 'disabled' : ''} title="Continue from existing evidence with refreshed tool/LLM budgets in the same session">${icon('play', 13)} ${state.ui.continuing ? 'Starting…' : 'Continue'}</button>`}
        <a class="btn btn-sm" href="/api/scans/${encodeURIComponent(s.id)}/export?format=pdf" download>${icon('fileText', 13)} PDF</a>
        <a class="btn btn-sm" href="/api/scans/${encodeURIComponent(s.id)}/export?format=md" download>${icon('download', 13)} Markdown</a>
        <a class="btn btn-sm" href="/api/scans/${encodeURIComponent(s.id)}/export?format=json" download>${icon('fileText', 13)} JSON</a>
        <button type="button" class="btn btn-danger btn-sm" data-action="delete-assessment" data-id="${esc(s.id)}" title="Delete assessment">${icon('trash', 13)} Delete</button>
      </div>
    </div>${continueNote}`;

  const miniStats = `<div class="stat-strip">
    <div class="mini-stat"><div class="mini-label">Pages</div><div class="mini-value">${stats.pages ?? (s.pages || []).length}</div></div>
    <div class="mini-stat"><div class="mini-label">Scripts</div><div class="mini-value">${stats.scripts ?? (s.scripts || []).length}</div></div>
    <div class="mini-stat"><div class="mini-label">Endpoints</div><div class="mini-value cyan">${stats.endpoints ?? (s.endpoints || []).length}</div></div>
    <div class="mini-stat"><div class="mini-label">Forms</div><div class="mini-value">${stats.forms ?? (s.forms || []).length}</div></div>
    <div class="mini-stat"><div class="mini-label">Valid</div><div class="mini-value">${valid.length}</div></div>
    <div class="mini-stat"><div class="mini-label">Verified</div><div class="mini-value green">${confirmedCount}</div></div>
    <div class="mini-stat"><div class="mini-label">Candidates</div><div class="mini-value amber">${candidates.length}</div></div>
    <div class="mini-stat"><div class="mini-label">Leads</div><div class="mini-value violet">${(s.leads || []).length}</div></div>
    <div class="mini-stat"><div class="mini-label">Tokens</div><div class="mini-value">${fmtTokens(usage.totalTokens || 0)}</div></div>
  </div>`;

  const tacticsDef = [
    ['access-control', 'Access control'], ['xss', 'Client-side / XSS'], ['secrets', 'Secrets'], ['auth', 'Auth & session'],
    ['logic', 'Business logic'], ['api', 'API & data'], ['config', 'Config & infra'], ['supply-chain', 'Supply chain'], ['endpoints', 'Endpoints'],
  ];
  const tacticsHtml = `<div class="tactics-strip card card-pad">
    <span class="tiny dim tactics-label">Tactics coverage</span>
    <div class="flex wrap gap-6">${tacticsDef.map(([cat, label]) => {
      const n = all.filter((f) => f.category === cat).length;
      const c = n ? all.filter((f) => f.category === cat && !isValidFindingUi(f)).length : 0;
      return `<span class="tactic ${n ? 'hit' : ''}" title="${esc(label)}">${esc(label)} <b>${n}</b>${c ? `<i>+${c} cand.</i>` : ''}</span>`;
    }).join('')}</div>
  </div>`;

  const tab = state.scanTab || 'findings';
  const tabs = [
    ['findings', 'Findings', valid.length, 'shield'],
    ['candidates', 'Candidates', candidates.length, 'clock'],
    ['agents', 'Plan & Agents', (s.agents || []).length, 'swarm'],
    ['surface', 'Attack Surface', (s.endpoints || []).length, 'layers'],
    ['exploration', 'Exploration', '', 'radar'],
    ['report', 'Report', '', 'fileText'],
    ['configuration', 'Configuration', '', 'settings'],
    ['chat', 'Chat', '', 'sparkles'],
  ];
  const tabsHtml = `<div class="tabs" role="tablist">${tabs.map(([key, label, count, ic]) => `<button type="button" class="tab ${tab === key ? 'active' : ''}" data-action="scan-tab" data-tab="${key}" role="tab" aria-selected="${tab === key}">${icon(ic, 14)} ${esc(label)}${count !== '' ? `<span class="tab-count">${count}</span>` : ''}</button>`).join('')}</div>`;
  if (tab === 'chat') {
    return `<div class="cw-page cw-scan-page">
      <div class="cw-scan-navbar">
        <div class="cw-scan-nav-tabs">${tabsHtml}</div>
        <div class="cw-scan-nav-head">
          <a class="back-link" href="#/overview">${icon('arrowLeft', 13)} Overview</a>
        </div>
      </div>
      ${renderScanChatTab(s)}
    </div>`;
  }
  let tabHtml = '';
  if (tab === 'findings') tabHtml = renderScanFindingsTab(s, valid, candidates);
  else if (tab === 'candidates') tabHtml = renderCandidatesTab(s, candidates);
  else if (tab === 'agents') tabHtml = renderPlanAgentsTab(s);
  else if (tab === 'surface') tabHtml = renderSurfaceTab(s);
  else if (tab === 'exploration') tabHtml = renderExplorationTab(s);
  else if (tab === 'configuration') tabHtml = renderConfigTab(s);
  else tabHtml = renderReportTab(s);

  const logs = (s.logs || []).slice(-180);
  const logHtml = logs.length
    ? logs.map((l) => `<div class="log-line"><span class="log-time">${esc(fmtTime(l.t))}</span><span class="log-level ${esc(l.level || 'info')}">${esc(l.level || 'info')}</span><span class="log-msg">${esc(l.message)}</span></div>`).join('')
    : '<div class="log-line"><span class="log-msg dim">Waiting for log output…</span></div>';
  const terminal = `<div class="terminal">
    <div class="terminal-head"><span class="terminal-dots"><i></i><i></i><i></i></span><span class="terminal-title">audit log</span><span class="terminal-live ${running ? 'running' : ''}"><i></i>${running ? 'live' : s.status}</span></div>
    <div class="terminal-body">${logHtml}</div>
  </div>`;

  return `${header}${renderStepper(s)}${miniStats}${tacticsHtml}${tabsHtml}${tabHtml}${terminal}`;
}

function validListHtml(scan, list, candidates) {
  const running = scan.status === 'running' || scan.status === 'queued';
  if (list.length) return list.map((f) => findingCard(f, scan.id)).join('');
  if ((scan.findings || []).length && filterFindings(scan.findings, {}).length) {
    return `<div class="empty"><div class="empty-icon">${icon('search', 24)}</div><div class="empty-title">No findings match this filter</div><div class="empty-text">Try a different severity or clear the search.</div></div>`;
  }
  if (candidates && candidates.length) {
    return `<div class="card"><div class="empty"><div class="empty-icon" style="color:#d97706">${icon('clock', 26)}</div><div class="empty-title">No PoC-confirmed findings yet</div><div class="empty-text">${candidates.length} candidate(s) exist but none has passed a PoC/proof gate, so they are not counted as valid findings. Open the Candidates tab to see what is unproven and why, or wait for the agents/Judge to prove them.</div><div class="empty-actions"><button type="button" class="btn" data-action="scan-tab" data-tab="candidates">${icon('clock', 14)} View ${candidates.length} candidate(s)</button></div></div></div>`;
  }
  if (running) {
    return `<div class="card card-pad"><div class="flex gap-10"><span class="spinner"></span><div><div class="synthesis-title">Assessment in progress…</div><div class="tiny dim">The Coordinator is planning; Observer/Assessor/Validator agents report live. Candidates become findings only after proof.</div></div></div><div class="skeleton" style="height:72px;margin-top:16px"></div><div class="skeleton" style="height:72px;margin-top:9px"></div></div>`;
  }
  if (scan.status === 'error') {
    return `<div class="card"><div class="empty"><div class="empty-icon" style="color:#e11d48">${icon('alert', 26)}</div><div class="empty-title">Scan failed</div><div class="empty-text">${esc(scan.error || 'Unknown error')}</div></div></div>`;
  }
  return `<div class="card"><div class="empty"><div class="empty-icon" style="color:#059669">${icon('shield', 26)}</div><div class="empty-title">No valid findings</div><div class="empty-text">No issue passed the observation/PoC gate for this scan. Check Candidates and Attack Surface to confirm coverage.</div></div></div>`;
}

function renderScanFindingsTab(scan, valid, candidates) {
  const list = filterFindings(valid, { severity: state.scanFilters.severity, query: state.scanFilters.query });
  return `${renderSynthesisCard(scan.synthesis, true)}
    <div class="tab-toolbar">
      ${severityChips(valid, state.scanFilters.severity, 'scan-filter-sev')}
      <div class="search-wrap">${icon('search', 14)}<input class="input" type="search" placeholder="Filter valid findings…" value="${esc(state.scanFilters.query)}" data-scan-filter="query" aria-label="Filter findings"></div>
    </div>
    <div class="finding-list" id="scan-findings-list">${validListHtml(scan, list, candidates)}</div>`;
}

export function renderScanFindingListOnly() {
  const scan = state.scan;
  const el = document.getElementById('scan-findings-list');
  if (!scan || !el) return;
  const all = allScanFindings(scan);
  const valid = all.filter(isValidFindingUi);
  const list = filterFindings(valid, { severity: state.scanFilters.severity, query: state.scanFilters.query });
  el.innerHTML = validListHtml(scan, list, all.filter((f) => !isValidFindingUi(f)));
}

function renderCandidatesTab(scan, candidates) {
  if (!candidates.length) {
    return `<div class="card"><div class="empty"><div class="empty-icon" style="color:#059669">${icon('check', 26)}</div><div class="empty-title">No unproven candidates</div><div class="empty-text">Every static hypothesis was either proven (moved to valid Findings) or none were generated.</div></div></div>`;
  }
  return `<div class="candidate-banner">${icon('info', 16)}<div><b>Not valid findings yet.</b> ${candidates.length} candidate${candidates.length === 1 ? '' : 's'} awaiting proof. ${infoDot('Candidates did not pass a PoC/proof gate (browser proof, read-only probe or direct runtime observation). They are excluded from valid counts, chains and severity charts until proven. Prove them with a safe controlled test or discard them.')}</div></div>
    <div class="finding-list">${candidates.map((f) => findingCard(f, scan.id)).join('')}</div>`;
}

function renderPlanAgentsTab(scan) {
  const plan = scan.plan;
  const agents = scan.agents || [];
  const toolRuns = scan.toolRuns || [];
  const browserActions = scan.browserActions || [];
  const shellRuns = scan.shellRuns || [];
  const research = scan.research || [];
  const requests = scan.requests || [];
  const kbRefs = scan.kbReferences || [];
  const stepIcon = (agentId) => icon(ROLE_ICONS[agentId] || 'sparkles', 14);
  const statusCls = (st) => st === 'done' ? 'done' : st === 'running' ? 'running' : st === 'error' ? 'error' : st === 'skipped' ? 'skipped' : 'pending';
  const recon = scan.reconAnalysis;
  const reconCard = recon?.ran ? `<div class="card card-pad recon-card">
      <div class="card-head"><div><div class="card-title">${icon('radar', 16)} Agentic dynamic recon &amp; analysis <span class="pill">${esc(recon.llmCalls || 0)} LLM call(s)</span>${recon.addedEndpoints ? `<span class="pill">+${esc(recon.addedEndpoints)} endpoint(s)</span>` : ''}</div><div class="card-sub">Observer mapped the live app → Assessor analyzed evidence and tested hypotheses</div></div></div>
      <div class="grid-2 recon-grid recon-grid-3">
        <div class="recon-box"><div class="k">Dynamic recon (Observer)</div><div class="tiny muted">${recon.reconSummary ? renderMarkdown(recon.reconSummary) : 'No recon summary recorded.'}</div></div>
        <div class="recon-box"><div class="k">Static candidate analysis (Static Analyst)</div><div class="tiny muted">${recon.staticSummary ? renderMarkdown(recon.staticSummary) : 'No static analyst summary recorded.'}</div></div>
        <div class="recon-box"><div class="k">Analysis (Assessor)</div><div class="tiny muted">${recon.analysisSummary ? renderMarkdown(recon.analysisSummary) : 'No analysis summary recorded.'}</div></div>
      </div>
      ${recon.tokens ? `<div class="tiny dim mt-8">${esc(recon.tokens)} token(s) used in this phase.</div>` : ''}
    </div>` : '';
  const cve = scan.cveAnalysis;
  const pocs = scan.pocs || [];
  const pocReviews = scan.pocReviews || [];
  const pocTests = scan.pocTests || [];
  const cveCves = cve?.cves || [];
  const apiSignals = scan.apiKeySignals || [];
  const cveReviews = scan.cveReviews || [];
  const supRejected = scan.supervisionRejected || [];
  const pocCard = (cve?.requirements?.length || cveCves.length || pocs.length || (scan.pocRequirements || []).length || apiSignals.length || supRejected.length) ? `<div class="card card-pad recon-card">
      <div class="card-head"><div><div class="card-title">${icon('shield', 16)} CVE analysis, candidate supervision &amp; safe PoC workflow ${cveCves.length ? `<span class="pill">${cveCves.length} CVE(s)</span>` : ''}${cveReviews.length ? `<span class="pill">${cveReviews.length} CVE review(s)</span>` : ''}${apiSignals.length ? `<span class="pill">${apiSignals.length} API key signal(s)</span>` : ''}${supRejected.length ? `<span class="pill">${supRejected.length} noise rejected</span>` : ''}${pocs.length ? `<span class="pill">${pocs.length} PoC(s)</span>` : ''}${(scan.cveIntel || []).length ? `<span class="pill">${(scan.cveIntel || []).length} CVE2PoC query(s)</span>` : ''}</div><div class="card-sub">Version → CPE → CVE supervision → requirements → Developer → Code Reviewer → Assessor safe validation</div></div></div>
      ${cveCves.length ? `<div class="recon-box"><div class="k">CVE2PoC candidates &amp; supervision verdicts</div>${cveCves.map((c) => { const v = c.verification; return `<div class="tiny muted">• ${esc(c.cve)} — ${esc(c.product)} ${esc(c.version)} (${(c.pocs || []).length} PoC link(s))${c.pocs?.[0] ? ` · <span class="mono">${esc(c.pocs[0])}</span>` : ''}${v ? ` · supervision: <b>${esc(v.verdict)}</b>${v.reason ? ` (${esc(String(v.reason).slice(0, 120))})` : ''}` : ' · supervision: pending'}</div>`; }).join('')}</div>` : ''}
      ${apiSignals.length ? `<div class="recon-box mt-8"><div class="k">API key regex signals (masked raw leads, not findings)</div>${apiSignals.slice(0, 12).map((sig) => `<div class="tiny muted">• ${esc(sig.provider)} · ${esc(sig.patternId)} · ${esc(sig.source)}:${esc(sig.line)} · <span class="mono">${esc(sig.masked)}</span></div>`).join('')}${apiSignals.length > 12 ? `<div class="tiny dim">… ${apiSignals.length - 12} more</div>` : ''}</div>` : ''}
      ${supRejected.length ? `<div class="tiny dim mt-8">Supervisor rejected unnecessary candidates: ${supRejected.slice(-6).map((r) => `<span title="${esc(r.reason || '')}">${esc(r.title)}</span>`).join(' · ')}</div>` : ''}
      ${(scan.pocRequirements || []).length ? `<div class="tiny dim mt-8">Requirements: ${(scan.pocRequirements || []).slice(-5).map((r) => `<span class="mono">${esc(r.path)}</span>`).join(' · ')}</div>` : ''}
      ${pocs.length ? `<div class="mt-8">${pocs.map((p) => { const rev = pocReviews.filter((r) => r.path === p.path || r.path === p.safePath || r.safePath === p.safePath).slice(-1)[0]; const tests = pocTests.filter((t) => t.path === p.path || t.safePath === p.safePath); return `<div class="tiny muted" style="padding:4px 0">• <span class="mono">${esc(p.path)}</span> → safe <span class="mono">${esc(p.safePath || 'pending')}</span> · ${esc(p.language || '?')} · reviewer: ${esc(rev ? rev.verdict : 'pending')}${tests.length ? ` · tests: ${tests.length} (last ${tests[tests.length - 1].ok ? 'ok' : `exit ${tests[tests.length - 1].exitCode}`})` : ''}</div>`; }).join('')}</div>` : ''}
      <div class="tiny dim mt-8">Safe workflow: original PoC is never executed; only the safe-harbor copy can run via <span class="mono">poc_test</span> after Code Reviewer approval with <span class="mono">poc_review</span>.</div>
    </div>` : '';
  const planCard = plan ? `<div class="card card-pad plan-card">
      <div class="card-head"><div><div class="card-title">${icon('target', 16)} Coordinator plan <span class="pill">${esc(plan.source === 'llm' ? 'LLM-planned' : plan.source || 'heuristic')}</span>${(plan.rounds || []).length > 1 ? `<span class="pill">${(plan.rounds || []).length - 1} replan round(s)</span>` : ''}${(scan.capacityAdjustments || []).length ? `<span class="pill">${(scan.capacityAdjustments || []).length} capacity extension(s)</span>` : ''}</div><div class="card-sub">${esc(plan.objective || '')}</div></div></div>
      ${plan.methodologyNotes ? `<div class="plan-notes">${renderMarkdown(plan.methodologyNotes)}</div>` : ''}
      <div class="plan-steps">${(plan.steps || []).map((s) => `<div class="plan-step ${statusCls(s.status)}">
        <div class="plan-step-head"><span class="plan-step-agent">${stepIcon(s.agent)} ${esc(s.agent)}</span><span class="plan-step-id">${esc(s.id)}</span><span class="pill plan-status ${statusCls(s.status)}">${esc(s.status)}</span><span class="plan-step-title">${esc(s.title)}</span></div>
        <details class="plan-details"><summary>Instructions &amp; result</summary><div class="plan-instr">${renderMarkdown(s.instructions || '')}</div>${(s.kb_queries || []).length ? `<div class="flex wrap gap-6" style="margin-top:8px">${s.kb_queries.map((q) => `<span class="tag">${icon('brain', 10)} ${esc(q)}</span>`).join('')}</div>` : ''}${s.resultSummary ? `<div class="plan-result"><b>Result:</b> ${renderMarkdown(s.resultSummary)}</div>` : ''}</details>
      </div>`).join('')}</div>
      ${(plan.rounds || []).length ? `<div class="plan-rounds">${plan.rounds.map((r) => `<span class="tag">R${r.round} · ${esc(r.source || '')} · +${r.added || 0} step(s)${r.reason ? ` — ${esc(String(r.reason).slice(0, 140))}` : ''}</span>`).join('')}</div>` : ''}
    </div>` : `<div class="card card-pad"><div class="flex gap-10"><span class="spinner"></span><span class="muted">Waiting for the Coordinator to produce a plan…</span></div></div>`;

  const cov = scan.coverage;
  const chains = scan.chainCandidates || [];
  const skillsUsed = [...new Set((scan.skillUsage || []).map((x) => x.skillId))];
  const bundles = scan.evidenceBundles || [];
  const coverageCard = (cov || chains.length || skillsUsed.length || bundles.length) ? `<div class="card card-pad recon-card">
      <div class="card-head"><div><div class="card-title">${icon('layers', 16)} Coverage, skills, chains &amp; evidence ${cov ? `<span class="pill">${esc(cov.coveragePct)}% coverage</span>` : ''}${skillsUsed.length ? `<span class="pill">${skillsUsed.length} skill(s) applied</span>` : ''}${chains.length ? `<span class="pill">${chains.length} chain candidate(s)</span>` : ''}${bundles.length ? `<span class="pill">${bundles.length} proof bundle(s)</span>` : ''}</div><div class="card-sub">Accuracy gates: skill checks, proof artifacts, coverage gaps and exploit-chain validation</div></div></div>
      ${cov ? `<div class="recon-box"><div class="k">Coverage ledger (${esc(cov.surface?.endpoints ?? 0)} endpoints · ${esc(cov.surface?.params ?? 0)} params · auth ${esc(cov.surface?.auth || 'public')})</div><div class="flex wrap gap-6 mt-8">${(cov.classes || []).map((c) => `<span class="pill ${c.tested ? (c.valid ? 'v-confirmed' : 'v-observed') : 'v-candidate'}" title="${esc(c.label)}">${esc(c.id)} ${c.tested ? `${c.valid}v/${c.candidates}c/${c.leads}l` : 'gap'}</span>`).join('')}</div>${(cov.recommendations || []).length ? `<div class="tiny muted mt-8"><b>Next coverage gaps:</b> ${cov.recommendations.slice(0, 4).map((r) => `${esc(r.classId)}: ${esc(r.recommendation)}`).join(' · ')}</div>` : ''}</div>` : ''}
      ${skillsUsed.length ? `<div class="tiny muted mt-8">Skills applied: ${skillsUsed.map((s) => `<span class="tag">${esc(s)}</span>`).join(' ')}</div>` : ''}
      ${chains.length ? `<div class="mt-8"><div class="recon-box"><div class="k">Chain candidates (validate live before reporting)</div>${chains.slice(0, 8).map((c) => `<div class="tiny muted" style="padding:3px 0">• <b>${esc(c.priority || 'P2')}</b> ${esc(c.title)} — ${esc(String(c.validate || '').slice(0, 180))}</div>`).join('')}</div></div>` : ''}
      ${bundles.length ? `<div class="tiny dim mt-8">Evidence bundles: ${bundles.slice(-6).map((b) => `<span title="${esc(b.validation?.state || '')}">${esc(b.findingId)}</span>`).join(' · ')}</div>` : ''}
    </div>` : '';
  return `${reconCard}
    ${pocCard}
    ${coverageCard}
    ${planCard}
    ${renderSynthesisCard(scan.synthesis)}
    <div class="section-head-row"><h3 class="section-h">Agents <span class="tiny dim" style="font-weight:500">Coordinator → Observer / Assessor / Validator → Judge</span></h3></div>
    ${agents.length ? `<div class="agents-grid">${agents.map((a) => agentCardHtml(a, a.id === 'coordinator' || a.id === 'judge')).join('')}</div>` : `<div class="card card-pad"><div class="muted">Agents start after the static pass and PoC proof stage.</div></div>`}
    <div class="agent-layout" style="margin-top:16px">
      <div style="display:flex;flex-direction:column;gap:16px">
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('terminal', 16)} Kali sandbox tool runs <span class="tab-count">${toolRuns.length}</span></div><div class="card-sub">Allowlisted argv-only execution in the Kali container · scope-pinned · audited</div></div></div>
          ${toolRuns.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Tool</th><th>Target</th><th>Exit</th><th>ms</th><th>Reason</th><th>Output preview</th></tr></thead><tbody>${toolRuns.map((t) => `<tr><td><span class="pill">${esc(t.tool)}</span></td><td class="url-cell">${esc(t.target)}</td><td>${t.ok ? '<span class="sev-badge low">ok</span>' : `<span class="sev-badge high">${esc(t.exitCode)}${t.timedOut ? ' timeout' : ''}</span>`}</td><td>${esc(t.durationMs)}</td><td class="tiny dim">${esc(t.reason || '')}</td><td class="tiny dim">${esc(truncMid(t.outputPreview || '', 90))}</td></tr>`).join('')}</tbody></table></div>` : `<div class="tiny dim">${scan.config?.tools ? 'No Kali tool runs yet. ' : ''}Agents run tools only when useful; start via <span class="mono">docker compose</span> to enable the Kali sandbox (whatweb, nmap, nuclei, ffuf, dalfox, sqlmap, nikto, dig, katana).</div>`}
        </div>
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('radar', 16)} Agent browser actions <span class="tab-count">${browserActions.length}</span></div><div class="card-sub">In-scope navigation, clicks, typing/form submission, JS evaluation &amp; network capture · every action logged</div></div></div>
          ${browserActions.length ? `<div class="bb-list">${browserActions.slice(-30).map((a) => `<div class="bb-item" style="--bbc:#06b6d4"><div class="bb-head"><span class="bb-agent">${esc(a.tool)}</span><span class="bb-kind ${a.ok ? 'lead' : 'chain'}">${a.ok ? 'ok' : 'error'}</span><span class="bb-time">${esc(fmtTime(a.at))}</span></div><div class="bb-text">${esc(a.summary || a.input || '')}${a.reason ? ` — <span class="dim">${esc(a.reason)}</span>` : ''}</div></div>`).join('')}</div>` : '<div class="tiny dim">No agent browser actions yet (Observer/Validator use browser_open/browser_click/browser_type/browser_eval when deep scan + browser are enabled).</div>'}
        </div>
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('terminal', 16)} Shell &amp; install runs <span class="tab-count">${shellRuns.length}</span></div><div class="card-sub">Unrestricted shell commands on the harness host (tool_install uses the system package manager) · audited</div></div></div>
          ${shellRuns.length ? `<div class="bb-list">${shellRuns.slice(-30).map((r) => `<div class="bb-item" style="--bbc:${r.ok ? '#22c55e' : '#ef4444'}"><div class="bb-head"><span class="bb-agent">${esc(r.kind === 'install' ? `install · ${r.manager || ''}` : `shell · ${r.shell || ''}`)}</span><span class="bb-kind ${r.ok ? 'lead' : 'chain'}">${r.ok ? 'ok' : `exit ${r.exitCode}${r.timedOut ? ' timeout' : ''}`}</span><span class="bb-time">${esc(fmtTime(r.at))} · ${esc(r.durationMs)}ms</span></div><div class="bb-text mono" style="font-size:11px">${esc(truncMid(r.command || '', 180))}${r.reason ? ` — <span class="dim">${esc(r.reason)}</span>` : ''}${r.outputPreview ? `<div class="tiny dim" style="margin-top:4px">${esc(truncMid(r.outputPreview, 200))}</div>` : ''}</div></div>`).join('')}</div>` : '<div class="tiny dim">No shell/install commands yet. Agents call shell_run or tool_install when a task needs local tooling.</div>'}
        </div>
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('search', 16)} Web research (keyless) <span class="tab-count">${research.length}</span></div><div class="card-sub">web_search (Bing RSS/HTML + DuckDuckGo, no API key) + web_fetch</div></div></div>
          ${research.length ? `<div class="kb-ref">${research.slice(-18).map((r) => r.kind === 'search' ? `<div class="kb-q">${icon('search', 12)} ${esc(r.query || '')} <span class="dim tiny">· ${esc(r.engine || '')} · ${(r.results || []).length} result(s)</span></div>${(r.results || []).slice(0, 3).map((x) => `<div class="kb-r"><span class="tag">web</span> ${esc(x.title || '')} <span class="dim tiny">${esc(x.url || '')}</span></div>`).join('')}` : `<div class="kb-q">${icon('globe', 12)} ${esc(r.url || '')} <span class="dim tiny">· HTTP ${esc(r.status)} · ${esc(r.bytes)} bytes${r.title ? ` · ${esc(r.title)}` : ''}</span></div>`).join('')}</div>` : '<div class="tiny dim">No web research yet. Agents call web_search/web_fetch to research unknown technology, CVEs and methodology without API keys.</div>'}
        </div>
      </div>
      <div style="display:flex;flex-direction:column;gap:16px">
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('swarm', 16)} Shared blackboard</div><div class="card-sub">${(scan.blackboard || []).length} note${(scan.blackboard || []).length === 1 ? '' : 's'} from the agents</div></div></div>
          <div class="blackboard">${renderBlackboard(scan)}</div>
        </div>
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('server', 16)} Agent HTTP requests <span class="tab-count">${requests.length}</span></div><div class="card-sub">http_request (any method, in-scope hosts, session-authenticated) + http_get probes · audit metadata only</div></div></div>
          ${requests.length ? `<div class="bb-list">${requests.slice(-25).map((r) => `<div class="bb-item" style="--bbc:#8b5cf6"><div class="bb-head"><span class="bb-agent">${esc(r.method)} ${esc(r.status)}</span><span class="bb-kind lead">${esc(String(r.contentType || '').split(';')[0] || 'http')}</span><span class="bb-time">${esc(fmtTime(r.at))}</span></div><div class="bb-text mono" style="font-size:11px">${esc(truncMid(r.url || '', 160))}${r.reason ? ` — <span class="dim">${esc(r.reason)}</span>` : ''}</div></div>`).join('')}</div>` : '<div class="tiny dim">No agent HTTP requests yet. Observer/Validator/Assessor can call http_request with any method when probing in-scope endpoints.</div>'}
        </div>
        <div class="card card-pad">
          <div class="card-head"><div><div class="card-title">${icon('brain', 16)} Knowledge base references <span class="tab-count">${kbRefs.length}</span></div><div class="card-sub">Offline retrieval.</div></div></div>
          ${kbRefs.length ? kbRefs.slice(-12).map((k) => `<div class="kb-ref"><div class="kb-q">${icon('search', 12)} ${esc(k.query)} <span class="dim tiny">· ${esc(k.agent || '')}</span></div>${(k.results || []).slice(0, 3).map((r) => `<div class="kb-r"><span class="tag">${esc(r.source)}</span> ${esc(r.title)} <span class="dim tiny">${esc(r.path)}</span></div>`).join('')}</div>`).join('') : '<div class="tiny dim">No KB queries recorded yet. Agents call kb_search for methodology during planning/assessment/validation.</div>'}
        </div>
      </div>
    </div>`;
}

function renderScanChatTab(scan) {
  const messages = scan.chat || [];
  const sending = Boolean(state.chatSending[scan.id]);
  const draft = state.chatDrafts[scan.id] || '';
  const connected = (state.llmProfiles || []).some((p) => state.llmStatus?.[p.id]?.state === 'connected') || scan.config?.mode === 'offline';
  const running = scan.status === 'running' || scan.status === 'queued';
  const quick = [
    'Summarize this assessment and the confirmed findings.',
    'Which candidates need agent verification first?',
    'Test the next high-value parameter and prove or disprove impact.',
    'Set a goal to find and prove an authorization bypass, then continue the scan.',
    'Continue the assessment and focus on unfinished coverage gaps.',
  ];
  const toolBlock = (m) => {
    if (!Array.isArray(m.tools) || !m.tools.length) return '';
    return `<details class="cw-tools"><summary>${icon('terminal', 12)} ${m.tools.length} tool call${m.tools.length === 1 ? '' : 's'}</summary>${m.tools.map((t) => `<div class="cw-tool-row"><span class="tag">${esc(t.name)}</span><span class="cw-tool-args">${esc(t.args || '')}</span><div class="cw-tool-preview">${esc(t.preview || '')}</div></div>`).join('')}</details>`;
  };
  const msgHtml = (m) => {
    if (m.role === 'assistant') {
      return `<div class="cw-msg assistant"><div class="cw-avatar">${icon('sparkles', 16)}</div><div class="cw-msg-content"><div class="cw-msg-meta"><span>Assessment agent</span><span>${esc(fmtDate(m.at))}</span></div><div class="cw-markdown">${renderMarkdown(m.text || '')}</div>${toolBlock(m)}</div></div>`;
    }
    return `<div class="cw-msg user"><div class="cw-bubble">${esc(m.text || '')}</div></div>`;
  };
  const hasMessages = messages.length > 0;
  const msgs = hasMessages
    ? `<div class="cw-column">${messages.map(msgHtml).join('')}${sending ? `<div class="cw-msg assistant"><div class="cw-avatar">${icon('sparkles', 16)}</div><div class="cw-msg-content"><div class="cw-msg-meta"><span>Assessment agent</span><span class="spinner" style="width:12px;height:12px"></span></div><div class="cw-thinking">Thinking and using tools.</div></div></div>` : ''}</div>`
    : `<div class="cw-column cw-empty"><div class="cw-empty-mark">${icon('sparkles', 26)}</div><h2 class="cw-empty-title">Ask about this assessment or direct the agent</h2><p class="cw-empty-text">Uses this scan's evidence, findings, candidates, leads, plan, browser, HTTP client, shell, KB and skills. Ask questions, test a parameter, set a goal or continue the assessment.</p><div class="cw-suggestions">${quick.map((q) => `<button type="button" class="cw-suggestion" data-action="scan-chat-quick" data-id="${esc(scan.id)}" data-text="${esc(q)}">${esc(q)}</button>`).join('')}</div></div>`;
  return `<div class="cw-scroll" id="scan-chat-messages">${msgs}</div>
    <div class="cw-composer-wrap">
      <div class="cw-column">
        <div class="cw-composer">
          <textarea class="cw-input" id="scan-chat-input" data-scan-chat-input="${esc(scan.id)}" rows="2" placeholder="Message Assessment agent" ${sending ? 'disabled' : ''}>${esc(draft)}</textarea>
          <div class="cw-composer-bar">
            <div class="cw-composer-left">
              <span class="cw-scope-pill">${icon('shield', 12)} Scan scoped${connected ? '' : ' - LLM not connected'}</span>
              ${scan.goal ? `<span class="cw-scope-pill">${icon('target', 12)} Goal active</span>` : ''}
              ${running ? '<span class="cw-scope-pill warn">Assessment running</span>' : ''}
            </div>
            <button type="button" class="btn btn-primary cw-send" data-action="send-scan-chat" data-id="${esc(scan.id)}" ${sending ? 'disabled' : ''} title="Send message">${icon('arrowRight', 15)}<span>${sending ? 'Working' : 'Send'}</span></button>
          </div>
        </div>
        <div class="cw-footnote">${running ? 'Wait for the running assessment to finish before using live tools.' : connected ? 'Enter to send, Shift+Enter for a new line. Heuristic detections remain candidates until verified with executed proof and impact.' : 'Connect an LLM in Settings to chat with this assessment.'}</div>
      </div>
    </div>`;
}

function renderSurfaceTab(scan) {
  const pages = scan.pages || [];
  const scripts = scan.scripts || [];
  const endpoints = scan.endpoints || [];
  const sortedEps = [...endpoints].sort((a, b) => Number(Boolean(b.interesting)) - Number(Boolean(a.interesting)));
  const pagesTable = pages.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>URL</th><th>Title</th><th>Status</th><th>Depth</th></tr></thead><tbody>${pages.map((p) => `<tr><td class="url-cell">${esc(p.url)}</td><td>${esc(p.title || '—')}</td><td>${p.status ? `<span class="pill">${esc(p.status)}</span>` : '<span class="dim">—</span>'}</td><td>${esc(p.depth ?? 0)}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="tiny dim">No pages captured.</div>';
  const scriptsTable = scripts.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Id</th><th>Kind</th><th>Size</th><th>Lines</th><th>URL</th></tr></thead><tbody>${scripts.map((s) => `<tr><td class="mono">${esc(s.id)}</td><td><span class="pill">${esc(s.kind)}</span></td><td class="nowrap">${esc(fmtBytes(s.size))}</td><td>${esc(s.lines || '—')}</td><td class="url-cell">${esc(s.url)}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="tiny dim">No scripts captured.</div>';
  const epTable = sortedEps.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Method</th><th>Kind</th><th>URL</th><th>Tags</th><th>Source</th></tr></thead><tbody>${sortedEps.map((e) => `<tr><td><span class="method-tag ${esc(e.method)}">${esc(e.method)}</span></td><td><span class="pill">${esc(e.kind)}</span></td><td class="url-cell">${esc(e.url)}</td><td><div class="flex wrap gap-6">${(e.tags || []).map((t) => `<span class="tag ${t === 'sensitive' || t === 'interesting' ? 'hot' : ''}">${esc(t)}</span>`).join('')}</div></td><td class="tiny dim">${esc(truncMid(e.sources?.[0]?.file || '', 38))}${e.sources?.[0]?.line ? ':' + esc(e.sources[0].line) : ''}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="tiny dim">No endpoints extracted.</div>';

  const storageItems = [];
  for (const area of ['localStorage', 'sessionStorage']) {
    for (const it of (scan.storage?.[area] || [])) storageItems.push({ area, key: it.key, value: String(it.value || '') });
  }
  const storageHtml = storageItems.length
    ? `<div class="kv-grid">${storageItems.slice(0, 24).map((it) => `<div class="kv-item"><div class="k">${esc(it.area)} · ${esc(it.key)}</div><div class="v">${it.value.length > 16 ? esc(it.value.slice(0, 6)) + '…' + esc(it.value.slice(-4)) : '***'} <span class="dim">(${it.value.length} chars)</span></div></div>`).join('')}</div>`
    : '<div class="tiny dim">No browser storage entries captured (static crawler or empty storage).</div>';
  const cookiesHtml = (scan.cookies || []).length
    ? `<div class="kv-grid">${scan.cookies.slice(0, 24).map((c) => `<div class="kv-item"><div class="k">cookie · ${esc(c.name)}</div><div class="v">Secure=${esc(c.secure)} · HttpOnly=${esc(c.httpOnly)} · SameSite=${esc(c.sameSite || 'unset')}</div></div>`).join('')}</div>`
    : '<div class="tiny dim">No cookies observed.</div>';
  const headerKeys = Object.keys(scan.headers || {});
  const headersHtml = headerKeys.length
    ? `<div class="kv-grid">${headerKeys.map((k) => `<div class="kv-item"><div class="k">${esc(k)}</div><div class="v">${esc(String(scan.headers[k]).slice(0, 220))}</div></div>`).join('')}</div>`
    : '<div class="tiny dim">No document headers captured.</div>';
  const maps = scan.sourceMaps || [];
  const mapsHtml = maps.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Source map</th><th>Status</th><th>Sources</th><th>Referenced by</th></tr></thead><tbody>${maps.map((m) => `<tr><td class="url-cell">${esc(m.url)}</td><td>${m.exposed ? '<span class="sev-badge medium">exposed</span>' : `<span class="pill">${esc(m.status || 'not found')}</span>`}</td><td>${esc(m.sourcesCount || 0)}</td><td class="url-cell">${esc(m.scriptUrl || '')}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="tiny dim">No source maps referenced.</div>';
  const warnings = scan.warnings || [];
  const auth = scan.authStatus || {};
  const probes = scan.probes || [];
  const leads = scan.leads || [];
  const forms = scan.forms || [];
  const samples = scan.apiSamples || [];
  const interactions = scan.interactions || [];

  const tech = scan.techProfile;
  const gfMatches = scan.appMap?.gfMatches || {};
  const gfEntries = Object.entries(gfMatches).sort((a, b) => (b[1]?.count || 0) - (a[1]?.count || 0));
  const techCard = tech && (tech.technologies?.length || tech.waf?.detected) ? `<div class="card surface-section">
    <div class="surface-title">${icon('cpu', 15)} Technology profile <span class="cnt">${tech.technologies?.length || 0}</span>${tech.wappalyzerMatches ? `<span class="tag">Wappalyzer ${tech.wappalyzerMatches}</span>` : ''}</div>
    <div class="tiny dim" style="margin-bottom:8px">Fingerprints and versions. ${infoDot('Detected from headers, pages, scripts and routes (Wappalyzer fingerprints + manual rules). Agents research these for CVEs, default paths/credentials and framework-specific bugs.')}</div>
    ${tech.waf?.detected ? `<div class="flex wrap gap-6" style="margin-bottom:8px"><span class="pill v-candidate">WAF/CDN: ${esc(tech.waf.providers.join(', '))}</span>${tech.waf.challenge ? '<span class="pill v-confirmed">challenge detected</span>' : ''}</div>` : ''}
    <div class="flex wrap gap-6">${(tech.technologies || []).map((t) => `<span class="pill" title="${esc(t.source || '')}">${esc(t.name)}${t.version ? ` ${esc(t.version)}` : ''}</span>`).join('')}</div>
    ${tech.researchQueries?.length ? `<div class="tiny dim mt-8">Research queries: ${tech.researchQueries.map((q) => `<span class="tag">${esc(q)}</span>`).join(' ')}</div>` : ''}
    ${tech.apiDocs?.length ? `<div class="tiny dim mt-8">API docs: ${tech.apiDocs.map((u) => `<span class="mono">${esc(u)}</span>`).join(' · ')}</div>` : ''}
  </div>` : '';
  const gfCard = gfEntries.length ? `<div class="card surface-section">
    <div class="surface-title">${icon('target', 15)} GF-pattern attack surface <span class="cnt">${gfEntries.length}</span></div>
    <div class="tiny dim" style="margin-bottom:8px">Matched attack-surface inputs. ${infoDot('URLs/parameters matched by GF-Patterns regex sets (sqli, xss, ssrf, lfi, rce, ssti, redirect, idor, debug_logic, interestingparams/EXT/subs). Agents prioritize these inputs for live manipulation.')}</div>
    <div class="flex wrap gap-6">${gfEntries.map(([cat, info]) => `<span class="pill" title="${esc((info.samples || []).slice(0, 3).join('\n'))}">${esc(cat)} <b>${esc(String(info.count))}</b></span>`).join('')}</div>
  </div>` : '';
  const hardening = scan.hardening || [];
  const hardeningCard = hardening.length ? `<div class="card surface-section">
    <div class="surface-title">${icon('shield', 15)} Hardening notes <span class="cnt">${hardening.length}</span></div>
    <div class="tiny dim" style="margin-bottom:8px">Hardening notes, not findings. ${infoDot('Low-impact hygiene observations kept out of valid findings. Fix as hardening; not counted as vulnerabilities.')}</div>
    <div class="finding-list">${hardening.map((f) => `<div class="finding-card low" style="cursor:default"><div class="finding-icon">${icon('shield', 17)}</div><div class="finding-main"><div class="finding-title">${esc(f.title)}</div><div class="finding-meta"><span class="tag">${esc(f.type)}</span>${f.evidence?.file ? `<span class="finding-loc">${esc(f.evidence.file)}</span>` : ''}</div></div></div>`).join('')}</div>
  </div>` : '';

  const authCard = `<div class="card surface-section">
    <div class="surface-title">${icon('lock', 15)} Authentication &amp; session ${auth.ok ? '<span class="pill v-confirmed">authenticated</span>' : auth.configured ? '<span class="pill v-candidate">not confirmed</span>' : '<span class="pill">public surface only</span>'}</div>
    <div class="kv-grid">
      <div class="kv-item"><div class="k">login mode</div><div class="v">${esc(auth.mode || 'none')}</div></div>
      ${auth.loginUrl ? `<div class="kv-item"><div class="k">login url</div><div class="v">${esc(auth.loginUrl)}</div></div>` : ''}
      <div class="kv-item"><div class="k">cookies observed</div><div class="v">${(scan.cookies || []).length}</div></div>
      <div class="kv-item"><div class="k">read-only probes</div><div class="v">${probes.length} / 12 ${scan.config?.auth?.allowProbes ? '(enabled)' : '(disabled)'}</div></div>
    </div>
    ${auth.note ? `<div class="tiny dim" style="margin-top:9px">${esc(auth.note)}</div>` : ''}
    ${!auth.ok ? `<div class="tiny dim" style="margin-top:8px">${icon('info', 12)} Add a test account + login in the wizard, or let the agents create test account(s) through a detected registration/signup flow, so they can review protected pages/APIs and verify authorization boundaries.</div>` : ''}
  </div>`;

  const leadsCard = leads.length ? `<div class="card surface-section">
    <div class="surface-title">${icon('target', 15)} Web &amp; logic leads <span class="cnt">${leads.length}</span></div>
    <div class="tiny dim" style="margin-bottom:10px">Leads to verify. ${infoDot('High-signal verification leads (not confirmed findings and not counted). Agents use these to plan assessment/validation steps. Confirm server-side enforcement with a controlled account before reporting.')}</div>
    <div class="finding-list">${leads.map((l) => `<div class="finding-card ${l.priority === 'high' ? 'high' : l.priority === 'medium' ? 'medium' : 'low'}" style="cursor:default">
      <div class="finding-icon">${icon(l.kind.includes('idor') || l.kind.includes('authz') || l.kind.includes('privileged') || l.kind.includes('feature') ? 'lock' : l.kind.includes('price') || l.kind.includes('mass') || l.kind.includes('hidden') ? 'zap' : l.kind.includes('login') || l.kind.includes('oauth') || l.kind.includes('recovery') || l.kind.includes('jwt') ? 'key' : 'target', 17)}</div>
      <div class="finding-main">
        <div class="finding-title">${esc(l.title)}</div>
        <div class="finding-meta">${severityBadge(l.priority === 'high' ? 'high' : l.priority === 'medium' ? 'medium' : 'low')}<span class="tag">${esc(l.kind)}</span>${l.evidence?.file || l.evidence?.endpoint ? `<span class="sep"></span><span class="finding-loc">${esc(truncMid((l.evidence?.file || l.evidence?.endpoint || '') + (l.evidence?.line ? ':' + l.evidence.line : ''), 64))}</span>` : ''}</div>
        <div class="tiny muted" style="margin-top:8px;line-height:1.6">${esc(l.description || '')}</div>
        ${l.suggestedTest ? `<div class="tiny dim" style="margin-top:6px;line-height:1.55"><b style="color:var(--text-2)">Suggested test:</b> ${esc(l.suggestedTest)}</div>` : ''}
      </div>
    </div>`).join('')}</div>
  </div>` : '';

  const formsCard = `<div class="card surface-section">
    <div class="surface-title">${icon('list', 15)} Forms <span class="cnt">${forms.length}</span></div>
    ${forms.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Method</th><th>Action</th><th>Fields</th><th>Page</th></tr></thead><tbody>${forms.map((f) => `<tr><td><span class="method-tag ${esc(f.method)}">${esc(f.method)}</span></td><td class="url-cell">${esc(f.action || '—')}${f.hasPassword ? ' <span class="sev-badge medium">password</span>' : ''}</td><td class="tiny">${esc((f.inputs || []).map((x) => `${x.name || '(unnamed)'}:${x.type}${x.hidden ? ':hidden' : ''}`).join(', ') || '—')}</td><td class="tiny dim">${esc(truncMid(f.pageUrl || '', 36))}</td></tr>`).join('')}</tbody></table></div>` : '<div class="tiny dim">No forms captured.</div>'}
  </div>`;

  const samplesCard = `<div class="card surface-section">
    <div class="surface-title">${icon('server', 15)} Observed API traffic <span class="cnt">${samples.length}</span></div>
    ${samples.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Method</th><th>URL</th><th>Status</th><th>Type</th><th>Request (redacted)</th><th>Response preview</th></tr></thead><tbody>${samples.slice(0, 40).map((sp) => `<tr><td><span class="method-tag ${esc(sp.method)}">${esc(sp.method)}</span></td><td class="url-cell">${esc(sp.url)}</td><td>${sp.status ? `<span class="pill">${esc(sp.status)}</span>` : '<span class="dim">—</span>'}</td><td class="tiny dim">${esc(String(sp.contentType || '').split(';')[0].slice(0, 30))}</td><td class="tiny dim">${esc(truncMid(sp.requestBodyPreview || '—', 46))}</td><td class="tiny dim">${esc(truncMid(String(sp.responsePreview || '').replace(/\s+/g, ' '), 64))}</td></tr>`).join('')}</tbody></table></div>` : '<div class="tiny dim">No XHR/fetch traffic observed (browser crawl required). Previews stay local and are never included in reports.</div>'}
  </div>`;

  const interactionsCard = interactions.length ? `<div class="card surface-section">
    <div class="surface-title">${icon('radar', 15)} Deep crawl interactions <span class="cnt">${interactions.length}</span></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>Page</th><th>Clicked</th><th>Outcome</th><th>New</th></tr></thead><tbody>${interactions.map((it) => `<tr><td class="url-cell">${esc(truncMid(it.pageUrl || '', 44))}</td><td class="tiny">&lt;${esc(String(it.tag || '').toLowerCase())}&gt; ${esc(it.text || '')}</td><td class="tiny dim">${it.urlChanged ? 'URL changed' : 'same URL'}</td><td class="tiny dim">${it.newScripts ? `+${it.newScripts} script(s) ` : ''}${it.newApiCalls ? `+${it.newApiCalls} API ` : ''}${it.newNetwork ? `${it.newNetwork} net` : ''}</td></tr>`).join('')}</tbody></table></div>
  </div>` : '';

  const probesCard = probes.length ? `<div class="card surface-section">
    <div class="surface-title">${icon('check', 15)} Read-only verification probes <span class="cnt">${probes.length} / 12</span></div>
    <div class="tiny dim" style="margin-bottom:10px">Same-origin GET requests issued with the authenticated session to confirm authorization boundaries. Every probe is logged here (metadata only — response bodies are never stored or reported).</div>
    <div class="table-wrap"><table class="table"><thead><tr><th>Probe</th><th>Status</th><th>Bytes</th><th>Reason</th></tr></thead><tbody>${probes.map((p) => `<tr><td class="url-cell">GET ${esc(p.url)}</td><td><span class="pill">${esc(p.status)}</span></td><td class="tiny dim">${esc(p.length ?? '—')}</td><td class="tiny dim">${esc(p.reason || '')}</td></tr>`).join('')}</tbody></table></div>
  </div>` : '';

  return `<div class="surface-grid">
    ${authCard}
    ${techCard}
    ${gfCard}
 ${hardeningCard}
    ${leadsCard}
    <div class="card surface-section">
      <div class="surface-title">${icon('globe', 15)} Pages <span class="cnt">${pages.length}</span></div>
      ${pagesTable}
    </div>
    <div class="card surface-section">
      <div class="surface-title">${icon('code', 15)} Scripts <span class="cnt">${scripts.length}</span></div>
      ${scriptsTable}
    </div>
    <div class="card surface-section">
      <div class="surface-title">${icon('server', 15)} Endpoints &amp; routes <span class="cnt">${endpoints.length}</span></div>
      ${epTable}
    </div>
    ${interactionsCard}
    ${formsCard}
    ${samplesCard}
    ${probesCard}
    <div class="card surface-section">
      <div class="surface-title">${icon('fileText', 15)} Source maps <span class="cnt">${maps.length}</span></div>
      ${mapsHtml}
    </div>
    <div class="card surface-section">
      <div class="surface-title">${icon('lockSmall', 15)} Browser storage (values masked)</div>
      ${storageHtml}
      <div class="divider"></div>
      <div class="surface-title">${icon('clock', 15)} Cookies</div>
      ${cookiesHtml}
    </div>
    <div class="card surface-section">
      <div class="surface-title">${icon('shield', 15)} Main document headers</div>
      ${headersHtml}
    </div>
    ${warnings.length ? `<div class="card surface-section"><div class="surface-title">${icon('alert', 15)} Crawl warnings</div><div class="list-tidy">${warnings.map((w) => `<div class="tiny muted">${esc(w)}</div>`).join('')}</div></div>` : ''}
  </div>`;
}

function renderConfigTab(scan) {
  const cfg = scan.config || {};
  const include = Array.isArray(cfg.scopeInclude) ? cfg.scopeInclude : [];
  const exclude = Array.isArray(cfg.scopeExclude) ? cfg.scopeExclude : [];
  const rc = {
    title: '', client: '', preparedBy: '', assessmentType: 'Web Application', scopeNotes: '',
    includeCandidates: true, includeLeads: true, includeSurface: true, includeMethodology: true, includeScreenshots: true,
    ...(cfg.report && typeof cfg.report === 'object' ? cfg.report : {}),
  };
  const changes = Array.isArray(scan.scopeChanges) ? scan.scopeChanges.slice().reverse().slice(0, 12) : [];
  const oobCfg = cfg.oob && typeof cfg.oob === 'object' ? cfg.oob : {};
  const chip = (pattern, kind) => `<span class="scope-chip"><span class="mono">${esc(pattern)}</span><button type="button" class="scope-chip-x" data-action="config-remove-scope" data-kind="${kind}" data-pattern="${esc(pattern)}" aria-label="Remove ${esc(pattern)}" title="Remove ${kind === 'include' ? 'from scope' : 'exclusion'}">${icon('x', 11)}</button></span>`;
  const includeHtml = include.length
    ? include.map((p) => chip(p, 'include')).join('')
    : '<span class="tiny dim">Base target host only. Add wildcard patterns such as <span class="mono">*.example.com</span> to include discovered subdomains.</span>';
  const excludeHtml = exclude.length
    ? exclude.map((p) => chip(p, 'exclude')).join('')
    : '<span class="tiny dim">No excluded hosts or paths.</span>';
  const audit = changes.length ? `<div class="config-section"><div class="config-label">Scope change audit</div><div class="config-audit">${changes.map((c) => `<div class="config-audit-row"><span class="pill">${esc(c.action || 'scope')}</span><span class="tiny mono">${esc((c.patterns || []).join(', '))}</span><div class="tiny dim">${esc(c.agent || c.source || 'operator')}${c.reason ? ` - ${esc(c.reason)}` : ''} - ${esc(fmtTime(c.at))}</div></div>`).join('')}</div></div>` : '';
  const toggle = (key, title, desc) => `<label class="check-row config-check"><input type="checkbox" data-report-field="${key}" ${rc[key] !== false ? 'checked' : ''}><span class="check-text"><b>${title}</b><br>${desc}</span></label>`;
  return `<div class="config-grid">
    <div class="card card-pad">
      <div class="card-head"><div><div class="card-title">${icon('shield', 16)} Scope configuration</div><div class="card-sub">Active assessment scope used by the crawler, agents, browser, HTTP requests and Kali tools. Changes apply immediately and are audited.</div></div></div>
      <div class="field"><span class="field-label">Target</span><div class="mono tiny" style="word-break:break-all">${esc(cfg.target || '')}</div></div>
      <div class="config-section">
        <div class="config-label">In-scope patterns <span class="tiny dim">(${include.length})</span></div>
        <div class="scope-chip-list">${includeHtml}</div>
      </div>
      <div class="form-row">
        <label class="field"><span class="field-label">Add scope pattern</span><input class="input" id="config-new-scope" type="text" spellcheck="false" placeholder="*.example.com or https://api.example.com/*"></label>
        <div class="field"><span class="field-label">Add</span><div class="flex gap-8"><button type="button" class="btn btn-sm btn-primary" data-action="config-add-scope" data-kind="include">${icon('plus', 13)} Add to scope</button><button type="button" class="btn btn-sm" data-action="config-add-scope" data-kind="exclude">${icon('x', 13)} Add exclusion</button></div></div>
      </div>
      <div class="config-section">
        <div class="config-label">Excluded patterns <span class="tiny dim">(${exclude.length})</span></div>
        <div class="scope-chip-list">${excludeHtml}</div>
      </div>
      <div class="tiny dim">Supports host patterns, wildcard subdomains, URL globs and regex. Removing a host still covered by a wildcard automatically adds an exclusion so it is truly out of scope. Ask the chat agent to add_scope/remove_scope when you want it to update scope from a request.</div>
      ${audit}
      <div class="config-section">
        <div class="config-label">OOB / SSRF callbacks (Interactsh)</div>
        <label class="check-row config-check"><input type="checkbox" data-oob-field="enabled" ${oobCfg.enabled !== false ? 'checked' : ''}><span class="check-text"><b>Enable Interactsh OOB</b><br>Allows ssrf_test/oob_generate to create unique callback URLs and detect blind SSRF/OOB interactions. Public servers are used if no server is set; self-hosted is recommended for production.</span></label>
        <div class="form-row" style="margin-top:10px">
          <label class="field"><span class="field-label">Interactsh server <em>optional - comma-separated</em></span><input class="input" type="text" data-oob-field="server" value="${esc(oobCfg.server || '')}" placeholder="oast.pro or https://oast.example.com"></label>
          <label class="field"><span class="field-label">Server token <em>optional - leave blank to keep current</em></span><input class="input" type="password" autocomplete="new-password" data-oob-field="token" placeholder="self-hosted auth token"></label>
        </div>
        <div class="form-row" style="margin-top:10px">
          <label class="field"><span class="field-label">Wait for callback (seconds)</span><input class="input" type="number" min="3" max="45" data-oob-field="waitSeconds" value="${esc(oobCfg.waitSeconds ?? 15)}"></label>
          <div class="field"><span class="field-label">&nbsp;</span><button type="button" class="btn" data-action="save-oob-config">${icon('check', 13)} Save OOB settings</button><div class="tiny dim" style="margin-top:6px">Status: ${esc(scan.oob?.status || (oobCfg.enabled === false ? 'disabled' : 'idle'))}. Applies to new scan/continuation/chat runtimes; running scans keep their current session.</div></div>
        </div>
      </div>
      <div class="config-section">
        <div class="config-label">Test accounts / browser identities <span class="tiny dim">(${(cfg.accounts || []).length})</span></div>
        <div class="scope-chip-list">${(cfg.accounts || []).length ? cfg.accounts.map((a) => `<span class="scope-chip"><span class="mono">${esc(a.label)}${a.role ? ` (${esc(a.role)})` : ''}</span><button type="button" class="scope-chip-x" data-action="remove-account-config" data-label="${esc(a.label)}" title="Remove account" aria-label="Remove account">${icon('x', 11)}</button></span>`).join('') : '<span class="tiny dim">No alternate accounts configured. Add two isolated accounts below for BOLA/IDOR/BFLA testing.</span>'}</div>
        <div class="form-row" style="margin-top:10px">
          <label class="field"><span class="field-label">Account label</span><input class="input" id="config-account-label" type="text" placeholder="user-a / admin"></label>
          <label class="field"><span class="field-label">Role / note <em>optional</em></span><input class="input" id="config-account-role" type="text" placeholder="member / admin / victim"></label>
        </div>
        <div class="form-row" style="margin-top:10px">
          <label class="field"><span class="field-label">Username <em>optional</em></span><input class="input" id="config-account-username" type="text" autocomplete="off" placeholder="tester-a@example.com"></label>
          <label class="field"><span class="field-label">Password <em>optional</em></span><input class="input" id="config-account-password" type="password" autocomplete="new-password" placeholder="test account password"></label>
        </div>
        <div class="form-row" style="margin-top:10px">
          <label class="field"><span class="field-label">Raw Cookie header <em>optional</em></span><input class="input" id="config-account-cookies" type="text" spellcheck="false" placeholder="session=abc; other=xyz"></label>
          <label class="field"><span class="field-label">Headers <em>optional - one per line</em></span><textarea class="textarea" id="config-account-headers" rows="2" spellcheck="false" placeholder="Authorization: Bearer ..."></textarea></label>
        </div>
        <div class="flex gap-8" style="margin-top:10px"><button type="button" class="btn btn-sm btn-primary" data-action="save-account-config">${icon('plus', 13)} Save account</button><span class="tiny dim" style="align-self:center">Each account gets an isolated browser context. Use browser_account action=login in chat/agent to authenticate; pass account to http_request to replay as it.</span></div>
        <div class="tiny dim" style="margin-top:6px">Credentials, cookies and headers stay server-side and are removed from public config and reports.</div>
      </div>
    </div>
    <div class="card card-pad">
      <div class="card-head"><div><div class="card-title">${icon('fileText', 16)} Report configuration</div><div class="card-sub">Customize report metadata and included sections for Markdown, JSON and PDF exports.</div></div></div>
      <div class="config-report-form">
        <div class="form-row">
          <label class="field"><span class="field-label">Report title</span><input class="input" type="text" data-report-field="title" value="${esc(rc.title)}" placeholder="Security Assessment Report"></label>
          <label class="field"><span class="field-label">Client / organization</span><input class="input" type="text" data-report-field="client" value="${esc(rc.client)}" placeholder="Acme Corp"></label>
        </div>
        <div class="form-row">
          <label class="field"><span class="field-label">Prepared by</span><input class="input" type="text" data-report-field="preparedBy" value="${esc(rc.preparedBy)}" placeholder="Security team / tester name"></label>
          <label class="field"><span class="field-label">Assessment type</span><input class="input" type="text" data-report-field="assessmentType" value="${esc(rc.assessmentType)}" placeholder="Web Application"></label>
        </div>
        <label class="field" style="margin-top:14px"><span class="field-label">Scope notes <em>optional</em></span><textarea class="textarea" rows="3" data-report-field="scopeNotes" placeholder="Authorized scope, testing window, exclusions or context to include in the report.">${esc(rc.scopeNotes)}</textarea></label>
        <div class="config-section">
          <div class="config-label">Include in report</div>
          <div class="config-checks">
            ${toggle('includeCandidates', 'Unproven candidates', 'List candidates that did not pass the proof gate, clearly separated from valid findings.')}
            ${toggle('includeLeads', 'Verification leads', 'Include high-signal leads and suggested tests for follow-up.')}
            ${toggle('includeSurface', 'Attack surface appendix', 'Pages, scripts, endpoints, source maps, forms and API samples.')}
            ${toggle('includeMethodology', 'Methodology & audit appendix', 'Assessment plan, agents, interactions, browser actions, tool runs and KB references.')}
            ${toggle('includeScreenshots', 'Evidence screenshots', 'Embed captured PoC screenshots in PDF and reference them in Markdown.')}
          </div>
        </div>
        <button type="button" class="btn btn-primary" data-action="save-report-config">${icon('check', 14)} Save report configuration</button>
        <div class="tiny dim" style="margin-top:8px">Saved settings apply to the report preview and all exports. Changes to findings are saved immediately; report configuration is saved when you click the button.</div>
      </div>
    </div>
  </div>`;
}

function renderReportTab(scan) {
  const synthesis = scan.synthesis;
  const target = scan.config?.target || '';
  const all = allScanFindings(scan);
  const valid = all.filter(isValidFindingUi).length;
  const cands = all.length - valid;
  const left = synthesis ? `<div class="card card-pad">
      <div class="card-head"><div><div class="card-title">${icon('sparkles', 16)} Report narrative</div><div class="card-sub">${valid} valid finding(s) · ${cands} unproven candidate(s) not counted</div></div></div>
      <div class="synthesis-text">${renderMarkdown(synthesis.executiveSummary || '')}</div>
      ${Array.isArray(synthesis.chains) && synthesis.chains.length ? `<div class="divider"></div><div class="card-title" style="margin-bottom:9px">${icon('zap', 15)} Attack chains</div><div class="chain-list">${synthesis.chains.map((c) => `<div class="chain-item">${icon('zap', 14)}<div><b>${esc(c.title)}</b>${c.priority ? ` <span class="pill">${esc(c.priority)}</span>` : ''}<br>${renderMarkdownText(c.impact || '')}</div></div>`).join('')}</div>` : ''}
      ${Array.isArray(synthesis.priorities) && synthesis.priorities.length ? `<div class="divider"></div><div class="card-title" style="margin-bottom:9px">${icon('list', 15)} Priorities</div><ol class="prio-list">${synthesis.priorities.map((p, i) => `<li><span class="prio-num">${i + 1}</span><span>${renderMarkdownText(p)}</span></li>`).join('')}</ol>` : ''}
      ${Array.isArray(synthesis.coverageGaps) && synthesis.coverageGaps.length ? `<div class="divider"></div><div class="card-title" style="margin-bottom:9px">${icon('info', 15)} Coverage gaps</div><ul class="list-tidy">${synthesis.coverageGaps.map((g) => `<li>${renderMarkdownText(g)}</li>`).join('')}</ul>` : ''}
      ${Array.isArray(synthesis.recommendations) && synthesis.recommendations.length ? `<div class="divider"></div><div class="card-title" style="margin-bottom:9px">${icon('shield', 15)} Recommendations</div><ul class="list-tidy">${synthesis.recommendations.map((r) => `<li>${renderMarkdownText(r)}</li>`).join('')}</ul>` : ''}
    </div>` : `<div class="card"><div class="empty"><div class="empty-icon">${icon('fileText', 26)}</div><div class="empty-title">Report is being prepared</div><div class="empty-text">The final narrative and export become available when the scan completes.</div></div></div>`;
  const right = `<div class="card card-pad">
    <div class="report-preview-head"><div><div class="card-title">${icon('fileText', 16)} Export preview</div><div class="card-sub">Markdown · ${esc(shortTarget(scan))}</div></div>
      <div class="report-actions"><button type="button" class="btn btn-sm" data-action="copy-report">${icon('copy', 13)} Copy</button><a class="btn btn-sm btn-primary" href="/api/scans/${encodeURIComponent(scan.id)}/export?format=pdf" download>${icon('fileText', 13)} PDF report</a><a class="btn btn-sm" href="/api/scans/${encodeURIComponent(scan.id)}/export?format=md" download>${icon('download', 13)} .md</a><a class="btn btn-sm" href="/api/scans/${encodeURIComponent(scan.id)}/export?format=json" download>${icon('fileText', 13)} .json</a></div></div>
    <pre class="report-preview" id="report-preview">${esc(state.reportPreview.id === scan.id && state.reportPreview.text ? state.reportPreview.text : 'Generating preview…')}</pre>
    <div class="tiny dim mt-8">Includes valid findings (with validation/proof details), unproven candidates (excluded from valid count), leads, dynamic plan, tool/browser audit and Knowledge Base references. Secret values and other users' data are masked/withheld. Target: <span class="mono">${esc(target)}</span></div>
  </div>`;
  return `<div class="report-grid">${left}${right}</div>`;
}

export async function loadReportPreview(scanId) {
  const rp = state.reportPreview;
  if (rp.id === scanId && (rp.text || rp.loading)) return;
  state.reportPreview = { id: scanId, text: '', loading: true };
  try {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/export?inline=1`);
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const text = await res.text();
    if (state.reportPreview.id !== scanId) return;
    state.reportPreview = { id: scanId, text, loading: false };
    const el = document.getElementById('report-preview');
    if (el) el.textContent = text;
  } catch (e) {
    if (state.reportPreview.id !== scanId) return;
    state.reportPreview = { id: scanId, text: `Could not build report preview: ${e.message}`, loading: false };
    const el = document.getElementById('report-preview');
    if (el) el.textContent = state.reportPreview.text;
  }
}

export { fmtDate, statusPill, fmtTime, api };
