import { icon } from './icons.js';
import { state, esc, timeAgo, shortTarget, CAT_LABELS, allScanFindings, isValidFindingUi, ROLE_ICONS } from './core.js';
import {
  findingCard, filterFindings, severityChips, renderSynthesisCard, agentCardHtml,
  renderBlackboard, providerPanelHtml, modePill, statusPill, sevRank, severityBadge, infoDot,
} from './ui.js';
import { renderMarkdown } from './markdown.js';

/* ==========================================================================
   Findings explorer (global) — valid (PoC/observed) findings only
   ========================================================================== */
function validFor(scan) { return allScanFindings(scan).filter(isValidFindingUi); }

function findingsListHtml(scan, filters) {
  if (!scan) return `<div class="card"><div class="empty"><div class="empty-icon">${icon('search', 26)}</div><div class="empty-title">Select a scan</div><div class="empty-text">Choose a scan above to explore its valid findings.</div></div></div>`;
  const all = allScanFindings(scan);
  const valid = validFor(scan);
  const cands = all.length - valid.length;
  const list = filterFindings(valid, filters);
  if (!list.length) {
    if (valid.length) return `<div class="card"><div class="empty"><div class="empty-icon">${icon('search', 26)}</div><div class="empty-title">Nothing matches these filters</div><div class="empty-text">Try clearing the search or picking another severity/category.</div></div></div>`;
    return `<div class="card"><div class="empty"><div class="empty-icon" style="color:#d97706">${icon('clock', 26)}</div><div class="empty-title">No valid (PoC-proven) findings in this scan</div><div class="empty-text">${cands ? `${cands} unproven candidate(s) exist but none passed a PoC/proof gate. Open the scan's Candidates tab to inspect them.` : 'This scan reported no issues.'}</div><div class="empty-actions"><a class="btn btn-primary" href="#/scan/${encodeURIComponent(scan.id)}">${icon('arrowRight', 14)} Open scan</a></div></div></div>`;
  }
  return list.map((f) => findingCard(f, scan.id)).join('');
}

export function renderFindingsView() {
  const scans = state.scans;
  const header = `<div class="page-head">
    <div><div class="eyebrow">Findings</div><h1 class="page-title">Valid findings</h1><p class="page-sub">Proof-gated findings across assessments.</p></div>
      <div class="page-actions">${state.findings.scanId ? `<a class="btn btn-ghost" href="#/scan/${encodeURIComponent(state.findings.scanId)}">${icon('arrowRight', 14)} Open scan</a><button type="button" class="btn btn-danger btn-sm" data-action="delete-assessment" data-id="${esc(state.findings.scanId)}">${icon('trash', 13)} Delete</button>` : ''}</div>
  </div>`;
  if (!scans.length) {
    return `${header}<div class="card"><div class="empty"><div class="empty-icon">${icon('list', 28)}</div><div class="empty-title">No findings yet</div><div class="empty-text">Run an assessment to populate the findings explorer.</div><div class="empty-actions"><a class="btn btn-primary" href="#/new">${icon('plus', 14)} Open the scan wizard</a><button type="button" class="btn" data-action="start-demo">${icon('play', 14)} Run demo lab scan</button></div></div></div>`;
  }
  const scan = state.findingsScan;
  const filters = state.findings;
  const options = scans.map((s) => `<option value="${esc(s.id)}" ${s.id === filters.scanId ? 'selected' : ''}>${esc(shortTarget(s))} — ${esc(s.mode || '')} · ${s.stats?.findings || 0} valid${s.stats?.candidates ? ` +${s.stats.candidates} candidates` : ''}</option>`).join('');
  const catOptions = ['all', ...Object.keys(CAT_LABELS)].map((c) => `<option value="${esc(c)}" ${filters.category === c ? 'selected' : ''}>${c === 'all' ? 'All categories' : esc(CAT_LABELS[c])}</option>`).join('');
  const valid = scan ? validFor(scan) : [];
  const count = filterFindings(valid, filters).length;
  const body = scan
    ? findingsListHtml(scan, filters)
    : `<div class="card card-pad"><div class="skeleton" style="height:78px;margin-bottom:9px"></div><div class="skeleton" style="height:78px;margin-bottom:9px"></div><div class="skeleton" style="height:78px"></div></div>`;
  return `${header}
    <div class="card card-pad mb-16">
      <div class="flex-between wrap gap-14">
        <div class="field" style="min-width:280px;flex:1;max-width:460px"><span class="field-label">Scan</span><select class="select" id="findings-scan-select">${options}</select></div>
        <div class="field" style="min-width:180px"><span class="field-label">Category</span><select class="select" id="findings-category">${catOptions}</select></div>
        <div class="field" style="min-width:220px;max-width:340px;flex:1"><span class="field-label">Search</span><div class="search-wrap">${icon('search', 14)}<input class="input" id="finding-search" type="search" placeholder="Title, CWE, file, tag…" value="${esc(filters.query)}"></div></div>
      </div>
      <div class="divider"></div>
      <div class="tab-toolbar" style="margin-bottom:0">
        ${severityChips(valid, filters.severity, 'findings-filter-sev')}
        <span class="findings-count" id="findings-count">${count} of ${valid.length} valid finding(s)${scan && allScanFindings(scan).length > valid.length ? ` · ${allScanFindings(scan).length - valid.length} candidate(s) excluded` : ''}</span>
      </div>
    </div>
    <div class="finding-list" id="findings-list">${body}</div>`;
}

export function renderFindingsListOnly() {
  const scan = state.findingsScan;
  const listEl = document.getElementById('findings-list');
  const countEl = document.getElementById('findings-count');
  if (!scan || !listEl) return;
  const valid = validFor(scan);
  listEl.innerHTML = findingsListHtml(scan, state.findings);
  if (countEl) countEl.textContent = `${filterFindings(valid, state.findings).length} of ${valid.length} valid finding(s)`;
}

/* ==========================================================================
   Agents & plans observatory
   ========================================================================== */
export function renderSwarmView() {
  const scans = state.scans;
  const header = `<div class="page-head">
    <div><div class="eyebrow">Agents</div><h1 class="page-title">Agent runtime</h1><p class="page-sub">Plans, activity and Judge verdicts.</p></div>
    <div class="page-actions">${state.swarmScanId ? `<a class="btn btn-ghost" href="#/scan/${encodeURIComponent(state.swarmScanId)}">${icon('arrowRight', 14)} Open scan</a><button type="button" class="btn btn-danger btn-sm" data-action="delete-assessment" data-id="${esc(state.swarmScanId)}">${icon('trash', 13)} Delete</button>` : ''}</div>
  </div>`;
  if (!scans.length) {
    return `${header}<div class="card"><div class="empty"><div class="empty-icon">${icon('swarm', 28)}</div><div class="empty-title">No agent runs yet</div><div class="empty-text">Run an assessment to see the Coordinator's dynamic plan, agent activities, blackboard notes, tool runs and Judge verdicts.</div><div class="empty-actions"><a class="btn btn-primary" href="#/new">${icon('plus', 14)} Open the scan wizard</a><button type="button" class="btn" data-action="start-demo">${icon('play', 14)} Run demo lab scan</button></div></div></div>`;
  }
  const scan = state.swarmScan;
  const options = scans.map((s) => `<option value="${esc(s.id)}" ${s.id === state.swarmScanId ? 'selected' : ''}>${esc(shortTarget(s))} — ${esc(s.mode || '')} · ${esc(s.status || '')}</option>`).join('');
  const selector = `<div class="card card-pad mb-16"><div class="flex wrap gap-10">
      <div class="field" style="flex:1;min-width:260px"><span class="field-label">Assessment</span><select class="select" id="swarm-scan-select">${options}</select></div>
      <div class="field" style="justify-content:flex-end"><span class="field-label">Snapshot</span><div class="flex gap-6"><button type="button" class="btn btn-sm" data-action="refresh-swarm">${icon('refresh', 13)} Reload</button>${scan ? modePill(scan.config?.mode) : ''}${scan ? statusPill(scan.status) : ''}</div></div>
    </div></div>`;
  if (!scan) return `${header}${selector}<div class="card card-pad"><div class="skeleton" style="height:140px"></div></div>`;
  const agents = scan.agents || [];
  const plan = scan.plan;
  const planCard = plan ? `<div class="card card-pad plan-card">
    <div class="card-head"><div><div class="card-title">${icon('target', 16)} Dynamic plan <span class="pill">${esc(plan.source === 'llm' ? 'LLM-planned' : plan.source || 'heuristic')}</span></div><div class="card-sub">${esc(plan.objective || '')}</div></div><a class="card-link" href="#/scan/${encodeURIComponent(scan.id)}">Full plan ${icon('arrowRight', 13)}</a></div>
    ${plan.methodologyNotes ? `<div class="plan-notes">${renderMarkdown(plan.methodologyNotes)}</div>` : ''}
    <div class="plan-steps">${(plan.steps || []).map((s) => `<div class="plan-step ${s.status === 'done' ? 'done' : s.status === 'running' ? 'running' : s.status === 'error' ? 'error' : s.status === 'skipped' ? 'skipped' : 'pending'}"><div class="plan-step-head"><span class="plan-step-agent">${icon(ROLE_ICONS[s.agent] || 'sparkles', 14)} ${esc(s.agent)}</span><span class="plan-step-id">${esc(s.id)}</span><span class="pill plan-status">${esc(s.status)}</span><span class="plan-step-title">${esc(s.title)}</span></div>${s.resultSummary ? `<div class="plan-result">${renderMarkdown(s.resultSummary)}</div>` : ''}</div>`).join('')}</div>
  </div>` : '';
  const kb = state.config?.kb || {};
  return `${header}${selector}
    ${planCard}
    ${agents.length ? `<div class="agents-grid" style="margin-top:16px">${agents.map((a) => agentCardHtml(a, a.id === 'coordinator' || a.id === 'judge')).join('')}</div>` : `<div class="card"><div class="empty"><div class="empty-icon">${icon('swarm', 28)}</div><div class="empty-title">No agent activity recorded yet</div><div class="empty-text">Agents appear as soon as the static pass and PoC proof stage finish. Open the live scan to watch them work.</div><div class="empty-actions"><a class="btn btn-primary" href="#/scan/${encodeURIComponent(scan.id)}">${icon('arrowRight', 14)} Open scan</a></div></div></div>`}
    <div class="agent-layout" style="margin-top:16px">
      <div class="card card-pad">
        <div class="card-head"><div><div class="card-title">${icon('swarm', 16)} Shared blackboard</div><div class="card-sub">${(scan.blackboard || []).length} note${(scan.blackboard || []).length === 1 ? '' : 's'} · started ${esc(timeAgo(scan.createdAt))}</div></div></div>
        <div class="blackboard">${renderBlackboard(scan)}</div>
      </div>
      <div style="display:flex;flex-direction:column;gap:16px">
        ${renderSynthesisCard(scan.synthesis)}
        <div class="card card-pad"><div class="flex wrap gap-6 tiny"><span class="pill">${icon('brain', 11)} KB ${kb.available ? `${kb.documents} docs` : 'not built'}</span><span class="pill">${icon('terminal', 11)} ${(scan.toolRuns || []).length} tool runs</span><span class="pill">${icon('radar', 11)} ${(scan.interactions || []).length} deep interactions</span><span class="pill">${icon('check', 11)} ${(scan.probes || []).length}/12 probes</span><span class="pill">${icon('brain', 11)} ${(scan.kbReferences || []).length} KB refs</span></div></div>
      </div>
    </div>`;
}

export function renderWorkspaceChatView() {
  const wc = state.workspaceChat || { messages: [], loading: false, authorized: false, error: '', input: '' };
  const connected = (state.llmProfiles || []).some((p) => state.llmStatus?.[p.id]?.state === 'connected');
  const quick = [
    'List my assessments and summarize their status.',
    'Scan the demo target at ' + location.origin + '/demo/ with the agent swarm.',
    'Continue my latest assessment and focus on unfinished coverage.',
    'Explain which candidates need proof and how to prove them.',
    'Search the knowledge base for IDOR testing methodology.',
  ];
  const toolBlock = (m) => {
    if (!Array.isArray(m.tools) || !m.tools.length) return '';
    return `<details class="cw-tools"><summary>${icon('terminal', 12)} ${m.tools.length} tool call${m.tools.length === 1 ? '' : 's'}</summary>${m.tools.map((t) => `<div class="cw-tool-row"><span class="tag">${esc(t.name)}</span><span class="cw-tool-args">${esc(t.args || '')}</span><div class="cw-tool-preview">${esc(t.preview || '')}</div></div>`).join('')}</details>`;
  };
  const msgHtml = (m) => {
    if (m.role === 'assistant') {
      return `<div class="cw-msg assistant"><div class="cw-avatar">${icon('sparkles', 16)}</div><div class="cw-msg-content"><div class="cw-msg-meta"><span>Workspace agent</span><span>${esc(timeAgo(m.at))}</span></div><div class="cw-markdown">${renderMarkdown(m.text || '')}</div>${toolBlock(m)}</div></div>`;
    }
    return `<div class="cw-msg user"><div class="cw-bubble">${esc(m.text || '')}</div></div>`;
  };
  const hasMessages = (wc.messages || []).length > 0;
  const msgs = hasMessages
    ? `<div class="cw-column">${wc.messages.map(msgHtml).join('')}${wc.loading ? `<div class="cw-msg assistant"><div class="cw-avatar">${icon('sparkles', 16)}</div><div class="cw-msg-content"><div class="cw-msg-meta"><span>Workspace agent</span><span class="spinner" style="width:12px;height:12px"></span></div><div class="cw-thinking">Thinking and using tools.</div></div></div>` : ''}</div>`
    : `<div class="cw-column cw-empty"><div class="cw-empty-mark">${icon('sparkles', 26)}</div><h2 class="cw-empty-title">How can I help with your workspace?</h2><p class="cw-empty-text">Create and continue assessments, set goals, inspect findings or research methodology. Assessment creation requires authorization confirmation in the composer.</p><div class="cw-suggestions">${quick.map((q) => `<button type="button" class="cw-suggestion" data-action="workspace-chat-quick" data-text="${esc(q)}">${esc(q)}</button>`).join('')}</div></div>`;
  const scanOptions = (state.scans || []).map((s) => `<option value="${esc(s.id)}" ${state.workspaceChat.focusId === s.id ? 'selected' : ''}>${esc(shortTarget(s))} - ${esc(s.status || '')}</option>`).join('');
  const chats = Array.isArray(wc.chats) ? wc.chats : [];
  const chatList = wc.historyLoading
    ? '<div class="cw-history-empty"><span class="spinner"></span> Loading history...</div>'
    : chats.length
      ? chats.map((c) => `<div class="cw-history-item ${c.id === wc.chatId ? 'active' : ''}" data-action="select-workspace-chat" data-id="${esc(c.id)}" role="button" tabindex="0">
          <div class="cw-history-main">
            <div class="cw-history-title">${esc(c.title || 'New chat')}</div>
            <div class="cw-history-preview">${esc(c.preview || 'No messages yet')}</div>
            <div class="cw-history-meta">${esc(c.messageCount || 0)} message${Number(c.messageCount) === 1 ? '' : 's'}${c.updatedAt ? ` · ${esc(timeAgo(c.updatedAt))}` : ''}</div>
          </div>
          <button type="button" class="cw-history-del" data-action="delete-workspace-chat" data-id="${esc(c.id)}" title="Delete chat" aria-label="Delete chat">${icon('trash', 13)}</button>
        </div>`).join('')
      : '<div class="cw-history-empty">No chat history yet. Create a new chat to get started.</div>';
  const historyModal = wc.historyOpen ? `<div class="cw-modal-backdrop" data-action="workspace-history-backdrop">
    <div class="cw-modal-card" role="dialog" aria-modal="true" aria-label="Chat history">
      <div class="cw-modal-head">
        <div><div class="cw-modal-title">${icon('clock', 16)} Chat history</div><div class="cw-modal-sub">Continue a previous workspace chat or start a new one.</div></div>
        <button type="button" class="btn btn-sm" data-action="close-workspace-history" aria-label="Close history">${icon('x', 14)}</button>
      </div>
      <div class="cw-modal-actions"><button type="button" class="btn btn-sm btn-primary" data-action="new-workspace-chat">${icon('plus', 13)} New chat</button><span class="tiny dim">${chats.length} conversation${chats.length === 1 ? '' : 's'}</span></div>
      <div class="cw-history-list">${chatList}</div>
    </div>
  </div>` : '';
  return `<div class="cw-page">
    <div class="cw-topbar">
      <div class="cw-topbar-title">${icon('sparkles', 16)} Workspace chat</div>
      <div class="cw-topbar-actions">
        ${state.scans?.length ? `<a class="btn btn-sm btn-ghost" href="#/overview">${icon('layers', 13)} ${state.scans.length} assessment${state.scans.length === 1 ? '' : 's'}</a>` : ''}
        <button type="button" class="btn btn-sm" data-action="open-workspace-history" title="Chat history">${icon('clock', 13)} History${chats.length ? ` (${chats.length})` : ''}</button>
        <button type="button" class="btn btn-sm" data-action="new-workspace-chat" title="New chat">${icon('plus', 13)} New chat</button>
        ${connected ? '<span class="pill v-confirmed">LLM ready</span>' : '<a class="btn btn-sm" href="#/settings">Connect LLM</a>'}
      </div>
    </div>
    <div class="cw-scroll" id="workspace-chat-messages">${msgs}</div>
    <div class="cw-composer-wrap">
      <div class="cw-column">
        <div class="cw-composer">
          <textarea class="cw-input" id="workspace-chat-input" rows="2" placeholder="Message Workspace agent" ${wc.loading ? 'disabled' : ''}>${esc(wc.input || '')}</textarea>
          <div class="cw-composer-bar">
            <div class="cw-composer-left">
              <label class="cw-check ${wc.authorized ? 'checked' : ''}"><input type="checkbox" data-workspace-auth ${wc.authorized ? 'checked' : ''}><span class="cw-check-box">${icon('check', 11)}</span><span>Authorized to test targets I ask to scan</span></label>
              ${state.scans?.length ? `<select class="select cw-focus-select" id="workspace-scan-focus"><option value="">No specific assessment</option>${scanOptions}</select>` : ''}
            </div>
            <button type="button" class="btn btn-primary cw-send" data-action="send-workspace-chat" ${wc.loading ? 'disabled' : ''} title="Send message">${icon('arrowRight', 15)}<span>${wc.loading ? 'Working' : 'Send'}</span></button>
          </div>
        </div>
        ${wc.error ? `<div class="inline-error cw-error">${esc(wc.error)}</div>` : ''}
        <div class="cw-footnote">Enter to send, Shift+Enter for a new line. The agent can create, continue and retest assessments when authorization is confirmed.</div>
      </div>
    </div>
    ${historyModal}
  </div>`;
}

/* ==========================================================================
   Settings
   ========================================================================== */
function llmStatusInfo(id) {
  return (state.llmStatus && state.llmStatus[id]) || { state: 'idle' };
}

function llmStatusPill(st) {
  if (st.state === 'connected') return `<span class="pill v-confirmed">${icon('check', 11)} connected${st.latencyMs !== undefined ? ` · ${esc(st.latencyMs)}ms` : ''}</span>`;
  if (st.state === 'testing') return `<span class="pill v-candidate">testing…</span>`;
  if (st.state === 'error') return `<span class="pill v-failed">${icon('alert', 11)} failed</span>`;
  return `<span class="pill">not tested</span>`;
}

export function renderLlmManagerHtml() {
  const profiles = state.llmProfiles || [];
  const roles = state.config?.roles || [];
  const connected = profiles.filter((p) => llmStatusInfo(p.id).state === 'connected').length;
  const editing = state.llmEditing;
  const profileRow = (p) => {
    const st = llmStatusInfo(p.id);
    const active = state.llmActiveId === p.id;
    const label = p.label || p.model || 'LLM connection';
    return `<div class="llm-row ${active ? 'active' : ''}">
      <div class="llm-main">
        <div class="llm-line"><span class="llm-name">${esc(label)}</span>${active ? `<span class="pill">${icon('check', 10)} default</span>` : ''}${p.auto ? '<span class="pill">auto-detected</span>' : ''}${llmStatusPill(st)}</div>
        <div class="llm-meta"><span class="mono tiny">${esc(p.wire === 'anthropic' ? 'Anthropic' : 'OpenAI')} · ${esc(p.model || 'no model selected')}</span><span class="tiny dim">${esc(p.baseUrl || '')}</span></div>
        ${st.state === 'error' && st.error ? `<div class="llm-error tiny">${esc(String(st.error).slice(0, 260))}</div>` : ''}
      </div>
      <div class="llm-actions">
        <button type="button" class="btn btn-sm btn-ghost" data-action="llm-set-default" data-id="${esc(p.id)}" ${active ? 'disabled' : ''}>Use default</button>
        <button type="button" class="btn btn-sm btn-ghost" data-action="llm-test" data-id="${esc(p.id)}" ${st.state === 'testing' ? 'disabled' : ''}>${st.state === 'testing' ? 'Testing…' : 'Test'}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-action="llm-edit" data-id="${esc(p.id)}">Edit</button>
        <button type="button" class="btn btn-sm btn-danger" data-action="llm-delete" data-id="${esc(p.id)}">Delete</button>
      </div>
    </div>`;
  };
  const roleOptions = (cur) => `<option value="">Use default connection</option>${profiles.map((p) => `<option value="${esc(p.id)}" ${cur === p.id ? 'selected' : ''}>${esc(p.label || p.model || p.baseUrl)}</option>`).join('')}`;
  const seenBase = new Set(profiles.map((p) => String(p.baseUrl || '').replace(/\/+$/, '')));
  const discovered = (state.llmDiscovered || []).filter((d) => !seenBase.has(String(d.baseUrl || '').replace(/\/+$/, '')));
  const editorHtml = editing ? `<div class="llm-editor">
    <div class="card-head"><div><div class="card-title">${icon('cpu', 15)} ${editing._isNew ? 'Add LLM connection' : 'Edit LLM connection'}</div><div class="card-sub">${editing.requiresAuth ? 'API key required.' : 'OpenAI or Anthropic compatible.'}</div></div></div>
    ${providerPanelHtml('llmp', editing, state.llmTestResult, state.llmTestingId === editing.id)}
    <div class="flex wrap gap-6" style="margin-top:10px">
      <button type="button" class="btn btn-primary btn-sm" data-action="llm-save" ${state.llmSaving ? 'disabled' : ''}>${icon('check', 13)} ${state.llmSaving ? 'Saving…' : 'Save connection'}</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="llm-cancel-edit">Cancel</button>
      <span class="tiny dim">Saving tests the connection in the background. Use Load models to fetch available model IDs.</span>
    </div>
  </div>` : '';
  return `<div class="card card-pad llm-manager">
    <div class="card-head"><div><div class="card-title">${icon('cpu', 16)} LLM connections ${infoDot('Configure multiple LLM endpoints. Auto-connect tests saved connections in the background; scans use the default connection or a per-role assignment. Keys stay in this browser only.')}</div><div class="card-sub">Endpoints and role routing.</div></div><span class="pill ${connected ? 'v-confirmed' : ''}">${profiles.length ? `${connected}/${profiles.length} connected` : 'no connections'}</span></div>
    <div class="flex wrap gap-6" style="margin-bottom:10px">
      <button type="button" class="btn btn-sm btn-primary" data-action="llm-add">${icon('plus', 13)} Add connection</button>
      <button type="button" class="btn btn-sm" data-action="llm-test-all" ${state.llmTestingAll ? 'disabled' : ''}>${icon('refresh', 13)} ${state.llmTestingAll ? 'Testing all…' : 'Auto-connect / test all'}</button>
      <button type="button" class="btn btn-sm btn-ghost" data-action="llm-discover" ${state.llmDiscovering ? 'disabled' : ''}>${icon('search', 13)} ${state.llmDiscovering ? 'Probing localhost…' : 'Discover local LLMs'}</button>
    </div>
    ${profiles.length ? `<div class="llm-list">${profiles.map(profileRow).join('')}</div>` : `<div class="tiny dim llm-empty">No LLM connections yet. Add one above or probe localhost; offline mode works without an LLM.</div>`}
    ${discovered.length ? `<div class="llm-discovered"><div class="tiny dim">Detected local providers</div><div class="flex wrap gap-6" style="margin-top:6px">${discovered.map((d) => `<button type="button" class="btn btn-sm btn-ghost" data-action="llm-add-discovered" data-id="${esc(d.id)}">${icon('plus', 12)} ${esc(d.label)} · ${esc(d.baseUrl)}${d.requiresAuth ? ' · API key required' : ''}</button>`).join('')}</div></div>` : ''}
    ${editorHtml}
    ${profiles.length ? `<div class="llm-roles"><div class="card-head" style="margin-top:16px;margin-bottom:8px"><div><div class="card-title">${icon('swarm', 15)} Role routing ${infoDot('Optionally assign a different connection to each agent role. Blank uses the default connection.')}</div><div class="card-sub">Per-role models.</div></div></div><div class="form-row-3">${roles.map((role) => `<label class="field"><span class="field-label">${icon(ROLE_ICONS[role.id] || 'sparkles', 12)} ${esc(role.name)} <em>${esc(role.title)}</em></span><select class="select" data-llm-role="${esc(role.id)}">${roleOptions(state.llmRoleMap?.[role.id] || '')}</select></label>`).join('')}</div></div>` : ''}
  </div>`;
}

export function renderSettingsView() {
  const s = state.settings;
  const d = s.defaults;
  const config = state.config || {};
  const kb = config.kb || {};
  const toolsCfg = config.tools || {};
  const th = state.toolsHealth;
  const savedBanner = state.ui.savedFlash ? `<div class="saved-banner">${icon('check', 14)} Saved in this browser.</div>` : '';
  const connectionsCard = `${savedBanner}<div id="set-connections">${renderLlmManagerHtml()}</div>`;
  const defaultsCard = `<div class="card card-pad" id="set-defaults">
      <div class="card-head"><div><div class="card-title">${icon('layers', 16)} Assessment defaults ${infoDot('Pre-filled values for the New Assessment wizard. Saved in this browser only.')}</div><div class="card-sub">New assessment defaults.</div></div></div>
      <div class="settings-group-title">Crawl</div>
      <div class="form-row">
        <label class="field"><span class="field-label">Default mode</span><select class="select" data-scope="defaults" data-bind="mode"><option value="solo" ${d.mode === 'solo' ? 'selected' : ''}>Solo review</option><option value="swarm" ${d.mode !== 'solo' ? 'selected' : ''}>Agent swarm</option></select></label>
        <label class="field"><span class="field-label">Max pages</span><input class="input" type="number" min="1" max="50" data-scope="defaults" data-bind="maxPages" value="${esc(d.maxPages)}"></label>
      </div>
      <div class="form-row">
        <label class="field"><span class="field-label">Max link depth</span><input class="input" type="number" min="0" max="6" data-scope="defaults" data-bind="maxDepth" value="${esc(d.maxDepth)}"></label>
        <label class="field"><span class="field-label">Max interactions / page</span><input class="input" type="number" min="0" max="30" data-scope="defaults" data-bind="maxInteractions" value="${esc(d.maxInteractions ?? 8)}"></label>
      </div>
      <div class="settings-group-title">Budgets</div>
      <div class="form-row">
        <label class="field"><span class="field-label">Max shell runs <em>0 = unlimited</em></span><input class="input" type="number" min="0" max="500" data-scope="defaults" data-bind="maxShellRuns" value="${esc(d.maxShellRuns ?? 60)}"></label>
        <label class="field"><span class="field-label">Max browser actions</span><input class="input" type="number" min="1" max="300" data-scope="defaults" data-bind="maxBrowserActions" value="${esc(d.maxBrowserActions ?? 80)}"></label>
      </div>
      <div class="form-row">
        <label class="field"><span class="field-label">Max http_request calls</span><input class="input" type="number" min="1" max="500" data-scope="defaults" data-bind="maxRequests" value="${esc(d.maxRequests ?? 80)}"></label>
        <label class="field"><span class="field-label">Max http_get probes</span><input class="input" type="number" min="1" max="200" data-scope="defaults" data-bind="probeLimit" value="${esc(d.probeLimit ?? 30)}"></label>
      </div>
      <div class="settings-group-title">Agent instructions</div>
      <label class="field" style="margin-top:0"><span class="field-label">Default custom instructions <em>appended to every agent prompt</em></span><textarea class="textarea" rows="2" spellcheck="false" data-scope="defaults" data-bind="customInstructions" placeholder="Focus on authorization and business logic.">${esc(d.customInstructions || '')}</textarea></label>
      <div class="settings-group-title">Behavior</div>
      <div style="margin-top:6px">
        <div class="switch-row"><div class="switch-text"><b>Deep crawl ${infoDot('Exercise links, tabs and buttons, discover SPA routes from bundles. The agent browser adds typing, form submission and JS eval.')}</b><span>Exercise links, tabs and buttons.</span></div><label class="switch"><input type="checkbox" data-scope="defaults" data-bind="deepScan" ${d.deepScan !== false ? 'checked' : ''}><span class="track"></span></label></div>
        <div class="switch-row"><div class="switch-text"><b>Active Kali tools ${infoDot('Allow active sandbox scanners (nuclei, ffuf, dalfox, sqlmap, nikto, katana). Only for authorized targets; shell_run and tool_install are always available.')}</b><span>Allow active sandbox scanners.</span></div><label class="switch"><input type="checkbox" data-scope="defaults" data-bind="activeTools" ${d.activeTools !== false ? 'checked' : ''}><span class="track"></span></label></div>
        <div class="switch-row"><div class="switch-text"><b>Headless browser ${infoDot('Use Playwright with Chromium. Falls back to the static HTTP crawler if Chromium cannot launch.')}</b><span>Playwright with static fallback.</span></div><label class="switch"><input type="checkbox" data-scope="defaults" data-bind="useBrowser" ${d.useBrowser ? 'checked' : ''}><span class="track"></span></label></div>
        <div class="switch-row"><div class="switch-text"><b>Source maps ${infoDot('Download sourceMappingURL maps and analyze original sourcesContent.')}</b><span>Analyze original sourcesContent.</span></div><label class="switch"><input type="checkbox" data-scope="defaults" data-bind="sourceMaps" ${d.sourceMaps ? 'checked' : ''}><span class="track"></span></label></div>
      </div>
      <div class="flex-between wrap mt-16"><span class="tiny dim">${icon('lockSmall', 12)} Stored in this browser. ${infoDot('LLM connections and keys are stored in this browser localStorage. Assessment defaults apply to new scans.')}</span><div class="flex gap-6"><button type="button" class="btn btn-ghost btn-sm" data-action="reset-settings">Reset</button><button type="button" class="btn btn-primary" data-action="save-settings">${icon('check', 14)} Save defaults</button></div></div>
    </div>`;
  const preferencesCard = `<div class="card card-pad danger-zone">
      <div class="card-head"><div><div class="card-title">${icon('trash', 16)} Local preferences</div><div class="card-sub">Clear browser settings. History is kept.</div></div></div>
      <button type="button" class="btn btn-danger btn-sm" data-action="clear-preferences">${icon('trash', 13)} Clear preferences</button>
    </div>`;

  const lessonData = state.lessons && typeof state.lessons === 'object' ? state.lessons : { lessons: [], stats: {} };
  const lessons = Array.isArray(lessonData.lessons) ? lessonData.lessons : [];
  const lessonRow = (l) => `<div class="config-audit-row" style="align-items:flex-start">
    <div style="flex:1;min-width:0">
      <div class="tiny"><span class="pill">${esc(l.class)}</span> <span class="pill ${l.status === 'stable' ? 'v-confirmed' : l.status === 'validated' ? 'v-candidate' : ''}">${esc(l.status)}</span> <b>${esc(l.title)}</b></div>
      <div class="tiny dim" style="margin-top:4px">${esc(String(l.technique || '').slice(0, 220))}</div>
    </div>
    <div class="flex gap-6">
      ${l.status === 'draft' ? `<button type="button" class="btn btn-sm" data-action="lesson-validate" data-id="${esc(l.id)}">Validate</button>` : ''}
      ${l.status === 'validated' ? `<button type="button" class="btn btn-sm btn-primary" data-action="lesson-promote" data-id="${esc(l.id)}">Promote</button>` : ''}
      ${l.status !== 'rejected' && l.status !== 'stable' ? `<button type="button" class="btn btn-sm" data-action="lesson-reject" data-id="${esc(l.id)}">Reject</button>` : ''}
    </div>
  </div>`;
  const lessonsCard = `<div class="card card-pad" id="set-lessons">
    <div class="card-head"><div><div class="card-title">${icon('brain', 16)} Learned lessons ${infoDot('Governed self-learning KB: agents propose generalized lessons as drafts; operator validates and promotes them before agents can retrieve them. Benchmark scans cannot propose lessons.')}</div><div class="card-sub">Draft → validated → stable with provenance and safety filters.</div></div><span class="pill">${esc(lessonData.stats?.stable || 0)} stable / ${esc(lessons.length)} total</span></div>
    <div class="config-audit">${lessons.length ? lessons.slice(0, 30).map(lessonRow).join('') : '<div class="tiny dim">No lessons yet. Agents can call lesson_propose with generalized exploit recipes; drafts appear here for validation and promotion.</div>'}</div>
  </div>`;

  const kbCard = `<div class="card card-pad" id="set-kb">
    <div class="card-head"><div><div class="card-title">${icon('brain', 16)} Knowledge base ${infoDot('Built-in BM25 index used by agents through kb_search.')}</div><div class="card-sub">Offline retrieval.</div></div>${kb.available ? `<span class="pill v-confirmed">${icon('check', 11)} indexed</span>` : `<span class="pill v-failed">not built</span>`}</div>
    ${kb.available ? `<div class="kb-stat"><span class="kb-stat-value">${esc(kb.documents)}</span><span class="kb-stat-label">docs</span></div>` : `<div class="tiny muted">Run <span class="mono">node scripts/ingest-kb.mjs</span> to build the index.</div>`}
  </div>`;

  const toolList = th?.catalog || toolsCfg.catalog || [];
  const installedSkills = config.skills || [];
  const customSkillCount = installedSkills.filter((sk) => sk.custom).length;
  const skillPlaceholder = ['---', 'name: my-custom-skill', 'description: What this skill does and when to use it', 'roles: coordinator, observer, assessor, exploiter', 'targets: api, web', 'tags: api, authz, recon', '---', '# My Custom Skill', '', '## Workflow', '1. Gather concrete evidence with WebAegis tools.', '2. Test the hypothesis live and record an exploit attempt.', '3. Submit only proof-backed findings with exact endpoint/evidence.', '', '## Required evidence', '- Executed request/browser/tool proof and exact route/artifact', '', '## Reject / suppress', '- Untested speculation or out-of-scope actions'].join('\n');
  const skillsCard = `<div class="card card-pad" id="set-skills">
    <div class="card-head"><div><div class="card-title">${icon('layers', 16)} Skill library ${infoDot('Executable skill packs agents load with skill_list/skill_read/skill_apply and validate with skill_validate. Built-in and imported packs are read-only; custom skills are persisted in data/skills and used by agents automatically when relevant.')}</div><div class="card-sub">${installedSkills.length} packs (${customSkillCount} custom) &middot; self-selectable by agents.</div></div><span class="pill v-confirmed">${icon('check', 11)} live</span></div>
    <div class="flex wrap gap-6" style="max-height:190px;overflow:auto">${installedSkills.map((sk) => `<span class="pill ${sk.custom ? 'v-candidate' : ''}" title="${esc(sk.description || '')}${sk.origin ? ` | ${esc(sk.origin)}` : ''}">${esc(sk.name || sk.id)}${sk.custom ? ` <button type="button" data-action="delete-skill" data-id="${esc(sk.id)}" title="Remove custom skill" style="border:0;background:transparent;color:inherit;cursor:pointer;padding:0 0 0 3px">${icon('x', 10)}</button>` : ''}</span>`).join('')}</div>
    <div class="tiny dim mt-8">Agents call <span class="mono">skill_list</span>/<span class="mono">skill_read</span>/<span class="mono">skill_apply</span> and <span class="mono">skill_validate</span> before submitting candidates/findings. Recommended packs are injected into each scan brief from goal tags, endpoints, tech profile and leads. Imported packs keep source attribution in each manifest and <span class="mono">harness/skills/ATTRIBUTION.md</span>.</div>
    ${state.ui.skillFormOpen === false ? `<div class="flex-between wrap mt-12" style="align-items:center;gap:8px"><span class="tiny dim">Skill installer closed. Use Add skill to paste markdown or upload a zip.</span><button type="button" class="btn btn-sm" data-action="open-skill-form">${icon('plus', 13)} Add skill</button></div>` : `
    <div class="flex-between wrap" style="align-items:center;margin-top:12px">
      <div class="settings-group-title" style="margin:0">Paste SKILL.md</div>
      <button type="button" class="btn btn-ghost btn-sm" data-action="close-skill-form" title="Close skill installer" aria-label="Close skill installer">${icon('x', 13)} Close</button>
    </div>
    <label class="field" style="margin-top:8px;margin-bottom:14px"><span class="field-label">Skill markdown <em>YAML frontmatter + workflow / evidence / reject sections</em></span><textarea class="textarea mono" id="skill-md-input" rows="7" spellcheck="false" placeholder="${esc(skillPlaceholder)}">${esc(state.ui.skillMarkdownDraft || '')}</textarea></label>
    <div class="flex wrap gap-6" style="margin-top:12px">
      <button type="button" class="btn btn-primary btn-sm" data-action="install-skill-md" ${state.ui.skillInstalling ? 'disabled' : ''}>${icon('plus', 13)} ${state.ui.skillInstalling ? 'Installing.' : 'Install markdown'}</button>
      <button type="button" class="btn btn-sm" data-action="pick-skill-zip" ${state.ui.skillInstalling ? 'disabled' : ''}>${icon('download', 13)} Upload skill zip</button>
      <button type="button" class="btn btn-ghost btn-sm" data-action="refresh-skills" ${state.ui.skillInstalling ? 'disabled' : ''}>${icon('refresh', 13)} Refresh library</button>
      <input type="file" id="skill-zip-input" accept=".zip,application/zip" hidden>
    </div>
    <div class="tiny dim mt-8">Zip: one or more skill folders containing <span class="mono">SKILL.md</span> (optional <span class="mono">manifest.json</span> / <span class="mono">checks.json</span> + text references). Markdown: frontmatter <span class="mono">name</span>/<span class="mono">description</span> (optional roles/targets/tags), then markdown body; the skill becomes available immediately to <span class="mono">skill_list</span> and agents.</div>`}
  </div>`;
  const toolsCard = `<div class="card card-pad" id="set-tools">
    <div class="card-head"><div><div class="card-title">${icon('terminal', 16)} Kali tool sandbox ${infoDot('Allowlisted argv-only scanners in a separate Kali container. Start with docker compose up -d --build (requires KALI_TOKEN in .env). Without it, shell_run, tool_install, web research, http_request, browser tools and the KB still work.')}</div><div class="card-sub">Sandbox scanners.</div></div>${th ? (th.ok ? `<span class="pill v-confirmed">${icon('check', 11)} connected</span>` : `<span class="pill v-failed">${esc(th.configured ? 'unreachable' : 'not configured')}</span>`) : (toolsCfg.configured ? `<span class="pill">configured</span>` : `<span class="pill">not configured</span>`)}</div>
    <div class="flex wrap gap-6 tiny" style="margin-bottom:10px"><span class="pill">${icon('terminal', 11)} ${th ? `${(th.available || []).length} binaries` : 'not checked'}</span><span class="pill">active scanners ${th ? (th.activeTools ? 'allowed' : 'disabled') : (toolsCfg.activeToolsDefault ? 'default allowed' : 'default disabled')}</span></div>
    <details class="tool-details"><summary>${toolList.length} tool${toolList.length === 1 ? '' : 's'}</summary><div class="tool-cat">${toolList.map((t) => `<div class="tool-row"><span class="tool-name">${icon('terminal', 12)} ${esc(t.id)}</span><span class="tiny dim">${esc(t.title)}</span><span class="pill ${t.risk === 'active' ? 'v-candidate' : ''}">${esc(t.risk)}</span><span class="pill ${t.available ? 'v-confirmed' : ''}">${t.available ? 'available' : (th ? 'missing' : 'catalog')}</span></div>`).join('')}</div></details>
    ${th && !th.ok ? `<div class="tiny dim" style="margin-top:8px">${esc(th.error || '')}</div>` : ''}
  </div>`;

  const caps = config.capabilities || {};
  const shellCap = state.toolsHealth?.shell || caps.shell || {};
  const pm = shellCap.packageManagers || caps.shell?.packageManagers || [];
  const capabilityCard = `<div class="card card-pad" id="set-caps">
    <div class="card-head"><div><div class="card-title">${icon('zap', 16)} Agent capabilities ${infoDot('Always-on, in-scope tools available to agents. No API key is required for shell, installs, web research, HTTP, browser tools or the knowledge base.')}</div><div class="card-sub">Always available.</div></div><span class="pill v-confirmed">${icon('check', 11)} ready</span></div>
    <div class="about-list">
      <div class="about-row"><span>Shell</span><span>${esc(shellCap.platform || 'enabled')}</span></div>
      <div class="about-row"><span>Installer</span><span>${pm.length ? esc(pm.join(', ')) : 'system package managers'}</span></div>
      <div class="about-row"><span>Web research</span><span>Keyless search + fetch</span></div>
      <div class="about-row"><span>HTTP client</span><span>Any method · in scope</span></div>
      <div class="about-row"><span>Browser</span><span>Open · click · type · eval</span></div>
      <div class="about-row"><span>Knowledge base</span><span>${kb.available ? `${esc(kb.documents)} docs` : 'not built'}</span></div>
      <div class="about-row"><span>Kali sandbox</span><span>${th ? (th.ok ? `${(th.available || []).length} binaries` : (th.configured ? 'unreachable' : 'not configured')) : 'optional'}</span></div>
    </div>
  </div>`;

  const prompts = state.prompts;
  const promptKeys = prompts?.keys || [];
  const activeKey = promptKeys.find((k) => k.id === state.promptKey) || promptKeys[0] || null;
  const promptCard = `<div class="card card-pad" id="set-prompts">
    <div class="card-head"><div><div class="card-title">${icon('code', 16)} Prompt manager ${infoDot('Custom system prompts per role plus global operator instructions. Saved to data/prompts.json. Empty role override uses the built-in prompt; untrusted-data and scan instructions are always appended.')}</div><div class="card-sub">Role and global instructions.</div></div>${activeKey ? (activeKey.isCustom ? `<span class="pill v-candidate">custom override</span>` : `<span class="pill">built-in</span>`) : ''}</div>
    ${!activeKey ? `<div class="tiny dim">Loading prompts… ${state.loadingPrompts ? 'Please wait.' : 'Click Refresh below if this persists.'}</div>
      <div class="mt-8"><button type="button" class="btn btn-sm" data-action="refresh-prompts">${icon('refresh', 13)} Refresh prompts</button></div>` : `
    <div class="flex wrap gap-6" style="margin-bottom:10px">${promptKeys.map((k) => `<button type="button" class="btn btn-sm ${k.id === activeKey.id ? 'btn-primary' : ''}" data-action="select-prompt" data-key="${esc(k.id)}">${esc(k.name)}${k.isCustom ? ' •' : ''}</button>`).join('')}</div>
    <div class="tiny dim" style="margin-bottom:8px">${esc(activeKey.description || '')}</div>
    <label class="field"><span class="field-label">${activeKey.id === 'global' ? 'Global operator instructions' : `Custom ${esc(activeKey.name)} system prompt`} <em>${activeKey.id === 'global' ? 'appended to every agent prompt' : 'leave empty to use the built-in prompt shown below'}</em></span>
      <textarea class="textarea mono" id="prompt-editor" rows="10" spellcheck="false" placeholder="${esc(activeKey.id === 'global' ? 'e.g. Focus on the /api/v2 checkout flow; test account is a free-tier user; never touch billing endpoints.' : 'Leave empty to use the built-in prompt. Or paste a full replacement system prompt ({{target}} and {{role}} placeholders supported).')}">${esc(state.promptDrafts && state.promptDrafts[activeKey.id] !== undefined ? state.promptDrafts[activeKey.id] : (activeKey.custom || ''))}</textarea></label>
    <div class="flex-between wrap mt-12"><span class="tiny dim">${activeKey.isCustom ? 'Custom override active. The untrusted-data rule, global instructions and per-scan instructions are always appended.' : 'Using the built-in prompt.'}</span><div class="flex gap-6"><button type="button" class="btn btn-ghost btn-sm" data-action="reset-prompt" data-key="${esc(activeKey.id)}" ${state.promptSaving ? 'disabled' : ''}>${icon('refresh', 13)} Reset to built-in</button><button type="button" class="btn btn-primary btn-sm" data-action="save-prompt" data-key="${esc(activeKey.id)}" ${state.promptSaving ? 'disabled' : ''}>${icon('check', 13)} ${state.promptSaving ? 'Saving…' : 'Save prompt'}</button></div></div>
    <details style="margin-top:12px"><summary class="tiny dim" style="cursor:pointer">View built-in prompt</summary><pre class="prompt-pre">${esc(activeKey.default || '(no built-in default — appended to every prompt)')}</pre></details>
    `}
  </div>`;

  const aboutCard = `<div class="card card-pad" id="set-about">
      <div class="card-head"><div><div class="card-title">${icon('info', 16)} About this harness ${infoDot('WebAegis is for authorized security testing only. Stay in scope, respect rate limits, prefer reversible proofs, verify every finding manually, and handle secrets privately.')}</div></div></div>
      <div class="about-list">
        <div class="about-row"><span>Version</span><span>${esc(config.version || '1.4.0')}</span></div>
        <div class="about-row"><span>Workflow</span><span>Coordinator → Agents → Judge</span></div>
        <div class="about-row"><span>Browser</span><span>${config.browser?.available ? esc(config.browser.engine) + ' · Playwright' : 'static fallback'}</span></div>
        <div class="about-row"><span>Proof gate</span><span>PoC · probes · HTTP · observed</span></div>
        <div class="about-row"><span>Demo</span><span class="mono">/demo/ · analyst / analyst123</span></div>
      </div>
      <details class="about-details"><summary>Data &amp; proof handling</summary>
        <ul class="rule-list">
          <li>API keys stay in this browser's localStorage and are sent only to the configured endpoint.</li>
          <li>Login credentials are held in memory and scrubbed before persistence or export.</li>
          <li>Valid findings need a PoC or direct observation; static hypotheses stay candidates.</li>
          <li>Tools are scope-pinned; shell and Kali actions are audited. Tool output is untrusted data.</li>
        </ul>
      </details>
      <div class="wz-callout" style="margin-top:12px">${icon('shield', 15)}<span>Authorized testing only. Verify findings manually before submission.</span></div>
    </div>`;

  const pluginData = state.pluginInfo && typeof state.pluginInfo === 'object' ? state.pluginInfo : { plugins: [], toolNames: [], errors: [], dirs: [] };
  const pluginList = Array.isArray(pluginData.plugins) ? pluginData.plugins : [];
  const pluginDocsData = state.pluginDocs && typeof state.pluginDocs === 'object' ? state.pluginDocs : { markdown: 'Loading plugin SDK documentation...', example: '', template: '' };
  const pluginRow = (p) => `<div class="config-audit-row" style="align-items:flex-start">
    <div style="flex:1;min-width:0">
      <div class="tiny"><b>${esc(p.name || p.id)}</b> <span class="pill">${esc(p.id)}</span> <span class="pill">v${esc(p.version || '0.1.0')}</span></div>
      <div class="tiny dim" style="margin-top:4px">${esc(p.description || '')}</div>
      <div class="tiny dim" style="margin-top:4px">roles: ${esc((p.roles || []).join(', '))}</div>
      <div class="flex wrap gap-6" style="margin-top:6px">${(p.tools || []).map((t) => `<span class="pill v-confirmed" title="${esc(t.description || '')}">${esc(t.name)}</span>`).join('')}</div>
    </div>
    ${p.id === 'example-jwt-inspect' ? '<span class="pill">bundled example</span>' : `<button type="button" class="btn btn-sm" data-action="delete-plugin" data-id="${esc(p.id)}">Remove</button>`}
  </div>`;
  const pluginsCard = `<div class="card card-pad" id="set-plugins">
    <div class="card-head"><div><div class="card-title">${icon('code', 16)} Custom tool plugins ${infoDot('Upload a trusted JavaScript plugin (.js/.mjs) or zip package. Uploaded tools are added to agent schemas/allowed roles immediately after validation and can be removed or reloaded. Only install plugins you trust: they run in-process.')}</div><div class="card-sub">${pluginList.length} plugin(s) &middot; ${(pluginData.toolNames || []).length} custom tool(s)</div></div><span class="pill ${pluginData.errors?.length ? 'v-failed' : 'v-confirmed'}">${pluginData.errors?.length ? `${pluginData.errors.length} load error(s)` : 'ready'}</span></div>
    <div class="flex wrap gap-8" style="align-items:center;margin-bottom:10px">
      <button type="button" class="btn btn-sm btn-primary" data-action="pick-plugin-file" ${state.pluginUploading ? 'disabled' : ''}>${icon('plus', 13)} ${state.pluginUploading ? 'Uploading...' : 'Upload plugin (.js / .mjs / .zip)'}</button>
      <button type="button" class="btn btn-sm" data-action="reload-plugins">${icon('refresh', 13)} Reload plugins</button>
      <label class="tiny flex gap-6" style="align-items:center;margin-left:4px"><input type="checkbox" id="plugin-overwrite"> overwrite existing</label>
      <input type="file" id="plugin-file-input" accept=".js,.mjs,.zip,application/zip" hidden>
    </div>
    <div class="wz-callout">${icon('shield', 15)}<span>Only upload plugins you trust. Plugin code runs inside the harness; use <span class="mono">ctx.httpRequest</span>, <span class="mono">ctx.runTool</span> and <span class="mono">ctx.browserSession</span> so scope/budget/audit controls remain active.</span></div>
    <div class="config-audit" style="margin-top:10px">${pluginList.length ? pluginList.map(pluginRow).join('') : '<div class="tiny dim">No plugins loaded. Upload one above or add a folder under plugins/.</div>'}</div>
    ${(pluginData.errors || []).length ? `<div class="config-section"><div class="config-label">Load errors</div>${pluginData.errors.map((e) => `<div class="tiny muted">${esc(e.file)} - ${esc(e.error)}</div>`).join('')}</div>` : ''}
    <div class="tiny dim" style="margin-top:8px">Plugin directories: ${esc((pluginData.dirs || []).join(', ') || 'plugins/')}. Custom tools are callable by agents like built-in tools after reload.</div>
  </div>
  <div class="card card-pad" id="set-plugin-docs">
    <div class="card-head"><div><div class="card-title">${icon('fileText', 16)} Plugin SDK documentation</div><div class="card-sub">How to create, package, upload and safely use custom tools.</div></div></div>
    <details open><summary style="cursor:pointer;font-weight:600;margin-bottom:8px">How to create a plugin</summary><div class="cw-markdown">${renderMarkdown(pluginDocsData.markdown || '')}</div></details>
    <details style="margin-top:10px"><summary style="cursor:pointer;font-weight:600">Starter template</summary><div class="doc-code-wrap"><button type="button" class="btn btn-sm doc-copy-btn" data-action="copy-doc-code" data-target="plugin-template-code" title="Copy code" aria-label="Copy starter template code">${icon('copy', 13)} <span>Copy</span></button><pre class="prompt-pre" id="plugin-template-pre"><code id="plugin-template-code">${esc(pluginDocsData.template || '')}</code></pre></div></details>
    <details style="margin-top:10px"><summary style="cursor:pointer;font-weight:600">Bundled example plugin source</summary><div class="doc-code-wrap"><button type="button" class="btn btn-sm doc-copy-btn" data-action="copy-doc-code" data-target="plugin-example-code" title="Copy code" aria-label="Copy example plugin code">${icon('copy', 13)} <span>Copy</span></button><pre class="prompt-pre" id="plugin-example-pre"><code id="plugin-example-code">${esc(pluginDocsData.example || '')}</code></pre></div></details>
  </div>`;

  const settingsTabs = [
    { id: 'connections', label: 'Connections', ic: 'cpu', html: connectionsCard },
    { id: 'defaults', label: 'Defaults', ic: 'layers', html: `${defaultsCard}${preferencesCard}` },
    { id: 'prompts', label: 'Prompts', ic: 'code', html: promptCard },
    { id: 'knowledge', label: 'Knowledge', ic: 'brain', html: `${kbCard}${skillsCard}` },
    { id: 'lessons', label: 'Lessons', ic: 'brain', html: lessonsCard },
    { id: 'tools', label: 'Tools', ic: 'terminal', html: `${capabilityCard}${toolsCard}` },
    { id: 'plugins', label: 'Plugins', ic: 'code', html: `${pluginsCard}` },
    { id: 'about', label: 'About', ic: 'info', html: aboutCard },
  ];
  const activeSettingsTab = settingsTabs.some((t) => t.id === state.settingsTab) ? state.settingsTab : 'connections';
  const tabsHtml = `<div class="tabs settings-tabs" role="tablist">${settingsTabs.map((t) => `<button type="button" class="tab ${t.id === activeSettingsTab ? 'active' : ''}" data-action="settings-tab" data-tab="${t.id}" role="tab" aria-selected="${t.id === activeSettingsTab}">${icon(t.ic, 14)} ${esc(t.label)}</button>`).join('')}</div>`;
  const activePanel = settingsTabs.find((t) => t.id === activeSettingsTab)?.html || connectionsCard;

  return `<div class="page-head">
    <div><div class="eyebrow">Configuration</div><h1 class="page-title">Settings</h1><p class="page-sub">Connections, defaults, prompts, knowledge and tools.</p></div>
  </div>
  ${tabsHtml}
  <div class="settings-tab-panel">${activePanel}</div>`;
}

export { sevRank, severityBadge };
