import { icon } from './icons.js';
import { state, esc, SEV_ORDER, SEV_COLORS, CAT_LABELS, ROLE_ICONS, sevRank, truncMid, validationStateOf, priorityForFinding, fmtTokens } from './core.js';
import { renderMarkdown, renderMarkdownText } from './markdown.js';

export function infoDot(text, label = 'Details') {
  if (!text) return '';
  return `<button type="button" class="info-dot" data-action="info-toggle" data-info="${esc(text)}" aria-label="${esc(label)}" title="${esc(label)}">!</button>`;
}

export function severityBadge(sev) {
  return `<span class="sev-badge ${esc(sev)}">${esc(sev)}</span>`;
}
export function priorityBadge(f) {
  const p = priorityForFinding(f);
  return `<span class="prio-badge ${p.toLowerCase()}" title="Priority ${p}">${p}</span>`;
}
export function catBadge(cat) {
  return `<span class="cat-badge">${esc(CAT_LABELS[cat] || cat)}</span>`;
}
export function modePill(mode) {
  const label = { offline: 'Offline', solo: 'Solo AI', swarm: 'Agent swarm' }[mode] || mode || 'offline';
  return `<span class="mode-pill ${esc(mode || 'offline')}">${esc(label)}</span>`;
}
export function statusPill(status) {
  const label = { queued: 'Queued', running: 'Running', complete: 'Complete', error: 'Error', cancelled: 'Cancelled' }[status] || status;
  return `<span class="status-pill ${esc(status)}"><span class="sd"></span>${esc(label)}</span>`;
}
export function sourceBadge(f) {
  if (f.llm || String(f.source || '').startsWith('agent:')) {
    return `<span class="pill ai-pill">${icon('sparkles', 10)} AI reviewed</span>`;
  }
  if (f.source === 'crawler') return '<span class="pill">browser observed</span>';
  return '<span class="pill">static</span>';
}

export function findingIconName(f) {
  return { secrets: 'key', xss: 'code', auth: 'shield', config: 'settings', 'supply-chain': 'layers', api: 'server', 'access-control': 'lock', logic: 'brain' }[f.category] || 'target';
}

export function findingCard(f, scanId) {
  const sev = f.severity || 'info';
  const loc = [f.evidence?.file || f.evidence?.endpoint || '', f.evidence?.line ? `:${f.evidence.line}` : ''].join('');
  const tags = (f.tags || []).filter((t) => t.startsWith('escalation:') || t.startsWith('chain:') || t === 'ai-reviewed' || t === 'judge-rejected' || t === 'poc-verified').slice(0, 3);
  const statusLabel = { confirmed: 'Confirmed', false_positive: 'False positive', fixed: 'Fixed' }[f.status] || '';
  const vstate = validationStateOf(f);
  const validationPill = vstate === 'confirmed'
    ? `<span class="pill v-confirmed">${icon('check', 10)} verified</span>`
    : vstate === 'observed'
      ? `<span class="pill v-observed">${icon('eye', 10)} observed</span>`
      : vstate === 'failed'
        ? `<span class="pill v-failed">${icon('x', 10)} not reproduced</span>`
        : `<span class="pill v-candidate">${icon('clock', 10)} candidate · needs PoC</span>`;
  return `<div class="finding-card ${esc(sev)} ${f.status && f.status !== 'open' ? 'status-' + esc(f.status) : ''}" data-action="open-finding" data-scan-id="${esc(scanId || '')}" data-finding-id="${esc(f.id)}" role="button" tabindex="0">
    <div class="finding-icon">${icon(findingIconName(f), 17)}</div>
    <div class="finding-main">
      <div class="finding-title">${esc(f.title)}</div>
      <div class="finding-meta">
        ${severityBadge(sev)}
        ${catBadge(f.category)}
        ${validationPill}
        ${f.confidence ? `<span class="pill">${esc(f.confidence)} confidence</span>` : ''}
        ${f.cwe ? `<span class="tiny dim">${esc(f.cwe)}</span>` : ''}
        ${loc ? `<span class="sep"></span><span class="finding-loc" title="${esc(loc)}">${esc(truncMid(loc, 64))}</span>` : ''}
        ${statusLabel ? `<span class="status-note">${esc(statusLabel)}</span>` : ''}
      </div>
      ${tags.length || f.llm ? `<div class="finding-tags">${tags.map((t) => `<span class="tag hot">${esc(t)}</span>`).join('')}${f.llm ? `<span class="tag">${esc(f.llm.agentName || 'AI')}</span>` : ''}</div>` : ''}
    </div>
    <div class="finding-side">
      ${priorityBadge(f)}
      <button type="button" class="btn btn-sm btn-ghost retest-btn" data-action="retest-finding" data-scan-id="${esc(scanId || '')}" data-finding-id="${esc(f.id)}" title="Retest this vulnerability with agents">${icon('refresh', 12)} Retest</button>
    </div>
  </div>`;
}

export function filterFindings(list, filters = {}) {
  const q = String(filters.query || '').trim().toLowerCase();
  return (list || []).filter((f) => {
    if (filters.severity && filters.severity !== 'all' && f.severity !== filters.severity) return false;
    if (filters.category && filters.category !== 'all' && f.category !== filters.category) return false;
    if (!q) return true;
    const hay = `${f.title} ${f.category} ${f.type || ''} ${f.cwe || ''} ${f.evidence?.file || ''} ${f.evidence?.endpoint || ''} ${(f.tags || []).join(' ')}`.toLowerCase();
    return hay.includes(q);
  });
}

export function sevCounts(list) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0, all: (list || []).length };
  for (const f of list || []) c[f.severity] = (c[f.severity] || 0) + 1;
  return c;
}

export function severityChips(list, activeSev, action) {
  const c = sevCounts(list);
  const items = [['all', 'All'], ...SEV_ORDER.map((s) => [s, s[0].toUpperCase() + s.slice(1)])];
  return `<div class="filter-row">${items.map(([key, label]) => `<button type="button" class="chip-filter ${activeSev === key ? 'active' : ''}" data-action="${action}" data-sev="${key}">${key !== 'all' ? `<span class="cd" style="background:${SEV_COLORS[key]}"></span>` : ''}${esc(label)}<span class="cnt">${c[key] || 0}</span></button>`).join('')}</div>`;
}

export function renderSynthesisCard(synthesis, compact = false) {
  if (!synthesis) return '';
  const s = synthesis;
  return `<div class="card synthesis-card">
    <div class="synthesis-head"><span class="badge-ai">${s.generatedBy === 'llm' ? 'AI synthesis' : 'Deterministic synthesis'}</span><span class="synthesis-title">Executive summary</span></div>
    <div class="synthesis-text">${renderMarkdown(s.executiveSummary || '')}</div>
    ${Array.isArray(s.chains) && s.chains.length ? `<div class="chain-list">${s.chains.map((c) => `<div class="chain-item">${icon('zap', 14)}<div><b>${esc(c.title)}</b>${c.priority ? ` <span class="pill">${esc(c.priority)}</span>` : ''}<br>${renderMarkdownText(c.impact || '')}</div></div>`).join('')}</div>` : ''}
    ${Array.isArray(s.priorities) && s.priorities.length ? `<div class="divider"></div><div class="tiny dim" style="font-weight:700;letter-spacing:.1em;text-transform:uppercase">Verify first</div><ol class="prio-list">${s.priorities.slice(0, compact ? 4 : 8).map((p, i) => `<li><span class="prio-num">${i + 1}</span><span>${renderMarkdownText(p)}</span></li>`).join('')}</ol>` : ''}
  </div>`;
}

export function renderStepper(scan) {
  const stages = [['recon', 'Recon'], ['analyze', 'Analyze + Agents'], ['swarm', 'Swarm'], ['report', 'Report']];
  const order = ['recon', 'analyze', 'swarm', 'report'];
  const curIdx = scan.status === 'complete' ? 4 : order.indexOf(scan.stage);
  const html = stages.map(([key, label], i) => {
    let cls = '';
    if (scan.status === 'complete') cls = 'done';
    else if (i < curIdx) cls = 'done';
    else if (i === curIdx && curIdx >= 0) cls = 'active';
    const dot = cls === 'done' ? icon('check', 13) : cls === 'active' && scan.status === 'running' ? '<span class="spinner" style="width:12px;height:12px"></span>' : `${i + 1}`;
    return `<div class="step ${cls}"><span class="step-dot">${dot}</span><span class="step-label">${esc(label)}</span></div>`;
  }).join('');
  const progress = Math.max(0, Math.min(100, Number(scan.progress) || 0));
  let metaLeft;
  if (scan.status === 'running' || scan.status === 'queued') metaLeft = `Stage: ${esc(scan.stage || 'recon')}`;
  else if (scan.status === 'error') metaLeft = `Error: ${esc(scan.error || 'unknown')}`;
  else if (scan.status === 'cancelled') metaLeft = 'Cancelled';
  else metaLeft = 'Final report ready';
  return `<div class="card stepper-card">
    <div class="stepper">${html}</div>
    <div class="progress-track"><div class="progress-fill" style="width:${progress}%"></div></div>
    <div class="progress-meta"><span>${metaLeft}</span><span>${progress}%</span></div>
  </div>`;
}

export function agentCardHtml(a, wide = false) {
  const color = a.color || '#8b5cf6';
  const statusText = { running: 'running', done: 'complete', error: 'error', cancelled: 'cancelled', idle: 'idle' }[a.status] || a.status || '';
  const statusIcon = a.status === 'running'
    ? `<span class="agent-pulse" style="color:${esc(color)}"></span>`
    : a.status === 'done'
      ? `<span style="color:#10b981">${icon('check', 14)}</span>`
      : a.status === 'error'
        ? `<span style="color:#e11d48">${icon('alert', 14)}</span>`
        : `<span class="dim">${icon('clock', 14)}</span>`;
  const activity = (a.activity || []).slice(-14).map((ev) => {
    let text = '';
    if (ev.type === 'tool') text = `${ev.name || 'tool'}(${ev.args || ''})${ev.preview ? ' → ' + String(ev.preview).slice(0, 160) : ''}`;
    else if (ev.type === 'final') text = String(ev.text || '').slice(0, 280);
    else text = String(ev.text || '');
    if (!text) return '';
    const an = ev.type === 'tool' ? `<span class="an">${esc(ev.name || 'tool')}</span>` : '';
    return `<div class="activity-item ${esc(ev.type || '')}">${an}<span>${ev.type === 'final' ? renderMarkdownText(text) : esc(text)}</span></div>`;
  }).join('');
  return `<div class="agent-card ${a.status === 'running' ? 'running' : ''} ${wide ? 'wide' : ''}" style="--ac:${esc(color)}">
    <div class="agent-head">
      <span class="agent-avatar">${icon(ROLE_ICONS[a.id] || 'sparkles', 18)}</span>
      <div><div class="agent-name">${esc(a.name)}</div><div class="agent-title">${esc(a.title || 'Specialist agent')}</div></div>
      <div class="agent-status" title="${esc(statusText)}">${statusIcon}</div>
    </div>
    <div class="agent-metrics">
      <span class="metric">${icon('cpu', 11)} ${a.mode === 'heuristic' ? 'heuristic' : esc(a.model || a.mode || 'llm')}</span>
      ${a.mode !== 'heuristic' ? `<span class="metric">${icon('refresh', 11)} ${esc(a.wire || 'api')}</span>` : ''}
      ${a.steps ? `<span class="metric">${icon('layers', 11)} ${a.steps} step${a.steps === 1 ? '' : 's'}</span>` : ''}
      ${a.tokens ? `<span class="metric">${icon('activity', 11)} ${fmtTokens(a.tokens)} tok</span>` : ''}
    </div>
    ${a.summary ? `<div class="agent-summary">${renderMarkdown(a.summary)}</div>` : a.status === 'running' ? '<div class="agent-summary dim">Working…</div>' : ''}
    ${activity ? `<div class="agent-activity">${activity}</div>` : ''}
  </div>`;
}

export function renderBlackboard(scan) {
  const entries = scan.blackboard || [];
  if (!entries.length) return '<div class="empty" style="padding:26px 10px"><div class="empty-text">No blackboard notes yet. Agents post insights, leads and chains here as they work.</div></div>';
  return entries.map((e) => `<div class="bb-item" style="--bbc:${esc(e.color || '#8b5cf6')}">
    <div class="bb-head"><span class="bb-agent">${esc(e.agentName || e.agentId)}</span><span class="bb-kind ${esc(e.kind || '')}">${esc(e.kind || 'note')}</span>${e.severity ? severityBadge(e.severity) : ''}<span class="bb-time">${esc(fmtClock(e.createdAt))}</span></div>
    <div class="bb-text">${renderMarkdownText(e.text)}</div>
  </div>`).join('');
}

function fmtClock(iso) {
  try { return new Date(iso || Date.now()).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' }); } catch { return ''; }
}

export function providerPanelHtml(scope, provider, testResult, testing) {
  const presets = state.config?.providers || [];
  const activePreset = presets.find((p) => p.id === provider.presetId);
  const bp = scope === 'settings' || scope === 'llmp' ? '' : 'provider.';
  const modelsState = state.ui.models && state.ui.models.scope === scope ? state.ui.models : null;
  const listId = `provider-models-${scope}`;
  const labelField = scope === 'llmp' ? `<label class="field"><span class="field-label">Connection name <em>optional</em></span><input class="input" type="text" spellcheck="false" placeholder="e.g. YIMI Route, Ollama, Production gateway" data-scope="${esc(scope)}" data-bind="${bp}label" value="${esc(provider.label || '')}"></label>` : '';
  const result = testResult
    ? `<div class="test-result ${testing ? 'loading' : testResult.ok ? 'ok' : 'err'}">${testing ? '<span class="spinner"></span><span>Testing connection…</span>' : `${icon(testResult.ok ? 'check' : 'alert', 14)}<span>${testResult.ok ? `Connected to <b>${esc(testResult.model)}</b> via ${esc(testResult.wire)} in ${esc(testResult.latencyMs)}ms${testResult.endpoint ? ` · ${esc(testResult.endpoint)}` : ''}${testResult.sample ? ` — response: ${esc(String(testResult.sample).slice(0, 120))}` : ''}` : esc(testResult.error || 'Connection failed')}</span>`}</div>`
    : '';
  return `<div class="provider-panel">
    <div class="provider-head">
      <div class="provider-title">${icon('cpu', 15)} Endpoint <span class="tiny dim" style="font-weight:500">— OpenAI-compatible or Anthropic-compatible</span></div>
      <div class="preset-row">${presets.filter((p) => p.id !== 'custom').map((p) => `<button type="button" class="preset-chip ${provider.presetId === p.id ? 'active' : ''}" data-action="set-preset" data-preset="${esc(p.id)}" data-scope="${esc(scope)}">${esc(p.label)}</button>`).join('')}<button type="button" class="preset-chip ${provider.presetId === 'custom' ? 'active' : ''}" data-action="set-preset" data-preset="custom" data-scope="${esc(scope)}">Custom</button></div>
    </div>
    ${labelField ? `<div class="form-row">${labelField}<label class="field"><span class="field-label">Wire schema</span><select class="select" data-scope="${esc(scope)}" data-bind="${bp}wire"><option value="openai" ${provider.wire === 'openai' ? 'selected' : ''}>OpenAI-compatible — /chat/completions</option><option value="anthropic" ${provider.wire === 'anthropic' ? 'selected' : ''}>Anthropic-compatible — /v1/messages</option></select></label></div>` : ''}
    <div class="form-row">
      <label class="field"><span class="field-label">Base URL <em>host-local ports supported</em></span><input class="input" type="url" spellcheck="false" placeholder="http://127.0.0.1:8001/v1" data-scope="${esc(scope)}" data-bind="${bp}baseUrl" value="${esc(provider.baseUrl)}"></label>
      <label class="field"><span class="field-label">API key <em>browser-local only</em></span><input class="input" type="password" autocomplete="new-password" spellcheck="false" placeholder="sk-… / sk-ant-… / empty for local no-auth servers" data-scope="${esc(scope)}" data-bind="${bp}apiKey" value="${esc(provider.apiKey)}"></label>
    </div>
    <div class="form-row">
      <label class="field"><span class="field-label">Model <em>load from provider or type</em></span><input class="input" type="text" spellcheck="false" list="${esc(listId)}" placeholder="e.g. gpt-4o-mini or pick from loaded models" data-scope="${esc(scope)}" data-bind="${bp}model" value="${esc(provider.model)}"><datalist id="${esc(listId)}">${(modelsState?.list || []).map((m) => `<option value="${esc(m)}"></option>`).join('')}</datalist></label>
      ${scope !== 'llmp' ? `<label class="field"><span class="field-label">Wire schema</span><select class="select" data-scope="${esc(scope)}" data-bind="${bp}wire"><option value="openai" ${provider.wire === 'openai' ? 'selected' : ''}>OpenAI-compatible — /chat/completions</option><option value="anthropic" ${provider.wire === 'anthropic' ? 'selected' : ''}>Anthropic-compatible — /v1/messages</option></select></label>` : ''}
    </div>
    <div class="flex wrap gap-6" style="margin-bottom:8px">
      <button type="button" class="btn btn-sm btn-ghost" data-action="fetch-models" data-scope="${esc(scope)}" ${state.ui.modelsLoading === scope ? 'disabled' : ''}>${icon('list', 13)} ${state.ui.modelsLoading === scope ? 'Loading models…' : 'Load models'}</button>
      <span class="tiny dim">${modelsState ? (modelsState.error ? esc(String(modelsState.error).slice(0, 220)) : `${modelsState.list.length} model(s) from ${esc(modelsState.endpoint || 'provider')}`) : 'Load the model list using the Base URL and API key above.'}</span>
    </div>
    <label class="field"><span class="field-label">Extra headers <em>optional — JSON object or Key: Value lines</em></span><textarea class="textarea" rows="2" spellcheck="false" placeholder='{"X-Title": "WebAegis"} or HTTP-Referer: https://…' data-scope="${esc(scope)}" data-bind="${bp}headersText">${esc(provider.headersText || '')}</textarea></label>
    <div class="flex-between wrap">
      <span class="tiny dim">${icon('lockSmall', 12)} Keys stay in this browser's localStorage and are sent only to the configured endpoint (never stored by the server).</span>
      <button type="button" class="btn btn-sm" data-action="test-provider" data-scope="${esc(scope)}" ${testing ? 'disabled' : ''}>${testing ? '<span class="spinner"></span>' : icon('zap', 13)} Test connection</button>
    </div>
    ${activePreset?.hint ? `<div class="tiny dim" style="margin-top:8px">${icon('info', 12)} ${esc(activePreset.hint)}</div>` : ''}
    ${result}
  </div>`;
}

export { sevRank };
