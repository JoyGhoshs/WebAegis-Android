import { icon } from './icons.js';
import {
  state, api, esc, toast, saveSettingsToDisk, shortTarget, defaultProvider, LS_KEY, LLM_KEY, LLM_ROLES,
  DEFAULT_DEFAULTS, parseHeaders, allScanFindings, newLlmProfile, loadLlmState, saveLlmState, llmProfileById,
} from './core.js';
import { renderOverviewView, renderNewScanView, initNewScan, buildScanPayload, validateWizardStep } from './views-home.js';
import { renderScanView, renderScanFindingListOnly, loadReportPreview } from './views-scan.js';
import { renderFindingsView, renderFindingsListOnly, renderSwarmView, renderSettingsView, renderWorkspaceChatView } from './views-pages.js';
import { renderDrawer, buildFindingMarkdown } from './drawer.js';

const appRoot = document.getElementById('app');
const drawerRoot = document.getElementById('drawer-root');
let infoPop = null;
let infoAnchor = null;

function closeInfoPop() {
  if (infoPop) infoPop.hidden = true;
  infoAnchor = null;
}

function showInfoPop(btn) {
  if (!btn) return;
  if (infoAnchor === btn && infoPop && !infoPop.hidden) { closeInfoPop(); return; }
  const text = btn.dataset.info || '';
  if (!text) return;
  if (!infoPop) {
    infoPop = document.createElement('div');
    infoPop.className = 'info-pop';
    infoPop.setAttribute('role', 'tooltip');
    document.body.appendChild(infoPop);
  }
  infoPop.textContent = text;
  infoPop.hidden = false;
  infoAnchor = btn;
  const r = btn.getBoundingClientRect();
  const pr = infoPop.getBoundingClientRect();
  const left = Math.min(window.innerWidth - pr.width - 12, Math.max(12, r.left + r.width / 2 - pr.width / 2));
  let top = r.bottom + 8;
  if (top + pr.height > window.innerHeight - 12) top = Math.max(12, r.top - pr.height - 8);
  infoPop.style.left = `${left}px`;
  infoPop.style.top = `${top}px`;
}

/* ==========================================================================
   Shell
   ========================================================================== */
function engineReadiness() {
  const browserOk = Boolean(state.config?.browser?.available);
  const kbOk = Boolean(state.config?.kb?.available);
  const profiles = state.llmProfiles || [];
  const llmOk = profiles.some((p) => state.llmStatus?.[p.id]?.state === 'connected');
  const missing = [];
  if (!browserOk) missing.push('Browser');
  if (!llmOk) missing.push('LLM');
  if (!kbOk) missing.push('KB');
  return { ok: missing.length === 0, missing };
}

function renderSidebar() {
  const r = state.route;
  const active = r.name === 'scan' ? 'overview' : r.name;
  const items = [
    { name: 'overview', label: 'Overview', ic: 'grid' },
    { name: 'new', label: 'New Assessment', ic: 'plus' },
    { name: 'findings', label: 'Findings', ic: 'list' },
    { name: 'swarm', label: 'Agent Swarm', ic: 'swarm' },
    { name: 'chat', label: 'Workspace Chat', ic: 'sparkles' },
  ];
  const totalFindings = state.scans.reduce((a, s) => a + (s.stats?.findings || 0), 0);
  const navHtml = items.map((it) => `<a class="nav-item ${active === it.name ? 'active' : ''}" href="#/${it.name}" title="${esc(it.label)}">${icon(it.ic, 18, 'nav-icon')}<span class="nav-text">${esc(it.label)}</span>${it.name === 'findings' && totalFindings ? `<span class="nav-badge">${totalFindings}</span>` : ''}</a>`).join('');
  const recent = state.scans.slice(0, 5).map((s) => {
    const activeCls = r.name === 'scan' && r.id === s.id ? 'active' : '';
    return `<div class="recent-row"><a class="recent-item ${activeCls}" href="#/scan/${encodeURIComponent(s.id)}" title="${esc(s.target || '')}"><span class="recent-dot ${esc(s.status)}"></span><span class="recent-name">${esc(shortTarget(s))}</span><span class="recent-count">${s.stats?.findings || 0}</span></a><button type="button" class="recent-del" data-action="delete-assessment" data-id="${esc(s.id)}" title="Delete assessment" aria-label="Delete assessment">${icon('trash', 12)}</button></div>`;
  }).join('');
  return `<aside class="sidebar">
    <a href="#/overview" class="brand" aria-label="WebAegis home">
      <span class="brand-mark">
        <svg viewBox="0 0 32 32" width="24" height="24" fill="none" aria-hidden="true">
          <path d="M16 3l10 4v8c0 6-4.2 10.3-10 13-5.8-2.7-10-7-10-13V7l10-4z" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/>
          <path d="M11.4 16.4l3.2 3.2 6.2-6.6" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </span>
      <span class="brand-text"><span class="brand-name">WebAegis</span><span class="brand-sub">Security harness</span></span>
    </a>
    <nav class="nav-group" aria-label="Primary">
      <div class="nav-label">Workspace</div>
      ${navHtml}
    </nav>
    ${state.scans.length ? `<div class="nav-group"><div class="nav-label">Recent assessments</div><div class="sidebar-recent">${recent}</div></div>` : ''}
    <div class="sidebar-footer">
      <a class="nav-item ${active === 'settings' ? 'active' : ''}" href="#/settings" title="Settings">${icon('settings', 18, 'nav-icon')}<span class="nav-text">Settings</span></a>
      ${state.config?.uiAuth?.required ? `<a class="nav-item" href="/logout" title="Sign out">${icon('logout', 18, 'nav-icon')}<span class="nav-text">Sign out</span></a>` : ''}
    </div>
  </aside>`;
}

function activeLlmProfile() {
  const profiles = state.llmProfiles || [];
  const connected = profiles.filter((p) => state.llmStatus?.[p.id]?.state === 'connected');
  return llmProfileById(state.llmActiveId) || connected[0] || profiles[0] || null;
}

function llmChipHtml() {
  const profiles = state.llmProfiles || [];
  const active = activeLlmProfile();
  if (!active) return `<a class="status-chip warn" href="#/settings" title="LLM connections">${icon('cpu', 13)} No LLM configured</a>`;
  const st = state.llmStatus?.[active.id] || { state: 'idle' };
  const cls = st.state === 'connected' ? '' : st.state === 'error' ? 'warn' : '';
  const name = active.label || active.model || 'LLM';
  const label = st.state === 'connected' ? `${active.model || name} connected` : st.state === 'testing' ? `${name} · testing` : st.state === 'error' ? `${name} · needs key/check` : `${active.model || name} · not tested`;
  return `<a class="status-chip ${cls}" href="#/settings" title="${esc(active.baseUrl || 'LLM connection')}">${icon('cpu', 13)} ${esc(label)}${profiles.length > 1 ? ` · +${profiles.length - 1}` : ''}</a>`;
}

function renderTopbar() {
  const r = state.route;
  let title = 'Overview';
  if (r.name === 'new') title = 'New Assessment';
  else if (r.name === 'findings') title = 'Findings';
  else if (r.name === 'swarm') title = 'Agent Swarm';
  else if (r.name === 'chat') title = 'Workspace Chat';
  else if (r.name === 'settings') title = 'Settings';
  else if (r.name === 'scan') title = state.scan ? shortTarget(state.scan) : 'Assessment';
  const eng = engineReadiness();
  return `<header class="topbar">
    <div class="topbar-left"><span class="topbar-title">${esc(title)}</span></div>
    <div class="topbar-right">
      ${eng.ok ? `<a class="status-chip" href="#/settings" title="Browser, LLM and knowledge base are ready">${icon('shield', 13)} Engine ready</a>` : `<a class="status-chip warn" href="#/settings" title="${esc(`Missing: ${eng.missing.join(', ')}`)}">${icon('alert', 13)} Setup needed</a>`}
      ${llmChipHtml()}
      <a class="btn btn-primary btn-sm" href="#/new">${icon('plus', 14)} New Assessment</a>
    </div>
    <div class="top-progress ${(state.ui.bgPending || 0) > 0 ? 'active' : ''}" aria-hidden="true"></div>
  </header>`;
}

function currentPageHtml() {
  const r = state.route;
  if (r.name === 'scan') return renderScanView();
  if (r.name === 'new') return renderNewScanView();
  if (r.name === 'findings') return renderFindingsView();
  if (r.name === 'swarm') return renderSwarmView();
  if (r.name === 'chat') return renderWorkspaceChatView();
  if (r.name === 'settings') return renderSettingsView();
  return renderOverviewView();
}

function bgBegin() {
  state.ui.bgPending = (state.ui.bgPending || 0) + 1;
  const el = document.querySelector('.top-progress');
  if (el) el.classList.add('active');
}

function bgEnd() {
  state.ui.bgPending = Math.max(0, (state.ui.bgPending || 0) - 1);
  if ((state.ui.bgPending || 0) === 0) {
    const el = document.querySelector('.top-progress');
    if (el) el.classList.remove('active');
  }
}

async function bgTask(fn) {
  bgBegin();
  try { return await fn(); } finally { bgEnd(); }
}

function replaceChrome() {
  const sb = appRoot.querySelector('.sidebar');
  if (sb) {
    const tmp = document.createElement('div');
    tmp.innerHTML = renderSidebar();
    if (tmp.firstElementChild) sb.replaceWith(tmp.firstElementChild);
  }
  const tb = appRoot.querySelector('.topbar');
  if (tb) {
    const tmp = document.createElement('div');
    tmp.innerHTML = renderTopbar();
    if (tmp.firstElementChild) tb.replaceWith(tmp.firstElementChild);
  }
}

function renderApp(opts = {}) {
  state.scheduled = false;
  const chrome = opts.chrome !== false;
  const wantPage = opts.page !== false;
  const restoreFocus = opts.restoreFocus !== false;
  if (!document.getElementById('page') || !appRoot.querySelector('.app-shell')) {
    appRoot.innerHTML = `<div class="app-shell">${renderSidebar()}<div class="main">${renderTopbar()}<main class="page" id="page"></main></div></div>`;
  }
  const page = document.getElementById('page');
  const chatMode = state.route.name === 'chat' || (state.route.name === 'scan' && state.scanTab === 'chat');
  if (page) page.classList.toggle('page-chat', chatMode);
  const mainEl = appRoot.querySelector('.main');
  if (mainEl) mainEl.classList.toggle('main-chat', chatMode);
  const wizardLive = wantPage && page && state.route.name === 'new' && page.dataset.routeKey === 'new:' && page.querySelector('.wizard-overlay');
  if (chrome && !wizardLive) replaceChrome();
  if (wantPage) {
    if (wizardLive) {
      const body = page.querySelector('.wizard-body');
      const scrollTop = body ? body.scrollTop : 0;
      const tmp = document.createElement('div');
      tmp.innerHTML = currentPageHtml();
      const next = tmp.firstElementChild;
      const cur = page.querySelector('.wizard-overlay');
      if (next && cur) cur.replaceWith(next);
      const nb = page.querySelector('.wizard-body');
      if (nb) nb.scrollTop = scrollTop;
      renderDrawer();
      afterRender(true);
      document.title = 'New Assessment — WebAegis';
      return;
    }
    const prevTerm = page.querySelector('.terminal-body');
    const termNearBottom = prevTerm ? (prevTerm.scrollHeight - prevTerm.scrollTop - prevTerm.clientHeight < 80) : true;
    const prevCw = page.querySelector('.cw-scroll');
    const cwNearBottom = prevCw ? (prevCw.scrollHeight - prevCw.scrollTop - prevCw.clientHeight < 80) : true;
    const cwScrollTop = prevCw ? prevCw.scrollTop : 0;
    const active = document.activeElement;
    const activeId = active && active.id && page.contains(active) ? active.id : '';
    let selStart = null; let selEnd = null;
    try { if (active && typeof active.selectionStart === 'number') { selStart = active.selectionStart; selEnd = active.selectionEnd; } } catch { }
    const routeKey = `${state.route.name}:${state.route.id || ''}`;
    const prevKey = page.dataset.routeKey || '';
    const changed = prevKey !== routeKey;
    const cwSame = Boolean(chatMode && prevCw && !changed);
    const forceChatScroll = state.forceChatScroll === true;
    state.forceChatScroll = false;
    if (changed && prevKey) state.pageScroll[prevKey] = window.scrollY || 0;
    page.innerHTML = currentPageHtml();
    page.dataset.routeKey = routeKey;
    if (changed) {
      page.classList.remove('page-enter');
      void page.offsetWidth;
      page.classList.add('page-enter');
      window.scrollTo(0, state.pageScroll[routeKey] || 0);
    }
    renderDrawer();
    afterRender(termNearBottom, { cwSame, cwNearBottom, cwScrollTop, forceChatScroll });
    if (restoreFocus && activeId) {
      const el = document.getElementById(activeId);
      if (el && el !== document.activeElement) {
        try { el.focus({ preventScroll: true }); if (selStart !== null) el.setSelectionRange(selStart, selEnd); } catch { }
      }
    }
  }
  const r = state.route;
  const docTitle = { overview: 'Overview', new: 'New Assessment', findings: 'Findings', swarm: 'Agent Swarm', chat: 'Workspace Chat', settings: 'Settings', scan: state.scan ? shortTarget(state.scan) : 'Assessment' }[r.name] || 'Overview';
  document.title = `${docTitle} · WebAegis`;
}

function afterRender(termNearBottom, chatScroll) {
  const term = document.querySelector('.terminal-body');
  if (term) {
    const running = state.scan && (state.scan.status === 'running' || state.scan.status === 'queued');
    if (running || termNearBottom) term.scrollTop = term.scrollHeight;
  }
  const cwScroll = document.querySelector('.cw-scroll');
  if (cwScroll) {
    const opts = chatScroll || {};
    const shouldStick = !opts.cwSame || opts.forceChatScroll || opts.cwNearBottom;
    if (shouldStick) {
      requestAnimationFrame(() => {
        const el = document.querySelector('.cw-scroll');
        if (!el) return;
        if (opts.forceChatScroll && opts.cwSame) el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
        else el.scrollTop = el.scrollHeight;
      });
    } else {
      cwScroll.scrollTop = Math.min(opts.cwScrollTop || 0, cwScroll.scrollHeight);
    }
  }
  if (state.route.name === 'scan' && state.scanTab === 'report' && state.scan) loadReportPreview(state.scan.id);
  if (!state.prompts && !state.loadingPrompts) {
    state.loadingPrompts = true;
    bgTask(() => fetch('/api/prompts').then((r) => r.json()).then((d) => { state.prompts = d; }).catch(() => { state.prompts = null; })).finally(() => {
      state.loadingPrompts = false;
      if (state.route.name === 'settings' || state.route.name === 'new') renderApp({ chrome: false });
    });
  }
  if (state.route.name === 'settings' && state.settingsTab === 'plugins' && !state.pluginInfo && !state.loadingPlugins) {
    state.loadingPlugins = true;
    bgTask(async () => {
      try {
        const [info, docs] = await Promise.all([api('GET', '/api/plugins'), api('GET', '/api/plugins/docs')]);
        state.pluginInfo = info;
        state.pluginDocs = docs;
      } catch { state.pluginInfo = { plugins: [], toolNames: [], errors: [], dirs: [] }; }
      finally {
        state.loadingPlugins = false;
        if (state.route.name === 'settings' && state.settingsTab === 'plugins') renderApp({ chrome: false });
      }
    });
  }
  if (state.route.name === 'settings' && !state.lessons && !state.loadingLessons) {
    state.loadingLessons = true;
    bgTask(() => api('GET', '/api/lessons')).then((d) => { state.lessons = d; }).catch(() => { state.lessons = { lessons: [], stats: {} }; }).finally(() => {
      state.loadingLessons = false;
      if (state.route.name === 'settings') renderApp({ chrome: false });
    });
  }
  if (state.route.name === 'settings' && !state.toolsHealth && !state.loadingTools) {
    state.loadingTools = true;
    bgTask(() => fetch('/api/tools').then((r) => r.json()).then((d) => { state.toolsHealth = d; }).catch((e) => { state.toolsHealth = { configured: false, ok: false, error: String(e.message || e), available: [], catalog: [] }; })).finally(() => {
      state.loadingTools = false;
      if (state.route.name === 'settings') renderApp({ chrome: false });
    });
  }
}

/* ==========================================================================
   Routing & scan live stream
   ========================================================================== */
function parseRoute() {
  const h = location.hash.replace(/^#\/?/, '') || 'overview';
  const parts = h.split('/');
  return { name: parts[0] || 'overview', id: parts[1] ? decodeURIComponent(parts[1]) : '' };
}

function closeStream() {
  if (state.es) { try { state.es.close(); } catch { } state.es = null; }
}

function scheduleRender() {
  if (state.scheduled) return;
  state.scheduled = true;
  setTimeout(() => {
    state.scheduled = false;
    if (state.route.name === 'scan') renderApp({ chrome: false });
  }, 90);
}

function applyScanEvent(type, data) {
  const s = state.scan;
  if (!s) return;
  switch (type) {
    case 'page':
      if (!(s.pages || []).some((p) => p.url === data.url)) s.pages = [...(s.pages || []), data];
      break;
    case 'script':
      if (!(s.scripts || []).some((x) => x.id === data.id)) s.scripts = [...(s.scripts || []), data];
      break;
    case 'stats': s.stats = data; break;
    case 'stage': s.stage = data.stage; s.progress = data.progress; if (data.status) s.status = data.status; break;
    case 'log': s.logs = [...(s.logs || []), data].slice(-500); break;
    case 'endpoints': s.endpoints = data; break;
    case 'findings': s.findings = data; break;
    case 'surface':
      s.pages = data.pages || s.pages; s.scripts = data.scripts || s.scripts;
      s.sourceMaps = data.sourceMaps || []; s.storage = data.storage || s.storage; s.cookies = data.cookies || [];
      s.headers = data.headers || {}; s.crawlerMode = data.crawlerMode || s.crawlerMode; s.warnings = data.warnings || [];
      if (data.forms) s.forms = data.forms;
      if (data.apiSamples) s.apiSamples = data.apiSamples;
      if (data.authStatus) s.authStatus = data.authStatus;
      if (data.interactions) s.interactions = data.interactions;
      break;
    case 'leads':
      s.leads = data || [];
      break;
    case 'probe':
      s.probes = [...(s.probes || []), data];
      break;
    case 'plan':
      s.plan = data;
      break;
    case 'tool_run':
      s.toolRuns = [...(s.toolRuns || []), data];
      break;
    case 'interaction':
      s.interactions = [...(s.interactions || []), data];
      break;
    case 'browser_action':
      s.browserActions = [...(s.browserActions || []), data];
      break;
    case 'kb':
      s.kbReferences = [...(s.kbReferences || []), { query: data.query, agent: data.agent, results: data.results || [], at: new Date().toISOString() }];
      break;
    case 'shell_run':
      if (!(s.shellRuns || []).some((x) => x.id === data.id)) s.shellRuns = [...(s.shellRuns || []), data];
      break;
    case 'research':
      if (!(s.research || []).some((x) => x.id === data.id)) s.research = [...(s.research || []), data];
      break;
    case 'http_request':
      if (!(s.requests || []).some((x) => x.id === data.id)) s.requests = [...(s.requests || []), data];
      break;
    case 'capacity':
      if (!(s.capacityAdjustments || []).some((x) => x.id === data.id)) s.capacityAdjustments = [...(s.capacityAdjustments || []), data];
      break;
    case 'agent': {
      const arr = [...(s.agents || [])];
      const i = arr.findIndex((a) => a.id === data.id);
      if (i >= 0) arr[i] = data; else arr.push(data);
      s.agents = arr;
      break;
    }
    case 'blackboard':
      if (!(s.blackboard || []).some((b) => b.id === data.id)) s.blackboard = [...(s.blackboard || []), data];
      break;
    case 'finding': {
      const arr = [...(s.findings || [])];
      const i = arr.findIndex((f) => f.id === data.id);
      if (i >= 0) arr[i] = data; else arr.push(data);
      s.findings = arr;
      if (state.ui.drawer?.finding?.id === data.id) state.ui.drawer.finding = data;
      break;
    }
    case 'finding_update': {
      const arr = [...(s.findings || [])];
      const i = arr.findIndex((f) => f.id === data.id);
      if (i >= 0) { arr[i] = data; s.findings = arr; }
      if (state.ui.drawer?.finding?.id === data.id) state.ui.drawer.finding = data;
      break;
    }
    case 'chat':
      if (data && data.id && !(s.chat || []).some((m) => m.id === data.id)) s.chat = [...(s.chat || []), data];
      break;
    case 'screenshot':
      if (data && data.id && !(s.screenshots || []).some((x) => x.id === data.id)) s.screenshots = [...(s.screenshots || []), data];
      break;
    case 'scope':
    case 'config':
      s.config = s.config || {};
      if (Array.isArray(data.scopeInclude)) s.config.scopeInclude = data.scopeInclude;
      if (Array.isArray(data.scopeExclude)) s.config.scopeExclude = data.scopeExclude;
      if (data.report && typeof data.report === 'object') s.config.report = data.report;
      if (Array.isArray(data.scopeChanges)) s.scopeChanges = data.scopeChanges;
      state.reportPreview = { id: '', text: '', loading: false };
      break;
    case 'usage': s.usage = data; break;
    case 'scan':
      s.status = data.status; s.stage = data.stage; s.progress = data.progress;
      if (data.stats) s.stats = data.stats;
      if (data.error !== undefined) s.error = data.error;
      break;
    default: break;
  }
  scheduleRender();
}

function connectStream(id) {
  closeStream();
  const es = new EventSource(`/api/scans/${encodeURIComponent(id)}/stream`);
  state.es = es;
  const guard = () => state.scan && state.scan.id === id;
  es.addEventListener('snapshot', (e) => {
    if (!guard()) return;
    try {
      state.scan = JSON.parse(e.data);
      state.loadingScan = false;
      renderApp();
    } catch { }
  });
  for (const type of ['page', 'script', 'stats', 'stage', 'log', 'endpoints', 'findings', 'leads', 'probe', 'plan', 'tool_run', 'interaction', 'browser_action', 'screenshot', 'kb', 'shell_run', 'research', 'http_request', 'capacity', 'surface', 'agent', 'blackboard', 'finding', 'finding_update', 'chat', 'usage', 'scan', 'scope', 'config']) {
    es.addEventListener(type, (e) => {
      if (!guard()) return;
      let data;
      try { data = JSON.parse(e.data); } catch { return; }
      applyScanEvent(type, data);
    });
  }
  es.addEventListener('done', async (e) => {
    if (!guard()) return;
    closeStream();
    let data = {};
    try { data = JSON.parse(e.data); } catch { }
    try {
      const res = await api('GET', `/api/scans/${encodeURIComponent(id)}`);
      if (state.scan && state.scan.id === id) state.scan = res.scan;
    } catch { }
    await refreshScans();
    if (state.route.name === 'scan' && state.route.id === id) {
      if (data.status === 'complete') toast(`Scan complete — ${state.scan?.findings?.length || 0} finding(s)`, 'ok');
      else if (data.status === 'error') toast(`Scan failed: ${state.scan?.error || 'unknown error'}`, 'err');
      else if (data.status === 'cancelled') toast('Scan cancelled', 'info');
      renderApp();
    }
  });
}

async function refreshScans() {
  try {
    const res = await api('GET', '/api/scans');
    state.scans = res.scans || [];
  } catch { }
}

async function openScan(id) {
  closeStream();
  state.route = { name: 'scan', id };
  if (state.scan?.id !== id) {
    state.scan = null;
    state.scanTab = 'findings';
    state.scanFilters = { severity: 'all', query: '' };
    state.ui.drawer = null;
    state.reportPreview = { id: '', text: '', loading: false };
    state.loadingScan = true;
  }
  renderApp({ chrome: true });
  try {
    const res = await bgTask(() => api('GET', `/api/scans/${encodeURIComponent(id)}`));
    if (state.route.name !== 'scan' || state.route.id !== id) return;
    state.scan = res.scan;
    state.loadingScan = false;
    renderApp({ chrome: true });
    if (state.scan.status === 'running' || state.scan.status === 'queued') connectStream(id);
  } catch (e) {
    state.loadingScan = false;
    state.scan = null;
    if (state.route.name === 'scan' && state.route.id === id) renderApp({ chrome: true });
    toast(`Could not load assessment: ${e.message}`, 'err');
  }
}

function pickFindingsScanId() {
  if (!state.scans.length) return '';
  let id = state.findings.scanId;
  if (!id || !state.scans.some((s) => s.id === id)) {
    id = state.scans[0].id;
    state.findings.scanId = id;
    state.findings.severity = 'all'; state.findings.category = 'all'; state.findings.query = '';
  }
  return id;
}

function pickSwarmScanId() {
  if (!state.scans.length) return '';
  let id = state.swarmScanId;
  if (!id || !state.scans.some((s) => s.id === id)) {
    id = state.scans[0].id;
    state.swarmScanId = id;
  }
  return id;
}

async function handleRoute() {
  closeInfoPop();
  const prev = state.route;
  const next = parseRoute();
  state.route = next;
  if (prev.name === 'scan' && (next.name !== 'scan' || next.id !== prev.id)) {
    closeStream();
    if (next.name !== 'scan') state.scan = null;
  }
  if (prev.name !== next.name) {
    state.ui.drawer = null;
    renderDrawer();
  }
  if (next.name === 'scan') {
    if (!state.scan || state.scan.id !== next.id) { openScan(next.id); return; }
    renderApp({ chrome: true });
    if (state.scan.status === 'running' || state.scan.status === 'queued') connectStream(next.id);
  } else if (next.name === 'new') {
    if (!state.newScan) initNewScan();
    renderApp({ chrome: true });
  } else if (next.name === 'findings') {
    const id = pickFindingsScanId();
    state.findingsScan = id ? (state.findingsCache.get(id) || null) : null;
    renderApp({ chrome: true });
    if (id) enterFindings().then(() => { if (state.route.name === 'findings') renderApp({ chrome: false }); });
  } else if (next.name === 'swarm') {
    const id = pickSwarmScanId();
    state.swarmScan = id ? (state.findingsCache.get(id) || null) : null;
    renderApp({ chrome: true });
    if (id) enterSwarm().then(() => { if (state.route.name === 'swarm') renderApp({ chrome: false }); });
  } else if (next.name === 'chat') {
    renderApp({ chrome: true });
    if (!state.workspaceChat.loaded) ensureWorkspaceChat().then(() => { if (state.route.name === 'chat') renderApp({ chrome: false }); });
  } else if (next.name === 'settings') {
    state.ui.savedFlash = false;
    renderApp({ chrome: true });
  } else {
    renderApp({ chrome: true });
    maybeLoadLatest();
  }
}

async function maybeLoadLatest() {
  if (!state.scans.length) return;
  const latest = state.scans[0];
  if (state.latestDetail && state.latestDetail.id === latest.id) return;
  if (state.loadingLatest) return;
  state.loadingLatest = true;
  try {
    const res = await bgTask(() => api('GET', `/api/scans/${encodeURIComponent(latest.id)}`));
    state.latestDetail = res.scan;
  } catch { }
  state.loadingLatest = false;
  if (state.route.name === 'overview') renderApp({ chrome: false });
}

async function enterFindings() {
  const id = pickFindingsScanId();
  if (!id) { state.findingsScan = null; return; }
  try {
    const res = await bgTask(() => api('GET', `/api/scans/${encodeURIComponent(id)}`));
    state.findingsScan = res.scan;
    state.findingsCache.set(id, res.scan);
  } catch (e) {
    state.findingsScan = null;
    toast(`Could not load assessment: ${e.message}`, 'err');
  }
}

async function enterSwarm() {
  const id = pickSwarmScanId();
  if (!id) { state.swarmScan = null; return; }
  try {
    const res = await bgTask(() => api('GET', `/api/scans/${encodeURIComponent(id)}`));
    state.swarmScan = res.scan;
    state.findingsCache.set(id, res.scan);
  } catch (e) {
    state.swarmScan = null;
    toast(`Could not load scan: ${e.message}`, 'err');
  }
}

/* ==========================================================================
   Drawer & triage
   ========================================================================== */
function resolveFinding(scanId, findingId) {
  const candidates = [state.scan, state.findingsScan, state.swarmScan, state.latestDetail, ...state.findingsCache.values()];
  for (const s of candidates) {
    if (s && s.id === scanId) {
      const f = allScanFindings(s).find((x) => x.id === findingId);
      if (f) return { finding: f, scanId };
    }
  }
  return null;
}
function openFinding(scanId, findingId) {
  const hit = resolveFinding(scanId, findingId);
  if (!hit) { toast('Finding not found', 'err'); return; }
  state.ui.drawer = hit;
  state.ui.revealSecret = false;
  renderDrawer();
}
function closeDrawer() {
  state.ui.drawer = null;
  state.ui.revealSecret = false;
  renderDrawer();
}
function replaceFindingIn(scan, updated) {
  if (!scan) return;
  for (const key of ['findings', 'candidates']) {
    const arr = scan[key] || [];
    const i = arr.findIndex((x) => x.id === updated.id);
    if (i >= 0) arr[i] = updated;
  }
}
async function triage(status) {
  const d = state.ui.drawer;
  if (!d) return;
  try {
    const res = await api('POST', `/api/scans/${encodeURIComponent(d.scanId)}/findings/${encodeURIComponent(d.finding.id)}/triage`, { status });
    const updated = res.finding;
    for (const scan of [state.scan, state.findingsScan, state.swarmScan, state.latestDetail, state.findingsCache.get(d.scanId)]) replaceFindingIn(scan, updated);
    state.ui.drawer = { ...d, finding: updated };
    toast(`Finding marked as ${status.replace('_', ' ')}`, 'ok');
    renderApp();
  } catch (e) {
    toast(`Triage failed: ${e.message}`, 'err');
  }
}
async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    toast(label || 'Copied to clipboard', 'ok');
  } catch {
    toast('Clipboard unavailable - copy manually', 'err');
  }
}

async function deleteAssessment(id, label) {
  if (!id) return;
  const summary = state.scans.find((s) => s.id === id) || (state.scan?.id === id ? state.scan : null);
  const name = label || (summary ? shortTarget(summary) : id);
  if (!window.confirm(`Delete assessment "${name}"? This removes its findings, plan, history and report.`)) return;
  const running = summary && (summary.status === 'running' || summary.status === 'queued');
  try {
    if (running) {
      try { await api('POST', `/api/scans/${encodeURIComponent(id)}/cancel`); } catch { }
      await new Promise((r) => setTimeout(r, 450));
    }
    let done = false;
    let lastErr = '';
    for (let attempt = 0; attempt < 5 && !done; attempt++) {
      try {
        await api('DELETE', `/api/scans/${encodeURIComponent(id)}`);
        done = true;
      } catch (e) {
        lastErr = e.message || String(e);
        if (/Cancel the running scan first/i.test(lastErr) && attempt < 4) await new Promise((r) => setTimeout(r, 450));
        else break;
      }
    }
    if (!done) throw new Error(lastErr || 'Delete failed');
    if (state.scan?.id === id) { closeStream(); state.scan = null; state.loadingScan = false; }
    if (state.findingsScan?.id === id) state.findingsScan = null;
    if (state.swarmScan?.id === id) state.swarmScan = null;
    if (state.findingsCache?.delete) state.findingsCache.delete(id);
    if (state.latestDetail?.id === id) state.latestDetail = null;
    if (state.reportPreview?.id === id) state.reportPreview = { id: '', text: '', loading: false };
    if (state.ui.drawer?.scanId === id) { state.ui.drawer = null; renderDrawer(); }
    if (state.findings.scanId === id) state.findings.scanId = '';
    if (state.swarmScanId === id) state.swarmScanId = '';
    await refreshScans();
    toast('Assessment deleted', 'ok');
    if (state.route.name === 'scan' && state.route.id === id) {
      location.hash = '#/overview';
      return;
    }
    if (state.route.name === 'findings') {
      await enterFindings();
      renderApp({ chrome: false });
      return;
    }
    if (state.route.name === 'swarm') {
      await enterSwarm();
      renderApp({ chrome: false });
      return;
    }
    renderApp({ chrome: false });
    if (state.route.name === 'overview') maybeLoadLatest();
  } catch (e) {
    toast(`Delete failed: ${e.message}`, 'err');
  }
}

function llmProviderPayload(mode) {
  const active = activeLlmProfile();
  if (!active || !String(active.baseUrl || '').trim() || !String(active.model || '').trim()) return null;
  const profiles = state.llmProfiles || [];
  const toPayload = (p) => ({
    id: p.id, label: p.label || p.model || p.baseUrl || p.id, wire: p.wire === 'anthropic' ? 'anthropic' : 'openai',
    baseUrl: String(p.baseUrl || '').trim(), model: String(p.model || '').trim(), apiKey: p.apiKey || '',
    headers: parseHeaders(p.headersText), authStyle: p.authStyle || 'x-api-key', temperature: Number(p.temperature) || 0.2, maxTokens: Number(p.maxTokens) || 2048,
  });
  const usedIds = new Set([active.id]);
  for (const id of Object.values(state.llmRoleMap || {})) if (id && profiles.some((p) => p.id === id)) usedIds.add(id);
  const providers = profiles.filter((p) => usedIds.has(p.id)).map(toPayload);
  if (!providers.some((p) => p.id === active.id)) providers.unshift(toPayload(active));
  const roleProviders = {};
  for (const [role, id] of Object.entries(state.llmRoleMap || {})) if (id && providers.some((p) => p.id === id)) roleProviders[role] = id;
  return { provider: toPayload(active), providers, roleProviders, ...(mode ? { mode } : {}) };
}

async function continueAssessment(id) {
  if (!id || state.ui.continuing) return;
  if (state.scan && state.scan.id === id && (state.scan.status === 'running' || state.scan.status === 'queued')) { toast('Scan is already running', 'info'); return; }
  const active = activeLlmProfile();
  if (!active || state.llmStatus?.[active.id]?.state !== 'connected') { toast('Connect an LLM connection to continue with agents', 'err'); return; }
  const payload = llmProviderPayload();
  if (!payload) { toast('The active LLM connection is incomplete (needs base URL and model)', 'err'); return; }
  state.ui.continuing = true;
  renderApp({ chrome: false });
  try {
    await api('POST', `/api/scans/${encodeURIComponent(id)}/continue`, payload);
    toast('Continuing from where the assessment left off with refreshed budgets and same session', 'ok');
    state.ui.continuing = false;
    if (state.route.name === 'scan' && state.route.id === id) await openScan(id);
    else location.hash = `#/scan/${encodeURIComponent(id)}`;
  } catch (e) {
    state.ui.continuing = false;
    renderApp({ chrome: false });
    toast(`Continue failed: ${e.message}`, 'err');
  }
}

async function retestFinding(scanId, findingId) {
  if (state.ui.retesting) return;
  const hit = resolveFinding(scanId, findingId);
  const sid = scanId || hit?.scanId || state.scan?.id || '';
  if (!hit || !sid) { toast('Finding not found', 'err'); return; }
  const active = activeLlmProfile();
  if (!active || state.llmStatus?.[active.id]?.state !== 'connected') { toast('Connect an LLM to retest this finding with agents', 'err'); return; }
  const payload = llmProviderPayload('solo');
  if (!payload) { toast('The active LLM connection is incomplete (needs base URL and model)', 'err'); return; }
  state.ui.retesting = true;
  renderApp({ chrome: false });
  try {
    await api('POST', `/api/scans/${encodeURIComponent(sid)}/retest`, { findingId, ...payload });
    toast('Retesting this finding only — same assessment session, logs and evidence reused', 'ok');
    state.ui.retesting = false;
    closeDrawer();
    if (state.route.name === 'scan' && state.route.id === sid) await openScan(sid);
    else location.hash = `#/scan/${encodeURIComponent(sid)}`;
  } catch (e) {
    state.ui.retesting = false;
    renderApp({ chrome: false });
    toast(`Retest failed: ${e.message}`, 'err');
  }
}

async function ensureWorkspaceChat() {
  if (state.workspaceChat.loaded) return;
  try {
    const cid = state.workspaceChat.chatId ? `?chatId=${encodeURIComponent(state.workspaceChat.chatId)}` : '';
    const res = await bgTask(() => api('GET', `/api/workspace/chat${cid}`));
    state.workspaceChat.messages = res.messages || [];
    state.workspaceChat.chatId = res.chatId || state.workspaceChat.chatId || '';
    state.workspaceChat.chats = res.chats || [];
    state.workspaceChat.loaded = true;
    if (Array.isArray(res.scans)) state.scans = res.scans;
  } catch (e) {
    state.workspaceChat.error = e.message || String(e);
  }
}

async function loadWorkspaceChat(chatId) {
  const id = String(chatId || '').trim();
  if (!id) return;
  state.workspaceChat.chatId = id;
  state.workspaceChat.loaded = false;
  state.workspaceChat.historyOpen = false;
  state.workspaceChat.error = '';
  state.forceChatScroll = true;
  try {
    const res = await api('GET', `/api/workspace/chat?chatId=${encodeURIComponent(id)}`);
    state.workspaceChat.messages = res.messages || [];
    state.workspaceChat.chatId = res.chatId || id;
    state.workspaceChat.chats = res.chats || state.workspaceChat.chats || [];
    state.workspaceChat.loaded = true;
    if (Array.isArray(res.scans)) state.scans = res.scans;
  } catch (e) {
    state.workspaceChat.error = e.message || String(e);
    state.workspaceChat.loaded = true;
  }
  if (state.route.name === 'chat') renderApp({ chrome: false });
}

async function openWorkspaceHistory() {
  state.workspaceChat.historyOpen = true;
  state.workspaceChat.historyLoading = true;
  renderApp({ chrome: false });
  try {
    const res = await api('GET', '/api/workspace/chats');
    state.workspaceChat.chats = res.chats || [];
    if (res.activeId) state.workspaceChat.activeId = res.activeId;
  } catch (e) {
    state.workspaceChat.error = e.message || String(e);
  } finally {
    state.workspaceChat.historyLoading = false;
    if (state.route.name === 'chat') renderApp({ chrome: false });
  }
}

async function createWorkspaceChat() {
  try {
    const res = await api('POST', '/api/workspace/chats', {});
    const chat = res.chat || {};
    state.workspaceChat.chats = res.chats || state.workspaceChat.chats || [];
    state.workspaceChat.chatId = chat.id || res.activeId || '';
    state.workspaceChat.messages = [];
    state.workspaceChat.input = '';
    state.workspaceChat.error = '';
    state.workspaceChat.loaded = true;
    state.workspaceChat.historyOpen = false;
    state.forceChatScroll = true;
    toast('New chat created', 'ok');
    if (state.route.name === 'chat') renderApp({ chrome: false });
    requestAnimationFrame(() => { const ta = document.getElementById('workspace-chat-input'); if (ta) ta.focus(); });
  } catch (e) { toast(`New chat failed: ${e.message}`, 'err'); }
}

async function deleteWorkspaceChat(chatId) {
  const id = String(chatId || '').trim();
  if (!id) return;
  if (typeof confirm === 'function' && !confirm('Delete this chat from history?')) return;
  try {
    const res = await api('DELETE', `/api/workspace/chats/${encodeURIComponent(id)}`);
    state.workspaceChat.chats = res.chats || [];
    if (state.workspaceChat.chatId === id) {
      const next = (res.chats || [])[0];
      if (next) await loadWorkspaceChat(next.id);
      else await createWorkspaceChat();
    } else if (state.route.name === 'chat') renderApp({ chrome: false });
  } catch (e) { toast(`Delete chat failed: ${e.message}`, 'err'); }
}

async function sendScanChat(scanId, text) {
  const msg = String(text ?? '').trim();
  if (!msg) { toast('Write a message first', 'err'); return; }
  if (state.chatSending[scanId]) return;
  const scan = state.scan && state.scan.id === scanId ? state.scan : state.findingsCache.get(scanId);
  if (!scan) { toast('Assessment not loaded', 'err'); return; }
  if (scan.status === 'running' || scan.status === 'queued') { toast('Assessment is running. Wait for it to finish or cancel before chatting with live tools.', 'info'); return; }
  const payload = llmProviderPayload();
  if (!payload || !payload.provider || !payload.provider.baseUrl || !payload.provider.model) { toast('Connect an LLM connection before using assessment chat', 'err'); return; }
  const history = (scan.chat || []).map((m) => ({ role: m.role, text: m.text }));
  const localId = `local_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
  scan.chat = [...(scan.chat || []), { id: localId, role: 'user', text: msg, at: new Date().toISOString() }];
  state.chatDrafts[scanId] = '';
  state.chatSending = { ...(state.chatSending || {}), [scanId]: true };
  state.forceChatScroll = true;
  if (state.route.name === 'scan' && state.route.id === scanId) renderApp({ chrome: false });
  try {
    const res = await api('POST', `/api/scans/${encodeURIComponent(scanId)}/chat`, { message: msg, history, ...payload });
    if (res.chat) scan.chat = res.chat;
    if (res.stats) scan.stats = res.stats;
    try {
      const fresh = await api('GET', `/api/scans/${encodeURIComponent(scanId)}`);
      if (fresh && fresh.scan) {
        state.findingsCache.set(scanId, fresh.scan);
        if (state.scan && state.scan.id === scanId) state.scan = fresh.scan;
        if ((fresh.scan.status === 'running' || fresh.scan.status === 'queued') && state.route.name === 'scan' && state.route.id === scanId) connectStream(scanId);
      }
    } catch { }
    await refreshScans();
  } catch (e) {
    scan.chat = (scan.chat || []).filter((m) => m.id !== localId);
    state.chatDrafts[scanId] = msg;
    toast(`Chat failed: ${e.message}`, 'err');
  } finally {
    state.chatSending = { ...(state.chatSending || {}), [scanId]: false };
    state.forceChatScroll = true;
    if (state.route.name === 'scan' && state.route.id === scanId) renderApp({ chrome: false });
  }
}

async function sendWorkspaceChat(text) {
  const msg = String(text ?? '').trim();
  if (!msg) { toast('Write a message first', 'err'); return; }
  if (state.workspaceChat.loading) return;
  const payload = llmProviderPayload();
  if (!payload || !payload.provider || !payload.provider.baseUrl || !payload.provider.model) { toast('Connect an LLM connection before using workspace chat', 'err'); return; }
  await ensureWorkspaceChat();
  const focusId = state.workspaceChat.focusId || '';
  const fullMessage = focusId && !msg.includes(focusId) ? `${msg}\n\n[Selected assessment id: ${focusId}]` : msg;
  const history = (state.workspaceChat.messages || []).map((m) => ({ role: m.role, text: m.text }));
  const localId = `local_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
  state.workspaceChat.messages = [...(state.workspaceChat.messages || []), { id: localId, role: 'user', text: msg, at: new Date().toISOString() }];
  state.workspaceChat.input = '';
  state.workspaceChat.loading = true;
  state.workspaceChat.error = '';
  state.forceChatScroll = true;
  if (state.route.name === 'chat') renderApp({ chrome: false });
  try {
    const res = await api('POST', '/api/workspace/chat', { message: fullMessage, history, authorized: state.workspaceChat.authorized === true, chatId: state.workspaceChat.chatId || undefined, ...payload });
    state.workspaceChat.messages = res.messages || state.workspaceChat.messages;
    if (res.chatId) state.workspaceChat.chatId = res.chatId;
    if (Array.isArray(res.chats)) state.workspaceChat.chats = res.chats;
    if (Array.isArray(res.scans)) state.scans = res.scans;
    else await refreshScans();
    const acts = Array.isArray(res.actions) ? res.actions : [];
    const created = acts.find((a) => a.type === 'created');
    const continued = acts.find((a) => a.type === 'continued');
    if (created) toast(`Assessment created: ${created.target}`, 'ok');
    else if (continued) toast('Assessment continuation started', 'ok');
  } catch (e) {
    state.workspaceChat.messages = (state.workspaceChat.messages || []).filter((m) => m.id !== localId);
    state.workspaceChat.input = msg;
    state.workspaceChat.error = e.message || String(e);
    toast(`Workspace chat failed: ${e.message}`, 'err');
  } finally {
    state.workspaceChat.loading = false;
    state.forceChatScroll = true;
    if (state.route.name === 'chat') renderApp({ chrome: false });
  }
}

/* ==========================================================================
   Actions
   ========================================================================== */
function initLlmState() {
  const loaded = loadLlmState();
  state.llmProfiles = loaded.profiles;
  state.llmActiveId = loaded.activeId;
  state.llmRoleMap = { ...Object.fromEntries(LLM_ROLES.map((r) => [r, ''])), ...loaded.roleMap };
}

function setLlmStatus(id, patch) {
  state.llmStatus = { ...(state.llmStatus || {}), [id]: { ...((state.llmStatus || {})[id] || {}), ...patch } };
}

function refreshLlmUi() {
  if (state.route.name === 'settings' || state.route.name === 'new') { renderApp({ chrome: true }); return; }
  replaceChrome();
}

async function testLlmProfile(id, { silent = false } = {}) {
  const p = llmProfileById(id);
  if (!p) return { ok: false, error: 'Connection not found' };
  const baseUrl = String(p.baseUrl || '').trim();
  if (!baseUrl) {
    setLlmStatus(id, { state: 'error', error: 'Base URL is required' });
    return { ok: false, error: 'Base URL is required' };
  }
  setLlmStatus(id, { state: 'testing' });
  if (!silent) renderApp({ chrome: false });
  try {
    let model = String(p.model || '').trim();
    if (!model) {
      const mres = await api('POST', '/api/provider/models', { wire: p.wire, baseUrl, apiKey: p.apiKey || '', headers: parseHeaders(p.headersText), authStyle: p.authStyle });
      if (mres.ok && (mres.models || []).length) {
        model = mres.models[0];
        p.model = model;
        saveLlmState();
        state.llmModels = { ...(state.llmModels || {}), [id]: { list: mres.models, endpoint: mres.endpoint || '', error: '' } };
      } else {
        const msg = mres.error || 'No model available for this endpoint';
        setLlmStatus(id, { state: 'error', error: msg });
        if (!silent) toast(`Connection failed: ${String(msg).slice(0, 160)}`, 'err');
        if (!silent) renderApp({ chrome: false });
        return { ok: false, error: msg };
      }
    }
    const res = await api('POST', '/api/provider/test', { wire: p.wire, baseUrl, model, apiKey: p.apiKey || '', headers: parseHeaders(p.headersText), authStyle: p.authStyle, temperature: Number(p.temperature) || 0.2, maxTokens: Number(p.maxTokens) || 2048 });
    if (res.ok) {
      setLlmStatus(id, { state: 'connected', latencyMs: res.latencyMs, endpoint: res.endpoint || '', error: '', model: res.model || model });
      const currentActive = llmProfileById(state.llmActiveId);
      if (!state.llmActiveId || !currentActive || state.llmStatus?.[state.llmActiveId]?.state !== 'connected') {
        state.llmActiveId = id;
        saveLlmState();
      }
    } else {
      setLlmStatus(id, { state: 'error', error: res.error || 'Connection failed', endpoint: res.endpoint || '' });
    }
    if (!silent) toast(res.ok ? `${p.label || model} connected (${res.latencyMs}ms)` : `Connection failed: ${String(res.error || '').slice(0, 160)}`, res.ok ? 'ok' : 'err');
    if (!silent) renderApp({ chrome: false });
    return res;
  } catch (e) {
    setLlmStatus(id, { state: 'error', error: e.message });
    if (!silent) toast(`Connection failed: ${e.message}`, 'err');
    if (!silent) renderApp({ chrome: false });
    return { ok: false, error: e.message };
  }
}

async function discoverLlmsInternal({ silent = false, refresh = true } = {}) {
  state.llmDiscovering = true;
  if (refresh && (state.route.name === 'settings' || state.route.name === 'new')) renderApp({ chrome: false });
  let added = 0;
  try {
    const res = await api('GET', '/api/provider/discover');
    const found = Array.isArray(res.providers) ? res.providers : [];
    state.llmDiscovered = found;
    for (const d of found) {
      const base = String(d.baseUrl || '').replace(/\/+$/, '');
      if (!base) continue;
      const exists = (state.llmProfiles || []).some((p) => String(p.baseUrl || '').replace(/\/+$/, '') === base);
      if (exists) continue;
      const profile = newLlmProfile({
        id: d.id || undefined, label: d.label || `Local LLM :${d.port || ''}`, wire: d.wire || 'openai',
        baseUrl: base, model: '', apiKey: '', presetId: 'custom', auto: true, requiresAuth: Boolean(d.requiresAuth),
      });
      state.llmProfiles.push(profile);
      added++;
    }
    if (added) {
      saveLlmState();
      const created = state.llmProfiles.slice(-added);
      await Promise.all(created.map((p) => testLlmProfile(p.id, { silent: true })));
      if (!state.llmActiveId && state.llmProfiles.length) { state.llmActiveId = state.llmProfiles[0].id; saveLlmState(); }
    }
    if (!silent) toast(added ? `Detected and added ${added} local LLM endpoint(s)` : (found.length ? 'Local LLM endpoints already configured' : 'No local LLM endpoints detected on common localhost ports'), added ? 'ok' : 'info');
  } catch (e) {
    if (!silent) toast(`Discovery failed: ${e.message}`, 'err');
  }
  state.llmDiscovering = false;
  if (added && !silent) {
    const needAuth = (state.llmProfiles || []).find((p) => p.requiresAuth);
    if (needAuth) { state.llmEditing = { ...needAuth, _isNew: false }; state.llmTestResult = null; state.ui.models = null; }
  }
  if (refresh) refreshLlmUi();
}

async function autoConnectLlms({ discover = false, silent = false } = {}) {
  const profiles = [...(state.llmProfiles || [])];
  if (profiles.length) await Promise.all(profiles.map((p) => testLlmProfile(p.id, { silent: true })));
  if (!state.llmAutoConnectDone && discover) {
    state.llmAutoConnectDone = true;
    await discoverLlmsInternal({ silent: true, refresh: false });
  }
  const all = state.llmProfiles || [];
  const connected = all.filter((p) => state.llmStatus?.[p.id]?.state === 'connected');
  if (connected.length) {
    if (!state.llmActiveId || !connected.some((p) => p.id === state.llmActiveId)) { state.llmActiveId = connected[0].id; saveLlmState(); }
  } else if (!state.llmActiveId && all.length) {
    state.llmActiveId = all[0].id;
    saveLlmState();
  }
  state.llmTestingAll = false;
  if (!silent) {
    const total = Object.values(state.llmStatus || {}).filter((s) => s.state === 'connected').length;
    toast(`Auto-connect finished — ${total}/${all.length} connection(s) connected`, total ? 'ok' : 'info');
  }
  refreshLlmUi();
}

async function launchScan() {
  const n = state.newScan;
  if (!n || state.ui.launching) return;
  const target = String(n.target || '').trim();
  const fail = (msg) => { n.error = msg; state.ui.launching = false; renderApp(); };
  if (!target) return fail('Enter a target URL.');
  try {
    const u = new URL(target);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return fail('Only http:// and https:// URLs are supported.');
  } catch { return fail('That does not look like a valid URL.'); }
  if (!n.authorized) return fail('Confirm you are authorized to test this target.');
  for (const st of [1, 2, 3]) {
    const err = validateWizardStep(n, st);
    if (err) { n.step = st; return fail(err); }
  }
  n.error = '';
  state.ui.launching = true;
  renderApp();
  try {
    const payload = buildScanPayload(n);
    const res = await api('POST', '/api/scans', payload);
    state.ui.launching = false;
    state.newScan = null;
    state.ui.testResult = null;
    await refreshScans();
    toast('Scan started — streaming live activity', 'ok');
    location.hash = `#/scan/${encodeURIComponent(res.scan.id)}`;
  } catch (e) {
    fail(e.message);
  }
}

async function startDemo() {
  try {
    const payload = {
      target: location.origin + '/demo/', authorized: true, mode: 'offline',
      useBrowser: true, headless: true, sourceMaps: true, maxPages: 6, maxDepth: 2,
      maxSteps: 6, swarmConcurrency: 3, maxLlmCalls: 48, scopeInclude: [], scopeExclude: [],
    };
    const res = await api('POST', '/api/scans', payload);
    toast('Demo scan started', 'ok');
    await refreshScans();
    location.hash = `#/scan/${encodeURIComponent(res.scan.id)}`;
  } catch (e) {
    toast(`Could not start demo scan: ${e.message}`, 'err');
  }
}

function providerScopeObject(scope) {
  if (scope === 'settings') return state.settings.provider;
  if (scope === 'llmp') return state.llmEditing;
  if (scope === 'new') return state.newScan?.provider;
  return null;
}

async function testProvider(scope) {
  const p = providerScopeObject(scope);
  if (!p) return;
  const llmp = scope === 'llmp';
  const busy = llmp ? state.llmTestingId === p.id : state.ui.testing;
  if (busy) return;
  if (!String(p.baseUrl || '').trim() || !String(p.model || '').trim()) {
    const err = { ok: false, error: 'Base URL and model are required. Set the URL, then use Load models or type a model.' };
    if (llmp) state.llmTestResult = err; else state.ui.testResult = err;
    renderApp({ chrome: false });
    return;
  }
  if (llmp) { state.llmTestingId = p.id; state.llmTestResult = null; } else { state.ui.testing = true; state.ui.testResult = null; }
  renderApp({ chrome: false });
  try {
    const result = await api('POST', '/api/provider/test', {
      wire: p.wire, baseUrl: String(p.baseUrl).trim(), model: String(p.model).trim(), apiKey: p.apiKey || '',
      headers: parseHeaders(p.headersText), authStyle: p.authStyle,
      temperature: Number(p.temperature) || 0.2, maxTokens: Number(p.maxTokens) || 2048,
    });
    if (llmp) { state.llmTestingId = ''; state.llmTestResult = result; } else { state.ui.testing = false; state.ui.testResult = result; }
    renderApp({ chrome: false });
    toast(result.ok ? `Connected — ${result.model} (${result.latencyMs}ms)` : `Connection failed: ${String(result.error || '').slice(0, 160)}`, result.ok ? 'ok' : 'err');
  } catch (e) {
    if (llmp) { state.llmTestingId = ''; state.llmTestResult = { ok: false, error: e.message }; } else { state.ui.testing = false; state.ui.testResult = { ok: false, error: e.message }; }
    renderApp({ chrome: false });
    toast(`Connection failed: ${e.message}`, 'err');
  }
}

function setPreset(presetId, scope) {
  const preset = (state.config?.providers || []).find((x) => x.id === presetId);
  const p = providerScopeObject(scope);
  if (!preset || !p) return;
  p.presetId = preset.id;
  if (preset.id !== 'custom') {
    p.wire = preset.wire;
    p.baseUrl = preset.baseUrl;
    p.model = preset.model;
    if (scope === 'llmp' && !String(p.label || '').trim()) p.label = preset.label;
  }
  if (scope === 'llmp') { state.llmTestResult = null; state.ui.models = null; } else { state.ui.testResult = null; }
  renderApp({ chrome: false });
}

function setMode(mode) {
  if (!state.newScan) return;
  state.newScan.mode = mode;
  state.ui.testResult = null;
  renderApp();
}

function applyScanConfigResponse(sid, res) {
  if (!state.scan || state.scan.id !== sid) return;
  state.scan.config = state.scan.config || {};
  if (Array.isArray(res.scopeInclude)) state.scan.config.scopeInclude = res.scopeInclude;
  if (Array.isArray(res.scopeExclude)) state.scan.config.scopeExclude = res.scopeExclude;
  if (res.report && typeof res.report === 'object') state.scan.config.report = res.report;
  if (Array.isArray(res.accounts)) state.scan.config.accounts = res.accounts;
  if (Array.isArray(res.scopeChanges)) state.scan.scopeChanges = res.scopeChanges;
  if (res.reportConfigMeta) state.scan.reportConfigMeta = res.reportConfigMeta;
  state.reportPreview = { id: '', text: '', loading: false };
}

/* ==========================================================================
   Event delegation
   ========================================================================== */
document.addEventListener('click', async (e) => {
  if (!e.target.closest('[data-action="info-toggle"]') && !e.target.closest('.info-pop')) closeInfoPop();
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const action = el.dataset.action;
  switch (action) {
    case 'info-toggle': showInfoPop(el); break;
    case 'scroll-to-section': {
      const target = document.getElementById(el.dataset.target || '');
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      break;
    }
    case 'open-finding': openFinding(el.dataset.scanId, el.dataset.findingId); break;
    case 'close-drawer': closeDrawer(); break;
    case 'reveal-secret':
      state.ui.revealSecret = !state.ui.revealSecret;
      renderDrawer();
      break;
    case 'triage': await triage(el.dataset.status); break;
    case 'delete-finding': {
      const sid = el.dataset.scanId || state.scan?.id || '';
      const fid = el.dataset.findingId || state.ui.drawer?.finding?.id || '';
      if (!sid || !fid) break;
      if (typeof confirm === 'function' && !confirm('Delete this finding from the assessment?')) break;
      try {
        const reason = typeof prompt === 'function' ? (prompt('Reason for deleting this finding (optional):') || '') : '';
        await api('DELETE', `/api/scans/${encodeURIComponent(sid)}/findings/${encodeURIComponent(fid)}`, { reason });
        closeDrawer();
        toast('Finding deleted', 'ok');
        if (state.route.name === 'scan' && state.route.id === sid) await openScan(sid);
        else await refreshScans();
      } catch (err) { toast(`Delete failed: ${err.message}`, 'err'); }
      break;
    }
    case 'delete-assessment': await deleteAssessment(el.dataset.id || '', el.dataset.label || ''); break;
    case 'retest-finding': await retestFinding(el.dataset.scanId || state.ui.drawer?.scanId || state.scan?.id || '', el.dataset.findingId || ''); break;
    case 'config-add-scope': {
      const sid = state.scan?.id || state.route.id || '';
      const input = document.getElementById('config-new-scope');
      const pattern = String(input?.value || '').trim();
      if (!sid) break;
      if (!pattern) { toast('Enter a scope pattern first', 'err'); break; }
      const kind = el.dataset.kind || 'include';
      try {
        const res = await api('PATCH', `/api/scans/${encodeURIComponent(sid)}/config`, kind === 'exclude' ? { addExclude: [pattern] } : { addScope: [pattern] });
        applyScanConfigResponse(sid, res);
        toast(kind === 'exclude' ? 'Exclusion added' : 'Scope added', 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Scope update failed: ${err.message}`, 'err'); }
      break;
    }
    case 'config-remove-scope': {
      const sid = state.scan?.id || state.route.id || '';
      const pattern = String(el.dataset.pattern || '').trim();
      if (!sid || !pattern) break;
      const kind = el.dataset.kind || 'include';
      try {
        const res = await api('PATCH', `/api/scans/${encodeURIComponent(sid)}/config`, kind === 'exclude' ? { removeExclude: [pattern] } : { removeScope: [pattern] });
        applyScanConfigResponse(sid, res);
        toast(kind === 'exclude' ? 'Exclusion removed' : 'Removed from scope', 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Scope update failed: ${err.message}`, 'err'); }
      break;
    }
    case 'copy-doc-code': {
      const id = el.dataset.target || '';
      const code = id ? document.getElementById(id) : null;
      if (!code) break;
      await copyText(code.textContent || '', 'Code copied');
      const label = el.querySelector('span');
      const original = label ? label.textContent : 'Copy';
      if (label) { label.textContent = 'Copied'; setTimeout(() => { label.textContent = original; }, 1500); }
      break;
    }
    case 'pick-plugin-file': {
      const inp = document.getElementById('plugin-file-input');
      if (inp) { inp.value = ''; inp.click(); }
      break;
    }
    case 'reload-plugins': {
      try {
        const res = await api('POST', '/api/plugins/reload', {});
        state.pluginInfo = res;
        state.pluginDocs = await api('GET', '/api/plugins/docs');
        toast(`Plugins reloaded (${(res.plugins || []).length} plugin(s))`, 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Plugin reload failed: ${err.message}`, 'err'); }
      break;
    }
    case 'delete-plugin': {
      const id = el.dataset.id || '';
      if (!id) break;
      if (typeof confirm === 'function' && !confirm(`Remove plugin '${id}' from disk?`)) break;
      try {
        const res = await api('DELETE', `/api/plugins/${encodeURIComponent(id)}`);
        state.pluginInfo = res.status || await api('GET', '/api/plugins');
        toast(`Removed plugin: ${id}`, 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Remove plugin failed: ${err.message}`, 'err'); }
      break;
    }
    case 'lesson-validate': {
      const id = el.dataset.id || '';
      if (!id) break;
      try {
        await api('POST', `/api/lessons/${encodeURIComponent(id)}/validate`, { verdict: 'validated' });
        state.lessons = await api('GET', '/api/lessons');
        toast('Lesson validated', 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Validate lesson failed: ${err.message}`, 'err'); }
      break;
    }
    case 'lesson-promote': {
      const id = el.dataset.id || '';
      if (!id) break;
      try {
        await api('POST', `/api/lessons/${encodeURIComponent(id)}/promote`, {});
        state.lessons = await api('GET', '/api/lessons');
        toast('Lesson promoted to stable', 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Promote lesson failed: ${err.message}`, 'err'); }
      break;
    }
    case 'lesson-reject': {
      const id = el.dataset.id || '';
      if (!id) break;
      try {
        await api('POST', `/api/lessons/${encodeURIComponent(id)}/reject`, { reason: 'Rejected by operator' });
        state.lessons = await api('GET', '/api/lessons');
        toast('Lesson rejected', 'info');
        renderApp({ chrome: false });
      } catch (err) { toast(`Reject lesson failed: ${err.message}`, 'err'); }
      break;
    }
    case 'save-account-config': {
      const sid = state.scan?.id || state.route.id || '';
      if (!sid) break;
      const label = String(document.getElementById('config-account-label')?.value || '').trim();
      if (!label) { toast('Account label is required', 'err'); break; }
      if (!/^[A-Za-z0-9_.-]{1,60}$/.test(label) || label === 'default') { toast('Use letters, numbers, _, . or - for the label', 'err'); break; }
      const role = String(document.getElementById('config-account-role')?.value || '').trim();
      const username = String(document.getElementById('config-account-username')?.value || '');
      const password = String(document.getElementById('config-account-password')?.value || '');
      const cookies = String(document.getElementById('config-account-cookies')?.value || '').trim();
      const headers = {};
      for (const line of String(document.getElementById('config-account-headers')?.value || '').split(/\r?\n/)) {
        const i = line.indexOf(':');
        if (i > 0) { const k = line.slice(0, i).trim(); const v = line.slice(i + 1).trim(); if (k && v) headers[k] = v; }
      }
      const existing = (state.scan?.config?.accounts || []).filter((a) => a && a.label !== label).map((a) => ({ label: a.label, role: a.role || '', keepExisting: true }));
      const accounts = [...existing, { label, role, username, password, cookies, headers }];
      try {
        const res = await api('PATCH', `/api/scans/${encodeURIComponent(sid)}/config`, { accounts });
        applyScanConfigResponse(sid, res);
        toast(`Account "${label}" saved`, 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Account save failed: ${err.message}`, 'err'); }
      break;
    }
    case 'remove-account-config': {
      const sid = state.scan?.id || state.route.id || '';
      const label = String(el.dataset.label || '').trim();
      if (!sid || !label) break;
      const accounts = (state.scan?.config?.accounts || []).filter((a) => a && a.label !== label).map((a) => ({ label: a.label, role: a.role || '', keepExisting: true }));
      try {
        const res = await api('PATCH', `/api/scans/${encodeURIComponent(sid)}/config`, { accounts });
        applyScanConfigResponse(sid, res);
        toast(`Account "${label}" removed`, 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Remove account failed: ${err.message}`, 'err'); }
      break;
    }
    case 'save-oob-config': {
      const sid = state.scan?.id || state.route.id || '';
      if (!sid) break;
      const oob = {};
      document.querySelectorAll('[data-oob-field]').forEach((f) => {
        const key = f.dataset.oobField;
        if (key === 'enabled') oob.enabled = f.checked;
        else if (key === 'server') oob.server = f.value;
        else if (key === 'token') { if (f.value) oob.token = f.value; }
        else if (key === 'waitSeconds') oob.waitSeconds = Number(f.value) || 15;
      });
      try {
        const res = await api('PATCH', `/api/scans/${encodeURIComponent(sid)}/config`, { oob });
        if (state.scan && state.scan.id === sid) {
          if (res.scan?.config) state.scan.config = res.scan.config;
          else {
            state.scan.config = state.scan.config || {};
            state.scan.config.oob = { ...(state.scan.config.oob || {}), ...oob, token: undefined };
          }
        }
        toast('OOB settings saved', 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`OOB settings failed: ${err.message}`, 'err'); }
      break;
    }
    case 'save-report-config': {
      const sid = state.scan?.id || state.route.id || '';
      const form = el.closest('.config-report-form');
      if (!sid || !form) break;
      const report = {};
      form.querySelectorAll('[data-report-field]').forEach((f) => {
        const key = f.dataset.reportField;
        report[key] = f.type === 'checkbox' ? f.checked : f.value;
      });
      try {
        const res = await api('PATCH', `/api/scans/${encodeURIComponent(sid)}/config`, { report });
        applyScanConfigResponse(sid, res);
        toast('Report configuration saved', 'ok');
        renderApp({ chrome: false });
      } catch (err) { toast(`Report configuration failed: ${err.message}`, 'err'); }
      break;
    }
    case 'copy-finding-md': {
      const d = state.ui.drawer;
      if (d?.finding) await copyText(buildFindingMarkdown(d.finding), 'Finding copied as Markdown');
      break;
    }
    case 'copy-code': {
      const block = el.closest('.md-code-block');
      const code = block ? block.querySelector('code') : null;
      if (!code) break;
      const original = el.querySelector('span')?.textContent || 'Copy';
      await copyText(code.textContent || '', 'Code copied');
      const label = el.querySelector('span');
      if (label) { label.textContent = 'Copied'; setTimeout(() => { label.textContent = original; }, 1500); }
      break;
    }
    case 'copy-inline-code': {
      await copyText(el.dataset.copy || '', 'Code copied');
      el.classList.add('copied');
      setTimeout(() => el.classList.remove('copied'), 900);
      break;
    }
    case 'open-scan':
      if (el.dataset.id) location.hash = `#/scan/${encodeURIComponent(el.dataset.id)}`;
      break;
    case 'start-demo': await startDemo(); break;
    case 'wizard-next': {
      if (!state.newScan) break;
      const err = validateWizardStep(state.newScan, state.newScan.step || 1);
      if (err) { state.newScan.error = err; renderApp(); break; }
      state.newScan.error = '';
      state.newScan.step = Math.min(5, (state.newScan.step || 1) + 1);
      renderApp();
      break;
    }
    case 'wizard-back':
      if (state.newScan) { state.newScan.error = ''; state.newScan.step = Math.max(1, (state.newScan.step || 1) - 1); renderApp(); }
      break;
    case 'wizard-goto': {
      if (!state.newScan) break;
      const target = Math.min(5, Math.max(1, Number(el.dataset.step) || 1));
      let bad = '';
      for (let st = 1; st < target; st++) { const err = validateWizardStep(state.newScan, st); if (err) { bad = err; state.newScan.step = st; break; } }
      state.newScan.error = bad;
      if (!bad) state.newScan.step = target;
      renderApp();
      break;
    }
    case 'use-demo-target':
      if (state.newScan) { state.newScan.target = location.origin + '/demo/'; state.newScan.error = ''; renderApp(); const inp = document.getElementById('target-input'); if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); } }
      break;
    case 'use-demo-auth':
      if (state.newScan) {
        const da = state.config?.demoAuth || { apiLoginUrl: '/demo/api/login', username: 'analyst', password: 'analyst123' };
        state.newScan.auth = {
          ...state.newScan.auth,
          mode: 'api-json', loginUrl: da.apiLoginUrl || '/demo/api/login', username: da.username, password: da.password,
          usernameField: 'username', passwordField: 'password', tokenField: '', successUrlIncludes: '',
          usernameSelector: '', passwordSelector: '', submitSelector: '', headersText: '', cookies: '',
          allowProbes: true,
        };
        if (!String(state.newScan.target || '').trim()) state.newScan.target = location.origin + '/demo/';
        state.newScan.error = '';
        renderApp();
        toast('Demo login configured — credentials apply only to the bundled demo target', 'info');
      }
      break;
    case 'set-mode': setMode(el.dataset.mode); break;
    case 'set-preset': setPreset(el.dataset.preset, el.dataset.scope); break;
    case 'test-provider': await testProvider(el.dataset.scope); break;
    case 'fetch-models': {
      const scope = el.dataset.scope || 'llmp';
      const p = providerScopeObject(scope);
      if (!p) break;
      if (!String(p.baseUrl || '').trim()) { toast('Set the Base URL first', 'err'); break; }
      state.ui.modelsLoading = scope;
      renderApp({ chrome: false });
      try {
        const res = await api('POST', '/api/provider/models', { wire: p.wire, baseUrl: String(p.baseUrl || '').trim(), apiKey: p.apiKey || '', headers: parseHeaders(p.headersText), authStyle: p.authStyle });
        state.ui.models = { scope, list: res.models || [], error: res.ok ? '' : (res.error || 'Could not load models'), endpoint: res.endpoint || '' };
        if (res.ok && (res.models || []).length) {
          if (!String(p.model || '').trim()) p.model = res.models[0];
          toast(`Loaded ${res.models.length} model(s)`, 'ok');
        } else {
          toast(`Model list failed: ${String(res.error || 'unknown error').slice(0, 160)}`, 'err');
        }
      } catch (err) {
        state.ui.models = { scope, list: [], error: err.message, endpoint: '' };
        toast(`Model list failed: ${err.message}`, 'err');
      } finally {
        state.ui.modelsLoading = '';
        renderApp({ chrome: false });
      }
      break;
    }
    case 'llm-add': {
      state.llmEditing = newLlmProfile({ _isNew: true, label: '', presetId: 'custom' });
      state.llmTestResult = null;
      state.ui.models = null;
      renderApp({ chrome: false });
      requestAnimationFrame(() => { const ed = document.querySelector('.llm-editor'); if (ed) ed.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); });
      break;
    }
    case 'llm-edit': {
      const p = llmProfileById(el.dataset.id);
      if (!p) break;
      state.llmEditing = { ...p, _isNew: false };
      const cur = state.llmStatus?.[p.id];
      state.llmTestResult = cur?.state === 'connected' ? { ok: true, model: p.model, wire: p.wire, latencyMs: cur.latencyMs, endpoint: cur.endpoint || '', sample: '' } : null;
      state.ui.models = null;
      renderApp({ chrome: false });
      requestAnimationFrame(() => { const ed = document.querySelector('.llm-editor'); if (ed) ed.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); });
      break;
    }
    case 'llm-cancel-edit':
      state.llmEditing = null;
      state.llmTestResult = null;
      state.llmTestingId = '';
      state.ui.models = null;
      renderApp({ chrome: false });
      break;
    case 'llm-save': {
      const ed = state.llmEditing;
      if (!ed || state.llmSaving) break;
      const baseUrl = String(ed.baseUrl || '').trim();
      const model = String(ed.model || '').trim();
      if (!baseUrl) { toast('Base URL is required', 'err'); break; }
      try {
        const u = new URL(baseUrl);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') { toast('Base URL must use http:// or https://', 'err'); break; }
      } catch { toast('Base URL is not a valid URL', 'err'); break; }
      if (!model) { toast('Model is required — use Load models or type a model name', 'err'); break; }
      state.llmSaving = true;
      const clean = { ...ed, baseUrl, model };
      delete clean._isNew;
      delete clean.requiresAuth;
      const idx = (state.llmProfiles || []).findIndex((p) => p.id === clean.id);
      if (idx >= 0) state.llmProfiles[idx] = clean; else state.llmProfiles.push(clean);
      if (!state.llmActiveId) state.llmActiveId = clean.id;
      saveLlmState();
      state.llmEditing = null;
      state.llmTestResult = null;
      state.ui.models = null;
      state.llmSaving = false;
      renderApp({ chrome: false });
      toast('Connection saved — testing…', 'info');
      await testLlmProfile(clean.id, { silent: false });
      if (state.llmStatus?.[clean.id]?.state === 'connected' && (!state.llmActiveId || state.llmActiveId === clean.id)) {
        state.llmActiveId = clean.id;
        saveLlmState();
      }
      renderApp({ chrome: true });
      break;
    }
    case 'llm-delete': {
      const id = el.dataset.id;
      const p = llmProfileById(id);
      if (!p) break;
      state.llmProfiles = (state.llmProfiles || []).filter((x) => x.id !== id);
      const nextStatus = { ...(state.llmStatus || {}) };
      delete nextStatus[id];
      state.llmStatus = nextStatus;
      if (state.llmActiveId === id) {
        const next = state.llmProfiles.find((x) => state.llmStatus?.[x.id]?.state === 'connected') || state.llmProfiles[0] || null;
        state.llmActiveId = next ? next.id : '';
      }
      for (const role of LLM_ROLES) if (state.llmRoleMap?.[role] === id) state.llmRoleMap[role] = '';
      if (state.llmEditing?.id === id) { state.llmEditing = null; state.llmTestResult = null; }
      saveLlmState();
      renderApp({ chrome: true });
      toast(`Removed ${p.label || p.model || 'connection'}`, 'info');
      break;
    }
    case 'llm-set-default': {
      const id = el.dataset.id;
      if (!llmProfileById(id)) break;
      state.llmActiveId = id;
      saveLlmState();
      renderApp({ chrome: true });
      toast('Default LLM updated', 'ok');
      break;
    }
    case 'llm-test': {
      const id = el.dataset.id;
      await testLlmProfile(id, { silent: false });
      refreshLlmUi();
      break;
    }
    case 'llm-test-all': {
      if (state.llmTestingAll) break;
      state.llmTestingAll = true;
      renderApp({ chrome: false });
      await bgTask(() => autoConnectLlms({ discover: false, silent: false }));
      break;
    }
    case 'llm-discover': {
      if (state.llmDiscovering) break;
      await bgTask(() => discoverLlmsInternal({ silent: false, refresh: true }));
      break;
    }
    case 'llm-add-discovered': {
      const d = (state.llmDiscovered || []).find((x) => x.id === el.dataset.id);
      if (!d) break;
      const base = String(d.baseUrl || '').replace(/\/+$/, '');
      let p = (state.llmProfiles || []).find((x) => String(x.baseUrl || '').replace(/\/+$/, '') === base);
      if (!p) {
        p = newLlmProfile({ id: d.id || undefined, label: d.label || 'Local LLM', wire: d.wire || 'openai', baseUrl: base, model: '', apiKey: '', presetId: 'custom', auto: false, requiresAuth: Boolean(d.requiresAuth) });
        state.llmProfiles.push(p);
        saveLlmState();
      }
      state.llmEditing = { ...p, _isNew: false };
      state.llmTestResult = null;
      state.ui.models = null;
      renderApp({ chrome: true });
      requestAnimationFrame(() => { const ed = document.querySelector('.llm-editor'); if (ed) ed.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); });
      break;
    }
    case 'launch-scan':
      await launchScan();
      break;
    case 'refresh-tools':
      state.toolsHealth = null;
      state.loadingTools = false;
      renderApp();
      break;
    case 'refresh-prompts':
      state.prompts = null;
      state.loadingPrompts = false;
      renderApp();
      break;
    case 'install-skill-md': {
      if (state.ui.skillInstalling) break;
      const ta = document.getElementById('skill-md-input');
      const markdown = ta ? ta.value : (state.ui.skillMarkdownDraft || '');
      if (!markdown.trim()) { toast('Paste a SKILL.md (frontmatter + workflow) first', 'err'); break; }
      state.ui.skillMarkdownDraft = markdown;
      state.ui.skillInstalling = true;
      try {
        const res = await api('POST', '/api/skills', { markdown });
        toast(`Installed skill: ${res.skill?.name || res.skill?.id || 'custom skill'}`, 'ok');
        state.ui.skillMarkdownDraft = '';
        state.config = await api('GET', '/api/config');
      } catch (err) {
        toast(`Skill install failed: ${err.message}`, 'err');
      } finally {
        state.ui.skillInstalling = false;
        renderApp({ chrome: false });
      }
      break;
    }
    case 'pick-skill-zip': {
      const inp = document.getElementById('skill-zip-input');
      if (inp) { inp.value = ''; inp.click(); }
      break;
    }
    case 'close-skill-form': {
      const ta = document.getElementById('skill-md-input');
      if (ta) state.ui.skillMarkdownDraft = ta.value;
      state.ui.skillFormOpen = false;
      renderApp({ chrome: false });
      break;
    }
    case 'open-skill-form': {
      state.ui.skillFormOpen = true;
      renderApp({ chrome: false });
      break;
    }
    case 'refresh-skills': {
      try {
        state.config = await api('GET', '/api/config');
        toast(`Skill library refreshed (${(state.config.skills || []).length} packs)`, 'ok');
      } catch (err) { toast(`Refresh failed: ${err.message}`, 'err'); }
      renderApp({ chrome: false });
      break;
    }
    case 'delete-skill': {
      const id = el.dataset.id || '';
      if (!id) break;
      if (typeof confirm === 'function' && !confirm(`Delete custom skill '${id}'?`)) break;
      try {
        await api('DELETE', `/api/skills/${encodeURIComponent(id)}`);
        toast(`Deleted custom skill: ${id}`, 'ok');
        state.config = await api('GET', '/api/config');
      } catch (err) { toast(`Delete failed: ${err.message}`, 'err'); }
      renderApp({ chrome: false });
      break;
    }
    case 'select-prompt':
      state.promptKey = el.dataset.key || 'global';
      renderApp();
      break;
    case 'save-prompt': {
      const key = el.dataset.key || 'global';
      const editor = document.getElementById('prompt-editor');
      if (!editor || state.promptSaving) break;
      state.promptSaving = true;
      try {
        const res = await api('PUT', '/api/prompts', { key, value: editor.value });
        state.prompts = { keys: res.keys, updatedAt: res.updatedAt, file: res.file };
        state.promptKey = key;
        if (state.promptDrafts) delete state.promptDrafts[key];
        toast(res.keys.find((k) => k.id === key)?.isCustom ? `Prompt override saved for ${key}` : `Prompt override cleared for ${key}`, 'ok');
      } catch (err) {
        toast(`Could not save prompt: ${err.message}`, 'err');
      } finally {
        state.promptSaving = false;
        renderApp();
      }
      break;
    }
    case 'reset-prompt': {
      const key = el.dataset.key || 'global';
      if (state.promptSaving) break;
      state.promptSaving = true;
      try {
        const res = await api('POST', '/api/prompts/reset', { key });
        state.prompts = { keys: res.keys, updatedAt: res.updatedAt, file: res.file };
        state.promptKey = key;
        if (state.promptDrafts) delete state.promptDrafts[key];
        toast(`${key} prompt reset to built-in`, 'info');
      } catch (err) {
        toast(`Could not reset prompt: ${err.message}`, 'err');
      } finally {
        state.promptSaving = false;
        renderApp();
      }
      break;
    }
    case 'cancel-scan':
      if (!state.scan) break;
      try { await api('POST', `/api/scans/${encodeURIComponent(state.scan.id)}/cancel`); toast('Cancellation requested', 'info'); } catch (err) { toast(err.message, 'err'); }
      break;
    case 'refresh-scan':
      if (state.scan) await openScan(state.scan.id);
      break;
    case 'continue-scan':
      await continueAssessment(el.dataset.id || state.scan?.id || '');
      break;
    case 'scan-tab':
      state.scanTab = el.dataset.tab || 'findings';
      renderApp();
      break;
    case 'settings-tab':
      state.settingsTab = el.dataset.tab || 'connections';
      renderApp({ chrome: false });
      break;
    case 'exploration-filter':
      state.exploration = { ...(state.exploration || {}), filter: el.dataset.filter || 'all', selected: '' };
      renderApp({ chrome: false });
      break;
    case 'exploration-node':
      state.exploration = { ...(state.exploration || {}), selected: el.dataset.id || '' };
      renderApp({ chrome: false });
      break;
    case 'exploration-zoom': {
      const cur = Number(state.exploration?.zoom) || 1;
      const dir = el.dataset.dir || '';
      const next = dir === 'in' ? Math.min(1.8, cur + 0.2) : dir === 'out' ? Math.max(0.6, cur - 0.2) : 1;
      state.exploration = { ...(state.exploration || {}), zoom: Math.round(next * 10) / 10 };
      renderApp({ chrome: false });
      break;
    }
    case 'scan-filter-sev':
      state.scanFilters.severity = el.dataset.sev || 'all';
      renderApp();
      break;
    case 'findings-filter-sev':
      state.findings.severity = el.dataset.sev || 'all';
      renderApp();
      break;
    case 'copy-report':
      if (state.scan) {
        try {
          const res = await fetch(`/api/scans/${encodeURIComponent(state.scan.id)}/export?inline=1`);
          await copyText(await res.text(), 'Markdown report copied');
        } catch (err) { toast(`Copy failed: ${err.message}`, 'err'); }
      }
      break;
    case 'refresh-swarm': await enterSwarm(); renderApp(); break;
    case 'send-scan-chat': {
      const id = el.dataset.id || state.scan?.id || '';
      const ta = document.getElementById('scan-chat-input');
      const text = ta ? ta.value : (state.chatDrafts[id] || '');
      await sendScanChat(id, text);
      break;
    }
    case 'scan-chat-quick': {
      const id = el.dataset.id || state.scan?.id || '';
      await sendScanChat(id, el.dataset.text || '');
      break;
    }
    case 'send-workspace-chat': {
      const ta = document.getElementById('workspace-chat-input');
      const text = ta ? ta.value : (state.workspaceChat.input || '');
      await sendWorkspaceChat(text);
      break;
    }
    case 'workspace-chat-quick':
      await sendWorkspaceChat(el.dataset.text || '');
      break;
    case 'open-workspace-history':
      await openWorkspaceHistory();
      break;
    case 'close-workspace-history':
      state.workspaceChat.historyOpen = false;
      renderApp({ chrome: false });
      break;
    case 'workspace-history-backdrop':
      if (e.target.closest('.cw-modal-card')) break;
      state.workspaceChat.historyOpen = false;
      renderApp({ chrome: false });
      break;
    case 'new-workspace-chat':
      await createWorkspaceChat();
      break;
    case 'select-workspace-chat':
      await loadWorkspaceChat(el.dataset.id || '');
      break;
    case 'delete-workspace-chat':
      await deleteWorkspaceChat(el.dataset.id || '');
      break;
    case 'save-settings':
      saveSettingsToDisk(state.settings);
      state.ui.savedFlash = true;
      toast('Settings saved', 'ok');
      renderApp();
      break;
    case 'reset-settings':
    case 'clear-preferences': {
      if (action === 'clear-preferences') {
        try { localStorage.removeItem(LS_KEY); localStorage.removeItem(LLM_KEY); } catch { }
        state.llmProfiles = [];
        state.llmStatus = {};
        state.llmActiveId = '';
        state.llmRoleMap = Object.fromEntries(LLM_ROLES.map((r) => [r, '']));
        state.llmDiscovered = [];
        state.llmEditing = null;
        state.llmTestResult = null;
        state.llmAutoConnectDone = false;
        state.ui.models = null;
      }
      state.settings = { provider: defaultProvider(), defaults: { ...DEFAULT_DEFAULTS } };
      saveSettingsToDisk(state.settings);
      state.ui.testResult = null;
      state.ui.savedFlash = action === 'reset-settings';
      toast(action === 'clear-preferences' ? 'Saved preferences and LLM connections cleared' : 'Default assessment options reset', 'info');
      renderApp({ chrome: true });
      break;
    }
    default: break;
  }
});

function handleBind(target) {
  if (!target || !target.dataset || !target.dataset.bind) return false;
  const scope = target.dataset.scope;
  let rootObj = null;
  if (scope === 'new') rootObj = state.newScan;
  else if (scope === 'settings') rootObj = state.settings.provider;
  else if (scope === 'llmp') rootObj = state.llmEditing;
  else if (scope === 'defaults') rootObj = state.settings.defaults;
  if (!rootObj) return true;
  const path = target.dataset.bind.split('.');
  let obj = rootObj;
  for (let i = 0; i < path.length - 1; i++) {
    if (!obj[path[i]] || typeof obj[path[i]] !== 'object') obj[path[i]] = {};
    obj = obj[path[i]];
  }
  const key = path[path.length - 1];
  let value;
  if (target.type === 'checkbox') value = target.checked;
  else if (target.type === 'number' || target.type === 'range') value = target.value === '' ? '' : Number(target.value);
  else value = target.value;
  obj[key] = value;
  if (scope === 'new' && target.dataset.bind === 'authorized') {
    const row = target.closest('.check-row');
    if (row) row.classList.toggle('checked', Boolean(value));
    const btn = document.querySelector('[data-action="launch-scan"]');
    if (btn) btn.disabled = !value || state.ui.launching;
  }
  return true;
}

document.addEventListener('input', (e) => {
  const t = e.target;
  if (!t || !t.dataset) return;
  if (t.dataset.bind) { handleBind(t); return; }
  if (t.id === 'prompt-editor') {
    if (!state.promptDrafts) state.promptDrafts = {};
    state.promptDrafts[state.promptKey || 'global'] = t.value;
    return;
  }
  if (t.id === 'skill-md-input') {
    state.ui.skillMarkdownDraft = t.value;
    return;
  }
  if (t.dataset && t.dataset.scanChatInput) {
    state.chatDrafts = { ...(state.chatDrafts || {}), [t.dataset.scanChatInput]: t.value };
    return;
  }
  if (t.id === 'workspace-chat-input') {
    state.workspaceChat.input = t.value;
    return;
  }
  if (t.id === 'finding-search') {
    state.findings.query = t.value;
    renderFindingsListOnly();
    return;
  }
  if (t.dataset.scanFilter === 'query') {
    state.scanFilters.query = t.value;
    renderScanFindingListOnly();
  }
});

document.addEventListener('change', async (e) => {
  const t = e.target;
  if (!t) return;
  if (t.id === 'plugin-file-input') {
    const file = t.files && t.files[0];
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) { toast('Plugin file is too large (max 4 MB)', 'err'); t.value = ''; return; }
    state.pluginUploading = true;
    renderApp({ chrome: false });
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = '';
      const chunk = 0x8000;
      for (let i = 0; i < bytes.length; i += chunk) binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
      const contentBase64 = btoa(binary);
      const overwrite = Boolean(document.getElementById('plugin-overwrite')?.checked);
      const res = await api('POST', '/api/plugins/upload', { filename: file.name, contentBase64, overwrite });
      state.pluginInfo = res.status || await api('GET', '/api/plugins');
      state.pluginDocs = state.pluginDocs || await api('GET', '/api/plugins/docs');
      toast(`Plugin installed: ${res.installed?.id || file.name}`, 'ok');
      state.config = await api('GET', '/api/config');
    } catch (err) {
      toast(`Plugin upload failed: ${err.message}`, 'err');
    } finally {
      state.pluginUploading = false;
      renderApp({ chrome: false });
    }
    return;
  }
  if (t.id === 'skill-zip-input') {
    const file = t.files && t.files[0];
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) { toast('Zip is too large (max 8 MB)', 'err'); t.value = ''; return; }
    state.ui.skillMarkdownDraft = document.getElementById('skill-md-input')?.value || state.ui.skillMarkdownDraft || '';
    state.ui.skillInstalling = true;
    renderApp({ chrome: false });
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = '';
      const chunk = 0x8000;
      for (let i = 0; i < bytes.length; i += chunk) binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
      const zipBase64 = btoa(binary);
      const res = await api('POST', '/api/skills/upload', { filename: file.name, zipBase64 });
      const names = (res.installed || []).map((s) => s.name || s.id).join(', ');
      toast(`Installed: ${names || 'skill'}${(res.errors || []).length ? ` (${res.errors.length} skipped)` : ''}`, 'ok');
      state.config = await api('GET', '/api/config');
    } catch (err) {
      toast(`Skill zip failed: ${err.message}`, 'err');
    } finally {
      state.ui.skillInstalling = false;
      renderApp({ chrome: false });
    }
    return;
  }
  if (t.hasAttribute && t.hasAttribute('data-wizard-llm-toggle') && state.newScan) {
    state.newScan.usePerRole = t.checked;
    state.newScan.error = '';
    renderApp({ chrome: false });
    return;
  }
  if (t.dataset && t.dataset.llmRole) {
    state.llmRoleMap = { ...(state.llmRoleMap || {}), [t.dataset.llmRole]: t.value || '' };
    saveLlmState();
    toast('Role model routing saved', 'ok');
    return;
  }
  if (t.dataset && t.dataset.wizardLlm === 'default' && state.newScan) {
    state.newScan.llmProfileId = t.value;
    state.newScan.error = '';
    renderApp({ chrome: false });
    return;
  }
  if (t.dataset && t.dataset.wizardRole && state.newScan) {
    state.newScan.llmRoleMap = { ...(state.newScan.llmRoleMap || {}), [t.dataset.wizardRole]: t.value || '' };
    state.newScan.error = '';
    return;
  }
  if (t.dataset && t.dataset.bind) {
    handleBind(t);
    if (t.dataset.bind === 'wire' || t.dataset.bind.endsWith('.wire')) {
      const scope = t.dataset.scope;
      const p = providerScopeObject(scope);
      if (p) {
        p.presetId = 'custom';
        if (scope === 'llmp') { state.llmTestResult = null; state.ui.models = null; } else { state.ui.testResult = null; }
        renderApp({ chrome: false });
      }
      return;
    }
    if (t.dataset.bind === 'auth.mode') {
      renderApp({ chrome: false });
      return;
    }
    return;
  }
  if (t.id === 'findings-scan-select') {
    state.findings.scanId = t.value;
    state.findings.severity = 'all';
    state.findings.category = 'all';
    state.findings.query = '';
    await enterFindings();
    renderApp();
    return;
  }
  if (t.id === 'findings-category') {
    state.findings.category = t.value;
    renderFindingsListOnly();
    return;
  }
  if (t.id === 'swarm-scan-select') {
    state.swarmScanId = t.value;
    await enterSwarm();
    renderApp({ chrome: false });
    return;
  }
  if (t.hasAttribute && t.hasAttribute('data-workspace-auth')) {
    state.workspaceChat.authorized = t.checked;
    if (state.route.name === 'chat') renderApp({ chrome: false });
    return;
  }
  if (t.id === 'workspace-scan-focus') {
    state.workspaceChat.focusId = t.value;
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && infoPop && !infoPop.hidden) { closeInfoPop(); return; }
  if (e.key === 'Escape' && state.ui.drawer) { closeDrawer(); return; }
  if (e.key === 'Enter' && !e.shiftKey && e.target && e.target.id === 'scan-chat-input') {
    e.preventDefault();
    const btn = document.querySelector('[data-action="send-scan-chat"]');
    if (btn && !btn.disabled) btn.click();
    return;
  }
  if (e.key === 'Enter' && !e.shiftKey && e.target && e.target.id === 'workspace-chat-input') {
    e.preventDefault();
    const btn = document.querySelector('[data-action="send-workspace-chat"]');
    if (btn && !btn.disabled) btn.click();
    return;
  }
  if (e.key === 'Enter' || e.key === ' ') {
    const el = e.target.closest && e.target.closest('[data-action="open-finding"]');
    if (el) { e.preventDefault(); el.click(); }
  }
});

/* ==========================================================================
   Boot
   ========================================================================== */
async function init() {
  try {
    const [cfg, scansRes] = await Promise.all([api('GET', '/api/config'), api('GET', '/api/scans')]);
    state.config = cfg;
    state.scans = scansRes.scans || [];
  } catch (e) {
    appRoot.innerHTML = `<div class="boot-screen"><div class="boot-mark">${icon('alert', 40)}</div><div class="boot-text">Could not reach the WebAegis harness API: ${esc(e.message)}</div><div class="boot-text">Is the server running? Try refreshing the page.</div></div>`;
    return;
  }
  initLlmState();
  window.addEventListener('hashchange', handleRoute);
  state.route = parseRoute();
  if (state.route.name === 'scan') { openScan(state.route.id); }
  else if (state.route.name === 'findings') { renderApp(); enterFindings().then(() => { if (state.route.name === 'findings') renderApp({ chrome: false }); }); }
  else if (state.route.name === 'swarm') { renderApp(); enterSwarm().then(() => { if (state.route.name === 'swarm') renderApp({ chrome: false }); }); }
  else if (state.route.name === 'new') { initNewScan(); renderApp(); }
  else if (state.route.name === 'chat') { renderApp(); ensureWorkspaceChat().then(() => { if (state.route.name === 'chat') renderApp({ chrome: false }); }); }
  else if (state.route.name === 'settings') { renderApp(); }
  else { renderApp(); maybeLoadLatest(); }
  setTimeout(() => { bgTask(() => autoConnectLlms({ discover: true, silent: true })); }, 180);
}

init();
