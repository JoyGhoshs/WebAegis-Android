export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
export const SEV_COLORS = { critical: '#9a3f2f', high: '#a4641d', medium: '#92751e', low: '#416574', info: '#7c7366' };
export const CAT_LABELS = { secrets: 'Secrets', xss: 'XSS / Client-side', auth: 'Auth & Access', api: 'API Surface', config: 'Config & Infra', 'supply-chain': 'Supply Chain', endpoints: 'Endpoints', 'access-control': 'Access Control', logic: 'Business Logic' };
export const ROLE_ICONS = {
  coordinator: 'target', observer: 'radar', assessor: 'brain', validator: 'shield', exploiter: 'zap', judge: 'layers', developer: 'code', reviewer: 'eye', 'static-analyst': 'fileText',
  // legacy ids kept for persisted older scans
  recon: 'radar', secrets: 'key', xss: 'code', access: 'lock', auth: 'shield', logic: 'brain', api: 'server', synthesis: 'sparkles', lead: 'sparkles',
};

export function validationStateOf(f) {
  const st = f?.validation?.state;
  if (st) return st;
  return f?.verified ? 'confirmed' : 'unproven';
}
export function isValidFindingUi(f) {
  return validationStateOf(f) === 'confirmed' && f?.verified === true;
}
export function allScanFindings(scan) {
  const map = new Map();
  for (const f of [...(scan?.findings || []), ...(scan?.candidates || [])]) {
    if (f && !map.has(f.id)) map.set(f.id, f);
  }
  return [...map.values()];
}

export function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
export function safeHref(u) {
  return /^https?:\/\//i.test(String(u || '')) ? esc(u) : '#';
}
export function fmtTime(ts) {
  return new Date(ts).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
export function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
}
export function timeAgo(iso) {
  if (!iso) return '—';
  const diff = Math.max(0, Date.now() - new Date(iso).getTime());
  if (diff < 8000) return 'just now';
  if (diff < 60000) return `${Math.round(diff / 1000)}s ago`;
  if (diff < 3600000) return `${Math.round(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.round(diff / 3600000)}h ago`;
  return fmtDate(iso);
}
export function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / 1024 / 1024).toFixed(2)} MB`;
}
export function hostOf(url) {
  try { return new URL(url).host; } catch { return String(url || ''); }
}
export function shortTarget(scan) {
  if (!scan) return 'scan';
  try {
    const u = new URL(scan.target || scan.config?.target);
    return u.host + (u.pathname !== '/' ? u.pathname.replace(/\/$/, '') : '');
  } catch { return scan.target || 'scan'; }
}
export function truncMid(s, max = 78) {
  const v = String(s ?? '');
  if (v.length <= max) return v;
  return v.slice(0, Math.floor(max * 0.62)) + '…' + v.slice(-Math.floor(max * 0.3));
}
export function lines(text) {
  return String(text || '').split('\n').map((s) => s.trim()).filter(Boolean);
}
export function parseHeaders(text) {
  const raw = String(text || '').trim();
  if (!raw) return {};
  try {
    const o = JSON.parse(raw);
    if (o && typeof o === 'object' && !Array.isArray(o)) return o;
  } catch { /* fall through */ }
  const out = {};
  for (const line of raw.split('\n')) {
    const i = line.indexOf(':');
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}
export function sevRank(sev) { return ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 }[sev] || 0); }
export const PRIORITY_BY_SEVERITY = { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4', info: 'P5' };
export function priorityForFinding(f) {
  if (f?.priority && /^P[1-5]$/.test(String(f.priority))) return String(f.priority);
  if (f?.bounty?.priority && /^P[1-5]$/.test(String(f.bounty.priority))) return String(f.bounty.priority);
  return PRIORITY_BY_SEVERITY[f?.severity] || 'P5';
}
export function fmtNumber(n) {
  const v = Number(n) || 0;
  if (v >= 1000000) return `${(v / 1000000).toFixed(1)}M`;
  if (v >= 100000) return `${Math.round(v / 1000)}k`;
  return v.toLocaleString('en-US');
}
export function fmtTokens(n) { return fmtNumber(n); }

export const LS_KEY = 'webaegis.settings.v1';
export const LLM_KEY = 'webaegis.llms.v2';
export const LLM_ROLES = ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'static-analyst', 'developer', 'reviewer', 'judge'];
export const DEFAULT_DEFAULTS = { mode: 'swarm', maxPages: 20, maxDepth: 3, maxSteps: 10, swarmConcurrency: 3, maxLlmCalls: 64, useBrowser: true, headless: true, sourceMaps: true, deepScan: true, maxInteractions: 12, activeTools: true, maxToolRuns: 8, maxBrowserActions: 80, maxRequests: 80, probeLimit: 30, maxShellRuns: 60, customInstructions: '' };

export function newLlmProfile(overrides = {}) {
  return {
    id: overrides.id || `llm_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
    label: '', presetId: 'custom', wire: 'openai', baseUrl: '', model: '', apiKey: '',
    headersText: '', authStyle: 'x-api-key', temperature: 0.2, maxTokens: 2048, auto: false,
    ...overrides,
  };
}

export function loadLlmState() {
  const base = { profiles: [], activeId: '', roleMap: Object.fromEntries(LLM_ROLES.map((r) => [r, ''])) };
  try {
    const raw = JSON.parse(localStorage.getItem(LLM_KEY) || 'null');
    if (raw && typeof raw === 'object') {
      const profiles = Array.isArray(raw.profiles) ? raw.profiles.filter((p) => p && typeof p === 'object').map((p) => newLlmProfile(p)) : [];
      const ids = new Set(profiles.map((p) => p.id));
      const roleMap = { ...base.roleMap };
      if (raw.roleMap && typeof raw.roleMap === 'object') {
        for (const role of LLM_ROLES) {
          const id = String(raw.roleMap[role] || '');
          roleMap[role] = ids.has(id) ? id : '';
        }
      }
      return { profiles, activeId: ids.has(raw.activeId) ? raw.activeId : '', roleMap };
    }
  } catch { }
  return base;
}

export function saveLlmState() {
  try {
    localStorage.setItem(LLM_KEY, JSON.stringify({ profiles: state.llmProfiles || [], activeId: state.llmActiveId || '', roleMap: state.llmRoleMap || {} }));
  } catch { }
}

export function llmProfileById(id) {
  return (state.llmProfiles || []).find((p) => p.id === id) || null;
}

export function defaultProvider() {
  return { presetId: 'openai', wire: 'openai', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini', apiKey: '', headersText: '', temperature: 0.2, maxTokens: 2048 };
}
export function newLlmEditing(overrides = {}) {
  return newLlmProfile(overrides);
}
export function loadSettings() {
  try {
    const raw = JSON.parse(localStorage.getItem(LS_KEY) || 'null');
    if (raw && typeof raw === 'object') {
      return { provider: { ...defaultProvider(), ...(raw.provider || {}) }, defaults: { ...DEFAULT_DEFAULTS, ...(raw.defaults || {}) } };
    }
  } catch { }
  return { provider: defaultProvider(), defaults: { ...DEFAULT_DEFAULTS } };
}
export function saveSettingsToDisk(settings) {
  try { localStorage.setItem(LS_KEY, JSON.stringify(settings)); } catch { }
}

export const state = {
  config: null,
  scans: [],
  scan: null,
  es: null,
  route: { name: 'overview', id: '' },
  settings: loadSettings(),
  settingsTab: 'connections',
  newScan: null,
  scanTab: 'findings',
  scanFilters: { severity: 'all', query: '' },
  findings: { scanId: '', severity: 'all', category: 'all', query: '' },
  findingsScan: null,
  findingsCache: new Map(),
  swarmScanId: '',
  swarmScan: null,
  latestDetail: null,
  loadingLatest: false,
  loadingScan: false,
  reportPreview: { id: '', text: '', loading: false },
  prompts: null,
  lessons: null,
  loadingLessons: false,
  pluginInfo: null,
  pluginDocs: null,
  loadingPlugins: false,
  pluginUploading: false,
  promptKey: 'global',
  promptDrafts: {},
  loadingPrompts: false,
  promptSaving: false,
  llmProfiles: [],
  llmStatus: {},
  llmActiveId: '',
  llmRoleMap: Object.fromEntries(LLM_ROLES.map((r) => [r, ''])),
  llmModels: {},
  llmDiscovered: [],
  llmDiscovering: false,
  llmAutoConnectDone: false,
  llmEditing: null,
  llmTestResult: null,
  llmTestingId: '',
  llmTestingAll: false,
  llmSaving: false,
  pageScroll: {},
  chatDrafts: {},
  chatSending: {},
  exploration: { filter: 'all', selected: '', zoom: 1 },
  workspaceChat: { messages: [], chats: [], chatId: '', historyOpen: false, historyLoading: false, loading: false, authorized: false, error: '', loaded: false, input: '' },
  ui: { drawer: null, revealSecret: false, testResult: null, testing: false, launching: false, savedFlash: false, bgPending: 0, models: null, modelsLoading: '' },
  scheduled: false,
  callbacks: {},
};

export async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body !== undefined ? { 'content-type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { data = null; }
  // Session expired or signed out: go back to the login page.
  if (res.status === 401 && data?.login) {
    window.location.assign(data.login);
    throw new Error('Session expired. Please sign in again.');
  }
  if (!res.ok) throw new Error(data?.error || data?.message || `Request failed (${res.status})`);
  return data;
}

export function toast(message, type = 'info') {
  const root = document.getElementById('toasts');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  const iconPath = type === 'ok'
    ? '<path d="M4 12.5l5 5L20 6.5"/>'
    : type === 'err'
      ? '<path d="M12 3l10 18H2L12 3z"/><path d="M12 10v5M12 18h.01"/>'
      : '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>';
  el.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${iconPath}</svg><div>${esc(message)}</div>`;
  root.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity .25s ease';
    setTimeout(() => el.remove(), 260);
  }, 4200);
}
