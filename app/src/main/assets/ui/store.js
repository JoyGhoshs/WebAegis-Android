import {
  state, api, esc, parseHeaders, loadLlmState, saveLlmState, llmProfileById, newLlmProfile, allScanFindings, shortTarget,
} from '/core.js';

export { state, api };

export const ui = {
  route: { name: 'home', id: '', tab: '' },
  sheet: null,
  expanded: new Set(),
  findingView: 'verified',
  scanSeverity: 'all',
  scanQuery: '',
  scanFilter: 'all',
  findingId: '',
  reveal: false,
  setup: null,
  busy: new Set(),
  online: true,
  mapFilter: 'all',
  mapZoom: 0.8,
  skillDraft: '',
  skillQuery: '',
  pluginOverwrite: false,
  modelList: null,
  modelQuery: '',
  chatHistory: false,
  revealed: new Set(),
};

let draw = () => {};
let queued = false;

export function onRender(callback) {
  draw = callback;
}

export function render() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => {
    queued = false;
    draw();
  });
}

export function go(path) {
  const hash = `#/${path}`;
  if (location.hash === hash) render();
  else location.replace(hash);
}

export function notify(message, tone = 'info') {
  const root = document.getElementById('notices');
  const node = document.createElement('div');
  node.className = `notice notice-${tone}`;
  node.innerHTML = `<p>${esc(message)}</p>`;
  while (root.children.length > 1) root.firstChild.remove();
  root.appendChild(node);
  setTimeout(() => node.classList.add('leaving'), 3600);
  setTimeout(() => node.remove(), 3900);
}

export async function attempt(key, label, work) {
  if (ui.busy.has(key)) return undefined;
  ui.busy.add(key);
  render();
  try {
    return await work();
  } catch (error) {
    notify(`${label}: ${error.message || error}`, 'bad');
    return undefined;
  } finally {
    ui.busy.delete(key);
    render();
  }
}

export function openSheet(sheet) {
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  ui.sheet = sheet;
  render();
}

export function closeSheet(result = null) {
  const sheet = ui.sheet;
  ui.sheet = null;
  ui.reveal = false;
  sheet?.resolve?.(result);
  render();
}

export function confirmAction({ title, text, confirm, danger = false, input = '' }) {
  return new Promise((resolve) => openSheet({ type: 'confirm', title, text, confirm, danger, input, value: '', resolve }));
}

export async function copy(text, label = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const node = document.createElement('textarea');
    node.value = text;
    node.style.position = 'fixed';
    node.style.opacity = '0';
    document.body.appendChild(node);
    node.select();
    const copied = document.execCommand('copy');
    node.remove();
    if (!copied) {
      notify('Copying is not available', 'bad');
      return;
    }
  }
  notify(label, 'good');
}

export async function refreshScans() {
  try {
    const result = await api('GET', '/api/scans');
    state.scans = result.scans || [];
    ui.online = true;
  } catch {
    ui.online = false;
  }
  render();
}

export function cachedScan(id) {
  if (state.scan?.id === id) return state.scan;
  return state.findingsCache.get(id) || null;
}

export async function fetchScan(id) {
  const result = await api('GET', `/api/scans/${encodeURIComponent(id)}`);
  state.findingsCache.set(id, result.scan);
  if (state.scan?.id === id) state.scan = result.scan;
  render();
  return result.scan;
}

const APPEND = { probe: 'probes', tool_run: 'toolRuns', interaction: 'interactions', browser_action: 'browserActions' };
const UNIQUE = {
  page: ['pages', 'url'], script: ['scripts', 'id'], shell_run: ['shellRuns', 'id'], research: ['research', 'id'],
  http_request: ['requests', 'id'], capacity: ['capacityAdjustments', 'id'], blackboard: ['blackboard', 'id'],
  chat: ['chat', 'id'], screenshot: ['screenshots', 'id'],
};
const REPLACE = { stats: 'stats', endpoints: 'endpoints', findings: 'findings', leads: 'leads', plan: 'plan', usage: 'usage' };
const SURFACE = ['pages', 'scripts', 'sourceMaps', 'storage', 'cookies', 'headers', 'crawlerMode', 'warnings', 'forms', 'apiSamples', 'authStatus', 'interactions'];
const OTHER_EVENTS = ['stage', 'log', 'kb', 'surface', 'agent', 'finding', 'finding_update', 'scan', 'scope', 'config'];

function upsert(list, item, insert = true) {
  const next = [...(list || [])];
  const index = next.findIndex((entry) => entry.id === item.id);
  if (index >= 0) next[index] = item;
  else if (insert) next.push(item);
  return next;
}

function applyEvent(type, value) {
  const scan = state.scan;
  if (APPEND[type]) {
    scan[APPEND[type]] = [...(scan[APPEND[type]] || []), value];
  } else if (UNIQUE[type]) {
    const [name, id] = UNIQUE[type];
    const list = scan[name] || [];
    if (value && !list.some((entry) => entry[id] === value[id])) scan[name] = [...list, value];
  } else if (REPLACE[type]) {
    scan[REPLACE[type]] = value;
  } else if (type === 'log') {
    scan.logs = [...(scan.logs || []), value].slice(-500);
  } else if (type === 'stage' || type === 'scan') {
    for (const name of ['status', 'stage', 'progress', 'stats', 'error']) {
      if (value[name] !== undefined && value[name] !== null) scan[name] = value[name];
    }
  } else if (type === 'kb') {
    scan.kbReferences = [...(scan.kbReferences || []), { query: value.query, agent: value.agent, results: value.results || [], at: new Date().toISOString() }];
  } else if (type === 'surface') {
    for (const name of SURFACE) if (value[name]) scan[name] = value[name];
  } else if (type === 'agent') {
    scan.agents = upsert(scan.agents, value);
  } else if (type === 'finding') {
    scan.findings = upsert(scan.findings, value);
  } else if (type === 'finding_update') {
    scan.findings = upsert(scan.findings, value, false);
    scan.candidates = upsert(scan.candidates, value, false);
  } else if (type === 'scope' || type === 'config') {
    mergeConfig(scan, value);
  }
}

export function mergeConfig(scan, value) {
  scan.config = scan.config || {};
  for (const name of ['scopeInclude', 'scopeExclude', 'accounts']) {
    if (Array.isArray(value[name])) scan.config[name] = value[name];
  }
  if (value.report && typeof value.report === 'object') scan.config.report = value.report;
  if (Array.isArray(value.scopeChanges)) scan.scopeChanges = value.scopeChanges;
  state.reportPreview = { id: '', text: '', loading: false };
}

export function closeStream() {
  state.es?.close();
  state.es = null;
}

function connect(id) {
  closeStream();
  const stream = new EventSource(`/api/scans/${encodeURIComponent(id)}/stream`);
  state.es = stream;
  const listen = (type, handler) => stream.addEventListener(type, (event) => {
    if (state.scan?.id !== id || state.es !== stream) return;
    let value = {};
    try {
      value = JSON.parse(event.data);
    } catch {
      return;
    }
    handler(value);
    render();
  });
  listen('snapshot', (value) => {
    state.scan = value;
    state.findingsCache.set(id, value);
  });
  for (const type of [...Object.keys(APPEND), ...Object.keys(UNIQUE), ...Object.keys(REPLACE), ...OTHER_EVENTS]) {
    listen(type, (value) => applyEvent(type, value));
  }
  listen('done', async (value) => {
    closeStream();
    try {
      await fetchScan(id);
    } catch {
      ui.online = false;
    }
    await refreshScans();
    if (value.status === 'complete') notify('Assessment complete', 'good');
    else if (value.status === 'error') notify('Assessment failed', 'bad');
    else if (value.status === 'cancelled') notify('Assessment cancelled');
  });
}

export async function openScan(id, force = false) {
  if (state.scan?.id === id && !force) return;
  if (state.scan?.id !== id) {
    closeStream();
    state.scan = state.findingsCache.get(id) || null;
    state.reportPreview = { id: '', text: '', loading: false };
    ui.scanSeverity = 'all';
    ui.scanQuery = '';
    ui.findingView = 'verified';
    ui.setup = null;
    ui.mapFilter = 'all';
  }
  ui.scanMissing = '';
  ui.scanWanted = id;
  render();
  try {
    const scan = await fetchScan(id);
    if (ui.scanWanted !== id) return;
    state.scan = scan;
    if (scan.status === 'running' || scan.status === 'queued') connect(id);
  } catch (error) {
    if (ui.scanWanted === id) ui.scanMissing = error.message;
  }
  render();
}

export function leaveScan() {
  closeStream();
  ui.scanWanted = '';
  state.scan = null;
}

export async function deleteScan(id) {
  const summary = state.scans.find((scan) => scan.id === id);
  const accepted = await confirmAction({
    title: 'Delete assessment',
    text: `${summary ? shortTarget(summary) : 'This assessment'} will be removed with its findings, history and report. This cannot be undone.`,
    confirm: 'Delete',
    danger: true,
  });
  if (!accepted) return;
  await attempt(`delete-${id}`, 'Could not delete', async () => {
    if (summary && (summary.status === 'running' || summary.status === 'queued')) {
      await api('POST', `/api/scans/${encodeURIComponent(id)}/cancel`).catch(() => {});
    }
    for (let tries = 0; ; tries += 1) {
      try {
        await api('DELETE', `/api/scans/${encodeURIComponent(id)}`);
        break;
      } catch (error) {
        if (tries > 9 || !/cancel the running scan/i.test(error.message)) throw error;
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
    }
    if (state.scan?.id === id) leaveScan();
    state.findingsCache.delete(id);
    if (state.findings.scanId === id) state.findings.scanId = '';
    if (state.workspaceChat.focusId === id) state.workspaceChat.focusId = '';
    await refreshScans();
    notify('Assessment deleted');
    if (ui.route.name === 'scan' && ui.route.id === id) go('scans');
  });
}

export function findFinding(scanId, findingId) {
  return allScanFindings(cachedScan(scanId)).find((finding) => finding.id === findingId) || null;
}

export function replaceFinding(scanId, updated) {
  for (const scan of new Set([state.scan, state.findingsCache.get(scanId)])) {
    if (scan?.id !== scanId) continue;
    scan.findings = upsert(scan.findings, updated, false);
    scan.candidates = upsert(scan.candidates, updated, false);
  }
}

export function initModels() {
  const saved = loadLlmState();
  state.llmProfiles = saved.profiles;
  state.llmActiveId = saved.activeId;
  state.llmRoleMap = saved.roleMap;
}

export function activeModel() {
  return llmProfileById(state.llmActiveId) || state.llmProfiles.find((profile) => modelStatus(profile.id).state === 'connected') || state.llmProfiles[0] || null;
}

export function modelStatus(id) {
  return state.llmStatus[id] || { state: 'idle' };
}

export function modelName(profile) {
  return profile ? profile.label || profile.model || profile.baseUrl || 'AI model' : 'No AI model';
}

function modelPayload(profile) {
  return {
    id: profile.id,
    label: modelName(profile),
    wire: profile.wire === 'anthropic' ? 'anthropic' : 'openai',
    baseUrl: String(profile.baseUrl || '').trim(),
    model: String(profile.model || '').trim(),
    apiKey: profile.apiKey || '',
    headers: parseHeaders(profile.headersText),
    authStyle: profile.authStyle || 'x-api-key',
    temperature: Number(profile.temperature) || 0.2,
    maxTokens: Number(profile.maxTokens) || 2048,
  };
}

export function agentPayload(mode) {
  const active = activeModel();
  if (!active || !String(active.baseUrl || '').trim() || !String(active.model || '').trim()) return null;
  const routed = Object.entries(state.llmRoleMap).filter(([, id]) => id && llmProfileById(id));
  const used = new Set([active.id, ...routed.map(([, id]) => id)]);
  const payload = {
    provider: modelPayload(active),
    providers: state.llmProfiles.filter((profile) => used.has(profile.id)).map(modelPayload),
    roleProviders: Object.fromEntries(routed),
  };
  return mode ? { ...payload, mode } : payload;
}

export async function requireModel() {
  const payload = agentPayload();
  if (payload) return true;
  const accepted = await confirmAction({
    title: 'AI model required',
    text: 'This action runs agents and requires a configured AI model.',
    confirm: 'Open AI models',
  });
  if (accepted) go('settings/models');
  return false;
}

export async function loadModels(profile) {
  return api('POST', '/api/provider/models', {
    wire: profile.wire,
    baseUrl: String(profile.baseUrl || '').trim(),
    apiKey: profile.apiKey || '',
    headers: parseHeaders(profile.headersText),
    authStyle: profile.authStyle,
  });
}

export async function testProfile(profile) {
  const { label, id, ...payload } = modelPayload(profile);
  return api('POST', '/api/provider/test', payload);
}

export async function testModel(id, quiet = false) {
  const profile = llmProfileById(id);
  if (!profile) return;
  state.llmStatus = { ...state.llmStatus, [id]: { state: 'testing' } };
  render();
  let status;
  try {
    const result = await testProfile(profile);
    status = result.ok
      ? { state: 'connected', latencyMs: result.latencyMs, endpoint: result.endpoint || '' }
      : { state: 'error', error: result.error || 'Connection failed' };
  } catch (error) {
    status = { state: 'error', error: error.message };
  }
  state.llmStatus = { ...state.llmStatus, [id]: status };
  if (status.state === 'connected' && modelStatus(state.llmActiveId).state === 'error') {
    state.llmActiveId = id;
    saveLlmState();
  }
  if (!quiet) notify(status.state === 'connected' ? `${modelName(profile)} is connected` : `Connection failed: ${status.error}`, status.state === 'connected' ? 'good' : 'bad');
  render();
}

export function testAllModels() {
  return Promise.all(state.llmProfiles.map((profile) => testModel(profile.id, true)));
}

export function saveModel(profile) {
  const { _isNew, ...clean } = profile;
  const index = state.llmProfiles.findIndex((entry) => entry.id === clean.id);
  if (index >= 0) state.llmProfiles[index] = clean;
  else state.llmProfiles.push(clean);
  if (!llmProfileById(state.llmActiveId)) state.llmActiveId = clean.id;
  saveLlmState();
}

export function removeModel(id) {
  state.llmProfiles = state.llmProfiles.filter((profile) => profile.id !== id);
  if (state.llmActiveId === id) state.llmActiveId = state.llmProfiles[0]?.id || '';
  for (const role of Object.keys(state.llmRoleMap)) if (state.llmRoleMap[role] === id) state.llmRoleMap[role] = '';
  saveLlmState();
}

export function setActiveModel(id) {
  state.llmActiveId = id;
  saveLlmState();
  render();
}

export function setRoleModel(role, id) {
  state.llmRoleMap = { ...state.llmRoleMap, [role]: id };
  saveLlmState();
}

export { newLlmProfile, saveLlmState, llmProfileById };
