import {
  state, api, esc, saveSettingsToDisk, defaultProvider, DEFAULT_DEFAULTS, LS_KEY, LLM_KEY, LLM_ROLES, shortTarget,
} from '/core.js';
import { initNewScan, buildScanPayload, validateWizardStep } from '/views-home.js';
import { buildFindingMarkdown } from '/drawer.js';
import { renderMarkdown } from '/markdown.js';
import { patch, icon } from '/m/dom.js';
import {
  ui, onRender, render, go, notify, attempt, openSheet, closeSheet, confirmAction, copy, refreshScans, cachedScan, fetchScan, openScan, leaveScan,
  deleteScan, findFinding, replaceFinding, mergeConfig, initModels, agentPayload, requireModel, loadModels, testProfile, testModel, testAllModels,
  saveModel, removeModel, setActiveModel, setRoleModel, newLlmProfile, llmProfileById, modelName, activeModel,
} from '/m/store.js';
import { homeView, scansView } from '/m/home.js';
import { scanView, setupState } from '/m/scan.js';
import { findingsView, findingPane, findingBody, findingFoot, visibleFindings } from '/m/finding.js';
import { createView } from '/m/create.js';
import { assistantView, historyPane, historyRows } from '/m/chat.js';
import { settingsIndex, settingsView } from '/m/settings.js';
import { mapNodeSheet, exportMap, zoomMap } from '/m/map.js';
import { pane, empty, button, iconButton, row, searchBox, skeleton, isRunning, scanPath, sentence, field, tag } from '/m/parts.js';

const NAV = [['home', 'Home', 'home'], ['scans', 'Assessments', 'scans'], ['findings', 'Findings', 'findings'], ['chat', 'Assistant', 'chat'], ['settings', 'Settings', 'settings']];
const ROOTS = new Set(NAV.map(([name]) => name));
const appRoot = document.getElementById('app');
const sheetRoot = document.getElementById('sheet');
const scrolls = new Map();
let booted = false;
let bootError = '';
let shownSheet = null;

function parseRoute() {
  const [name = 'home', id = '', tab = ''] = location.hash.replace(/^#\/?/, '').split('/').map(decodeURIComponent);
  if (name === 'scan' && id) return { name, id, tab: tab || 'overview' };
  if (name === 'new') return { name, id: '', tab: '' };
  return ROOTS.has(name) ? { name, id, tab: '' } : { name: 'home', id: '', tab: '' };
}

function navigation() {
  const { name } = ui.route;
  const active = name === 'scan' || name === 'new' ? 'scans' : name;
  const running = state.scans.some(isRunning);
  return `<nav class="nav" data-key="nav" aria-label="Main">${NAV.map(([id, label, glyph]) => `<button type="button" class="${active === id ? 'on' : ''}" data-action="open" data-path="${id}"${active === id ? ' aria-current="page"' : ''}><span class="nav-icon">${icon(glyph, 23)}${id === 'scans' && running ? '<i></i>' : ''}</span><span>${label}</span></button>`).join('')}</nav>`;
}

function panes() {
  const { name, id, tab } = ui.route;
  if (name === 'new') return createView();
  if (name === 'scan') return ui.wide ? scansView(id) + scanView(id, tab) : scanView(id, tab);
  if (name === 'scans') {
    if (!ui.wide || !state.scans.length) return scansView();
    return scansView() + pane({ key: 'scan-none', title: '', body: empty('No assessment selected', 'Select an assessment to view its results.') });
  }
  if (name === 'findings') {
    if (!ui.wide || !state.scans.length) return findingsView();
    const finding = findFinding(state.findings.scanId, ui.findingId);
    return findingsView() + findingPane(finding, state.findings.scanId);
  }
  if (name === 'chat') return ui.wide ? historyPane() + assistantView() : assistantView();
  if (name === 'settings') {
    if (!ui.wide) return id ? settingsView(id) : settingsIndex();
    const section = id || 'models';
    const parent = section === 'model' ? 'models' : section.startsWith('prompt-') ? 'prompts' : section;
    return settingsIndex(parent) + settingsView(section);
  }
  return homeView();
}

function sheetParts(sheet) {
  if (sheet.type === 'finding') {
    const finding = findFinding(sheet.scan, sheet.id);
    return finding
      ? { title: 'Finding', side: true, body: findingBody(finding, sheet.scan), foot: findingFoot(finding, sheet.scan) }
      : { title: 'Finding', side: true, body: cachedScan(sheet.scan) ? empty('Finding not available', 'It may have been removed.') : skeleton(3) };
  }
  if (sheet.type === 'node') return { side: true, ...mapNodeSheet(state.scan, sheet.id) };
  if (sheet.type === 'confirm') {
    return {
      title: sheet.title,
      body: `<p>${esc(sheet.text)}</p>${sheet.input ? `<div class="form">${field(sheet.input, 'sheet.value', sheet.value)}</div>` : ''}`,
      foot: `<footer class="foot">${button('Cancel', 'sheet-close')}${button(sheet.confirm, 'sheet-confirm', { kind: sheet.danger ? 'danger-solid' : 'primary' })}</footer>`,
    };
  }
  if (sheet.type === 'menu') {
    return { title: sheet.title, body: `<div class="rows flat">${sheet.items.map((item) => row({ title: esc(item.label), sub: esc(item.sub || ''), action: item.action, values: item.values || {}, tone: item.danger ? 'danger' : '', selected: item.selected })).join('')}</div>${sheet.links || ''}` };
  }
  if (sheet.type === 'history') return { title: 'Chats', body: historyRows() };
  if (sheet.type === 'models') {
    const words = ui.modelQuery.trim().toLowerCase();
    const list = (ui.modelList || []).filter((name) => name.toLowerCase().includes(words));
    return { title: 'Choose a model', body: `${searchBox('ui.modelQuery', ui.modelQuery, 'Search models')}${list.length ? `<div class="rows flat">${list.slice(0, 200).map((name) => row({ title: esc(name), mono: true, action: 'model-pick', values: { name }, selected: state.llmEditing?.model === name })).join('')}</div>` : empty('No matches', 'Refine the search term.')}` };
  }
  if (sheet.type === 'image') return { title: 'Screenshot', body: `<img class="full" src="${esc(sheet.url)}" alt="${esc(sheet.caption)}"><p class="note">${esc(sheet.caption)}</p>` };
  return { title: sheet.title, side: true, body: sheet.body, foot: sheet.foot || '' };
}

function sheetHtml() {
  const { sheet } = ui;
  if (!sheet) return '';
  const { title, body, foot = '', side = false } = sheetParts(sheet);
  return `<div class="backdrop" data-action="sheet-close"></div><section class="sheet${side ? ' sheet-tall' : ''}" data-key="sheet-${sheet.type}" role="dialog" aria-modal="true" aria-label="${esc(title)}" tabindex="-1"><header class="sheet-bar"><h2>${esc(title)}</h2>${iconButton('close', 'Close', 'sheet-close')}</header><div class="sheet-scroll" data-key="sheet-scroll-${esc(sheet.id || sheet.type)}">${body}</div>${foot}</section>`;
}

function keepScroll() {
  const kept = new Map();
  for (const node of appRoot.querySelectorAll('.scroll, .log-scroll')) {
    scrolls.set(node.dataset.key, node.scrollTop);
    kept.set(node, node.scrollHeight - node.scrollTop - node.clientHeight < 90);
  }
  return () => {
    for (const node of appRoot.querySelectorAll('.scroll, .log-scroll')) {
      const known = kept.has(node);
      if (node.dataset.stick) {
        if (!known || kept.get(node) || (ui.toBottom && node.matches('.scroll'))) node.scrollTop = node.scrollHeight;
      } else if (!known) {
        node.scrollTop = scrolls.get(node.dataset.key) || 0;
      }
    }
    ui.toBottom = false;
  };
}

function draw() {
  ui.wide = window.innerWidth >= 900;
  if (!booted) {
    patch(appRoot, bootError ? `<div class="boot">${empty('Engine not responding', bootError, button('Try again', 'boot', { kind: 'primary' }))}</div>` : '<div class="boot"><span class="spinner"></span></div>');
    return;
  }
  const root = ROOTS.has(ui.route.name) && !ui.route.id;
  const restore = keepScroll();
  patch(appRoot, `<div class="shell${root ? '' : ' shell-detail'}">${navigation()}<main class="stage${ui.wide ? ' stage-wide' : ''}">${panes()}</main></div>`);
  for (const node of appRoot.querySelectorAll('.composer textarea')) {
    node.style.height = 'auto';
    node.style.height = `${Math.min(node.scrollHeight, 160)}px`;
  }
  restore();
  const tab = appRoot.querySelector('.tabs .on');
  if (tab && ui.shownTab !== location.hash) tab.scrollIntoView({ block: 'nearest', inline: 'center' });
  ui.shownTab = location.hash;
  patch(sheetRoot, sheetHtml());
  if (ui.sheet && shownSheet !== ui.sheet) sheetRoot.querySelector('.sheet')?.focus({ preventScroll: true });
  shownSheet = ui.sheet;
  document.body.classList.toggle('has-sheet', Boolean(ui.sheet));
}

async function loadOnce(name, url, fallback) {
  if (state[name]) return;
  await attempt(`load-${name}`, 'Could not load', async () => {
    try {
      state[name] = await api('GET', url);
    } catch (error) {
      state[name] = fallback;
      throw error;
    }
  });
}

async function refreshConfig() {
  state.config = await api('GET', '/api/config');
}

async function loadTools() {
  await attempt('tools', 'Could not check the tools', async () => {
    state.toolsHealth = await api('GET', '/api/tools');
  });
}

async function loadReport(id) {
  if (state.reportPreview.id === id && (state.reportPreview.text || state.reportPreview.loading)) return;
  state.reportPreview = { id, text: '', loading: true };
  let text = '';
  try {
    const response = await fetch(`/api/scans/${encodeURIComponent(id)}/export?format=md&inline=1`);
    if (!response.ok) throw new Error(`The server answered ${response.status}`);
    text = await response.text();
  } catch (error) {
    text = `The preview is not available. ${error.message}`;
  }
  if (state.reportPreview.id !== id) return;
  state.reportPreview = { id, text, loading: false };
  render();
}

async function loadChat(id = '') {
  const chat = state.workspaceChat;
  try {
    const result = await api('GET', `/api/workspace/chat${id ? `?chatId=${encodeURIComponent(id)}` : ''}`);
    Object.assign(chat, { messages: result.messages || [], chatId: result.chatId || id, chats: result.chats || chat.chats, loaded: true, error: '' });
    if (Array.isArray(result.scans)) state.scans = result.scans;
  } catch (error) {
    chat.error = error.message;
  }
  ui.toBottom = true;
  render();
}

function pickFindingsScan(id = '') {
  const chosen = id || state.findings.scanId;
  const scan = state.scans.find((entry) => entry.id === chosen) || state.scans.find((entry) => entry.stats?.findings) || state.scans[0];
  if (!scan) return;
  if (state.findings.scanId !== scan.id) Object.assign(state.findings, { scanId: scan.id, severity: 'all', category: 'all', query: '' });
  fetchScan(scan.id).then(() => {
    if (ui.wide && !findFinding(scan.id, ui.findingId)) ui.findingId = visibleFindings().list[0]?.id || '';
    render();
  }).catch((error) => notify(`Could not load findings: ${error.message}`, 'bad'));
}

function prepare() {
  const { name, id, tab } = ui.route;
  if (name === 'scan') {
    openScan(id);
    if (tab === 'report' && state.scan?.id === id) loadReport(id);
  } else {
    leaveScan();
  }
  if (name === 'home') {
    const latest = state.scans.find((scan) => scan.stats?.findings);
    if (latest && !cachedScan(latest.id)) fetchScan(latest.id).catch(() => {});
  }
  if (name === 'findings') pickFindingsScan();
  if (name === 'new' && !state.newScan) initNewScan();
  if (name === 'chat' && !state.workspaceChat.loaded) loadChat(state.workspaceChat.chatId);
  if (name === 'settings') {
    loadOnce('lessons', '/api/lessons', { lessons: [], stats: {} });
    loadOnce('prompts', '/api/prompts', { keys: [] });
    if (id === 'plugins') {
      loadOnce('pluginDocs', '/api/plugins/docs', {});
      loadOnce('pluginInfo', '/api/plugins', { plugins: [], errors: [] });
    }
    if (id === 'tools') loadTools();
  }
}

function onRoute() {
  const next = parseRoute();
  const previous = ui.route;
  ui.route = next;
  if (ui.sheet) closeSheet();
  ui.revealed.clear();
  if (previous.name !== next.name || previous.id !== next.id) ui.expanded.clear();
  if (booted) prepare();
  render();
}

const BINDINGS = {
  new: () => state.newScan,
  llm: () => state.llmEditing,
  defaults: () => state.settings.defaults,
  findings: () => state.findings,
  chat: () => state.workspaceChat,
  prompts: () => state.promptDrafts,
  setup: () => ui.setup,
  sheet: () => ui.sheet,
  ui: () => ui,
};

function readControl(control) {
  if (control.type === 'checkbox') return control.checked;
  if (control.type === 'number') return control.value === '' ? '' : Number(control.value);
  return control.value;
}

function bind(control) {
  const [root, ...path] = control.dataset.bind.split('.');
  const value = readControl(control);
  if (control.dataset.bind === 'scanDraft') {
    if (state.scan) state.chatDrafts[state.scan.id] = value;
  } else if (root === 'roles') {
    setRoleModel(path[0], value);
  } else {
    let target = BINDINGS[root]?.();
    if (!target) return;
    for (const name of path.slice(0, -1)) target = target[name] ||= {};
    target[path.at(-1)] = value;
  }
  if (root === 'new' && state.newScan) state.newScan.error = '';
  if (root === 'llm') state.llmTestResult = null;
  if (root === 'defaults') saveSettingsToDisk(state.settings);
  if (control.dataset.bind === 'findings.scanId') {
    Object.assign(state.findings, { severity: 'all', category: 'all', query: '' });
    ui.findingId = '';
    pickFindingsScan(value);
  }
  if (control.dataset.live) render();
}

document.addEventListener('input', ({ target }) => {
  if (!target.dataset?.bind || target.nodeName === 'SELECT' || target.type === 'checkbox') return;
  bind(target);
  if (target.closest('.composer')) {
    target.style.height = 'auto';
    target.style.height = `${Math.min(target.scrollHeight, 160)}px`;
  }
});

document.addEventListener('change', ({ target }) => {
  if (target.id === 'file-plugin' || target.id === 'file-skill') {
    upload(target);
    return;
  }
  if (!target.dataset?.bind) return;
  if (target.type === 'number' && target.min !== '') {
    const number = target.value === '' ? Number(target.min) : Number(target.value);
    target.value = Math.min(Number(target.max), Math.max(Number(target.min), number));
  }
  bind(target);
});

async function upload(input) {
  const file = input.files?.[0];
  if (!file) return;
  const plugin = input.id === 'file-plugin';
  const limit = plugin ? 4 : 8;
  if (file.size > limit * 1024 * 1024) {
    input.value = '';
    notify(`The file is larger than ${limit} MB`, 'bad');
    return;
  }
  await attempt(plugin ? 'plugin' : 'skill', 'Could not add the file', async () => {
    const encoded = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',')[1] || '');
      reader.onerror = () => reject(new Error('The file could not be read'));
      reader.readAsDataURL(file);
    });
    if (plugin) {
      const result = await api('POST', '/api/plugins/upload', { filename: file.name, contentBase64: encoded, overwrite: ui.pluginOverwrite });
      state.pluginInfo = result.status || await api('GET', '/api/plugins');
      notify('Plugin added', 'good');
    } else {
      const result = await api('POST', '/api/skills/upload', { filename: file.name, zipBase64: encoded });
      const skipped = (result.errors || []).length;
      notify(`${(result.installed || []).length} added${skipped ? `, ${skipped} skipped` : ''}`, 'good');
    }
    await refreshConfig();
  });
  input.value = '';
}

async function patchConfig(key, body, message) {
  const { scan } = state;
  await attempt(key, 'Could not save', async () => {
    const result = await api('PATCH', `/api/scans/${encodeURIComponent(scan.id)}/config`, body);
    mergeConfig(scan, result);
    notify(message, 'good');
  });
}

async function startAgents(key, id, path, body, message) {
  if (!await requireModel()) return;
  await attempt(key, 'Could not start', async () => {
    await api('POST', `/api/scans/${encodeURIComponent(id)}/${path}`, body());
    if (ui.sheet) closeSheet();
    notify(message, 'good');
    if (state.scan?.id === id) await openScan(id, true);
    go(scanPath(id));
    refreshScans();
  });
}

async function sendChat(text) {
  const { scan } = state;
  const inScan = ui.route.name === 'scan';
  const chat = state.workspaceChat;
  const value = String(text ?? (inScan ? state.chatDrafts[scan?.id] : chat.input) ?? '').trim();
  if (!value || (inScan ? !scan || state.chatSending[scan.id] : chat.loading)) return;
  if (inScan && isRunning(scan)) {
    notify('Chat is available when the assessment is complete');
    return;
  }
  if (!await requireModel()) return;
  const list = inScan ? scan.chat || [] : chat.messages;
  const history = list.map(({ role, text: said }) => ({ role, text: said }));
  const own = { id: `local-${Date.now()}`, role: 'user', text: value, at: new Date().toISOString() };
  const setBusy = (busy) => {
    if (inScan) state.chatSending = { ...state.chatSending, [scan.id]: busy };
    else chat.loading = busy;
  };
  const setDraft = (draft) => {
    if (inScan) state.chatDrafts[scan.id] = draft;
    else chat.input = draft;
    const box = document.querySelector('.composer textarea');
    if (box) box.value = draft;
  };
  if (inScan) scan.chat = [...list, own];
  else Object.assign(chat, { messages: [...list, own], error: '' });
  setBusy(true);
  setDraft('');
  ui.toBottom = true;
  render();
  try {
    if (inScan) {
      const result = await api('POST', `/api/scans/${encodeURIComponent(scan.id)}/chat`, { message: value, history, ...agentPayload() });
      if (result.chat) scan.chat = result.chat;
      if (state.scan?.id === scan.id) await openScan(scan.id, true);
    } else {
      const focus = chat.focusId && !value.includes(chat.focusId) ? `\n\n[Selected assessment id: ${chat.focusId}]` : '';
      const result = await api('POST', '/api/workspace/chat', { message: value + focus, history, authorized: chat.authorized === true, chatId: chat.chatId || undefined, ...agentPayload() });
      Object.assign(chat, { messages: result.messages || chat.messages, chatId: result.chatId || chat.chatId, chats: result.chats || chat.chats });
      if ((result.actions || []).some((action) => action.type === 'created')) notify('Assessment started', 'good');
      else if ((result.actions || []).some((action) => action.type === 'continued')) notify('Assessment continued', 'good');
    }
    await refreshScans();
  } catch (error) {
    if (inScan) scan.chat = (scan.chat || []).filter((entry) => entry.id !== own.id);
    else chat.messages = chat.messages.filter((entry) => entry.id !== own.id);
    setDraft(value);
    notify(`The assistant could not answer: ${error.message}`, 'bad');
  } finally {
    setBusy(false);
    ui.toBottom = true;
    render();
  }
}

function stepError(step) {
  const message = validateWizardStep(state.newScan, step).replace(/^Step \d: /, '');
  return message ? message.charAt(0).toUpperCase() + message.slice(1) : '';
}

function moveStep(target) {
  const form = state.newScan;
  form.error = '';
  for (let step = form.step; step < target; step += 1) {
    const error = stepError(step);
    if (error) {
      form.step = step;
      form.error = error;
      render();
      return false;
    }
  }
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  scrolls.delete(`scroll-new-${target}`);
  form.step = target;
  render();
  return true;
}

function editModel(profile) {
  state.llmEditing = profile;
  state.llmTestResult = null;
  ui.modelList = null;
  ui.returnTo = ui.route.name === 'new' ? 'new' : 'settings/models';
  go('settings/model');
}

function checkModelForm() {
  const profile = state.llmEditing;
  const address = String(profile.baseUrl || '').trim();
  if (!/^https?:\/\/[^\s/]+/i.test(address)) return 'Enter an API address that starts with https://';
  if (!String(profile.model || '').trim()) return 'Enter or choose a model';
  return '';
}

const actions = {
  boot,
  open: ({ path }) => go(path),
  back: () => window.appBack(),
  native: ({ target }) => { location.href = `webaegis://${target}`; },
  expand: ({ id }) => { ui.expanded.add(id); render(); },
  'sheet-close': () => closeSheet(),
  'sheet-confirm': () => closeSheet({ value: ui.sheet.value }),
  image: ({ url, caption }) => openSheet({ type: 'image', url, caption }),
  'copy-code': (_, node) => copy(node.closest('.md-code-block')?.querySelector('code')?.textContent || '', 'Code copied'),

  'scan-open': ({ id }) => go(scanPath(id)),
  'scans-filter': ({ id }) => { ui.scanFilter = id; render(); },
  'scan-tab': ({ id }) => go(scanPath(ui.route.id, id)),
  'scan-severity': ({ id }) => { ui.scanSeverity = id; render(); },
  'scan-menu': () => {
    const { scan } = state;
    if (!scan) return;
    const file = (label, format) => `<a class="row" href="/api/scans/${encodeURIComponent(scan.id)}/export?format=${format}" download data-action="sheet-later"><span class="row-text"><span class="row-title">${label}</span></span></a>`;
    openSheet({
      type: 'menu',
      title: shortTarget({ target: scan.config?.target || scan.target }),
      items: [
        isRunning(scan) ? { label: 'Stop assessment', action: 'scan-cancel' } : { label: 'Continue assessment', action: 'scan-continue' },
        { label: 'Refresh', action: 'scan-refresh' },
        { label: 'Delete assessment', action: 'scan-delete', danger: true },
      ],
      links: `<h3>Export</h3><div class="rows flat">${file('PDF report', 'pdf')}${file('Markdown report', 'md')}${file('JSON data', 'json')}</div>`,
    });
  },
  'sheet-later': () => setTimeout(closeSheet, 150),
  'scan-refresh': async () => { closeSheet(); await openScan(state.scan.id, true); notify('Assessment refreshed', 'good'); },
  'scan-cancel': async () => {
    const accepted = await confirmAction({ title: 'Stop assessment', text: 'Collected evidence is retained. The assessment can be continued later.', confirm: 'Stop' });
    if (!accepted) return;
    await attempt('cancel', 'Could not stop', async () => {
      await api('POST', `/api/scans/${encodeURIComponent(state.scan.id)}/cancel`);
      notify('Stopping the assessment');
    });
  },
  'scan-continue': () => {
    if (ui.sheet) closeSheet();
    return startAgents('continue', state.scan.id, 'continue', () => agentPayload(), 'Assessment continued');
  },
  'scan-delete': () => deleteScan(state.scan.id),

  'findings-of': ({ id }) => { ui.findingView = 'verified'; pickFindingsScan(id); go('findings'); },
  'findings-severity': ({ id }) => { state.findings.severity = id; render(); },
  'finding-view': ({ id }) => {
    ui.findingView = id;
    ui.scanSeverity = 'all';
    Object.assign(state.findings, { severity: 'all', category: 'all' });
    if (ui.wide && ui.route.name === 'findings') ui.findingId = visibleFindings().list[0]?.id || '';
    render();
  },
  'finding-open': ({ scan, id }) => {
    ui.reveal = false;
    if (ui.wide && ui.route.name === 'findings') {
      ui.findingId = id;
      render();
      return;
    }
    openSheet({ type: 'finding', scan, id });
    if (!cachedScan(scan)) fetchScan(scan).catch((error) => notify(error.message, 'bad'));
  },
  'reveal-field': ({ id }) => {
    if (!ui.revealed.delete(id)) ui.revealed.add(id);
    render();
  },
  reveal: () => { ui.reveal = !ui.reveal; render(); },
  triage: ({ scan, id, status }) => attempt('triage', 'Could not update', async () => {
    const result = await api('POST', `/api/scans/${encodeURIComponent(scan)}/findings/${encodeURIComponent(id)}/triage`, { status });
    replaceFinding(scan, result.finding);
  }),
  'finding-copy': ({ scan, id }) => copy(buildFindingMarkdown(findFinding(scan, id)), 'Finding copied'),
  'finding-delete': async ({ scan, id }) => {
    const open = ui.sheet;
    const accepted = await confirmAction({ title: 'Delete finding', text: 'The finding is removed from the assessment and its report.', confirm: 'Delete', danger: true, input: 'Reason (optional)' });
    if (!accepted) {
      if (open) openSheet(open);
      return;
    }
    await attempt('finding-delete', 'Could not delete', async () => {
      await api('DELETE', `/api/scans/${encodeURIComponent(scan)}/findings/${encodeURIComponent(id)}`, { reason: accepted.value || '' });
      await fetchScan(scan);
      await refreshScans();
      notify('Finding deleted');
    });
  },
  retest: ({ scan, id }) => startAgents('retest', scan, 'retest', () => ({ findingId: id, ...agentPayload('solo') }), 'Retest started'),

  'map-filter': ({ id }) => { ui.mapFilter = id; render(); },
  'map-zoom': ({ by }) => {
    const box = document.querySelector('.map-scroll');
    zoomMap(box, ui.mapZoom * Number(by), box.clientWidth / 2, box.clientHeight / 2);
  },
  'map-export': () => openSheet({
    type: 'menu',
    title: 'Export map',
    items: [
      { label: 'PNG image', sub: 'For reports and sharing', action: 'map-save', values: { format: 'png' } },
      { label: 'SVG vector', sub: 'Scalable and editable', action: 'map-save', values: { format: 'svg' } },
    ],
  }),
  'map-save': ({ format }) => {
    closeSheet();
    return attempt('map-export', 'Could not export the map', () => exportMap(state.scan, format));
  },
  'map-node': ({ id }) => openSheet({ type: 'node', id }),

  'report-copy': () => copy(state.reportPreview.text, 'Report copied'),
  'scope-add': async ({ kind }) => {
    const pattern = ui.setup.pattern.trim();
    if (!pattern) {
      notify('Enter a pattern first', 'bad');
      return;
    }
    ui.setup.pattern = '';
    await patchConfig('scope', kind === 'exclude' ? { addExclude: [pattern] } : { addScope: [pattern] }, 'Scope updated');
  },
  'scope-remove': ({ kind, pattern }) => patchConfig('scope', kind === 'exclude' ? { removeExclude: [pattern] } : { removeScope: [pattern] }, 'Scope updated'),
  'account-save': async () => {
    const { account } = ui.setup;
    const label = account.label.trim();
    if (!/^[A-Za-z0-9_.-]{1,60}$/.test(label) || label === 'default') {
      notify('Use letters, numbers, dots or dashes for the name', 'bad');
      return;
    }
    const headers = Object.fromEntries(account.headers.split('\n').map((line) => [line.slice(0, line.indexOf(':')).trim(), line.slice(line.indexOf(':') + 1).trim()]).filter(([name, value]) => name && value));
    const others = (state.scan.config?.accounts || []).filter((entry) => entry.label !== label).map((entry) => ({ label: entry.label, role: entry.role || '', keepExisting: true }));
    await patchConfig('account', { accounts: [...others, { ...account, label, headers }] }, 'Account saved');
    ui.setup.account = { label: '', role: '', username: '', password: '', cookies: '', headers: '' };
    render();
  },
  'account-remove': ({ label }) => patchConfig('account', { accounts: (state.scan.config?.accounts || []).filter((entry) => entry.label !== label).map((entry) => ({ label: entry.label, role: entry.role || '', keepExisting: true })) }, 'Account removed'),
  'oob-save': async () => {
    const { token, ...oob } = ui.setup.oob;
    await patchConfig('oob', { oob: token ? { ...oob, token } : oob }, 'Callbacks saved');
    state.scan.config.oob = { ...state.scan.config.oob, ...oob };
    ui.setup.oob.token = '';
  },
  'report-save': () => patchConfig('report', { report: ui.setup.report }, 'Report settings saved'),

  mode: ({ id }) => { state.newScan.mode = id; state.newScan.error = ''; render(); },
  step: ({ step }) => moveStep(Number(step)),
  'step-next': () => moveStep(state.newScan.step + 1),
  launch: async () => {
    const form = state.newScan;
    form.step = 1;
    if (!moveStep(5)) return;
    await attempt('launch', 'Could not start', async () => {
      const result = await api('POST', '/api/scans', buildScanPayload(form));
      state.newScan = null;
      await refreshScans();
      go(scanPath(result.scan.id));
    });
  },

  'chat-send': ({ text }) => sendChat(text),
  'chat-new': () => attempt('chat-new', 'Could not start a chat', async () => {
    const result = await api('POST', '/api/workspace/chats', {});
    Object.assign(state.workspaceChat, { chats: result.chats || [], chatId: result.chat?.id || result.activeId || '', messages: [], input: '', error: '', loaded: true });
    if (ui.sheet) closeSheet();
  }),
  'chat-open': ({ id }) => { if (ui.sheet) closeSheet(); loadChat(id); },
  'chat-history': async () => {
    openSheet({ type: 'history' });
    try {
      const result = await api('GET', '/api/workspace/chats');
      state.workspaceChat.chats = result.chats || [];
      render();
    } catch (error) {
      notify(error.message, 'bad');
    }
  },
  'chat-delete': async ({ id }) => {
    const open = ui.sheet;
    const accepted = await confirmAction({ title: 'Delete chat', text: 'The conversation is permanently removed.', confirm: 'Delete', danger: true });
    if (accepted) {
      await attempt('chat-delete', 'Could not delete', async () => {
        const result = await api('DELETE', `/api/workspace/chats/${encodeURIComponent(id)}`);
        state.workspaceChat.chats = result.chats || [];
        if (state.workspaceChat.chatId === id) await loadChat(result.chats?.[0]?.id || '');
      });
    }
    if (open) openSheet(open);
  },
  'chat-focus': () => openSheet({
    type: 'menu',
    title: 'Assessment context',
    items: [{ id: '', label: 'All assessments' }, ...state.scans.slice(0, 40).map((scan) => ({ id: scan.id, label: shortTarget(scan), sub: sentence(scan.status) }))].map(({ id, label, sub }) => ({ label, sub, action: 'chat-focus-set', values: { id }, selected: (state.workspaceChat.focusId || '') === id })),
  }),
  'chat-focus-set': ({ id }) => { state.workspaceChat.focusId = id; closeSheet(); },

  'model-add': () => editModel(newLlmProfile({ presetId: 'openai', baseUrl: 'https://api.openai.com/v1', _isNew: true })),
  'model-edit': ({ id }) => editModel({ ...llmProfileById(id) }),
  'model-menu': ({ id }) => {
    const profile = llmProfileById(id);
    openSheet({
      type: 'menu',
      title: modelName(profile),
      items: [
        ...(activeModel()?.id === id ? [] : [{ label: 'Use as default', action: 'model-default', values: { id } }]),
        { label: 'Test connection', action: 'model-check', values: { id } },
        { label: 'Edit', action: 'model-edit', values: { id } },
        { label: 'Remove', action: 'model-remove', values: { id }, danger: true },
      ],
    });
  },
  'model-default': ({ id }) => { setActiveModel(id); closeSheet(); },
  'model-check': ({ id }) => { closeSheet(); return testModel(id); },
  'model-check-all': () => attempt('check-all', 'Could not check', testAllModels),
  'model-remove': async ({ id }) => {
    const accepted = await confirmAction({ title: 'Remove model', text: 'The endpoint and API key are deleted from this device.', confirm: 'Remove', danger: true });
    if (accepted) removeModel(id);
    render();
  },
  'model-preset': ({ id }) => {
    const preset = state.config.providers.find((entry) => entry.id === id);
    const profile = state.llmEditing;
    const known = state.config.providers.some((entry) => entry.label === profile.label);
    Object.assign(profile, id === 'custom' ? { presetId: id, baseUrl: '', model: '' } : { presetId: id, wire: preset.wire, baseUrl: preset.baseUrl, model: preset.model });
    if (!profile.label || known) profile.label = id === 'custom' ? '' : preset.label;
    state.llmTestResult = null;
    render();
  },
  'model-wire': ({ id }) => { state.llmEditing.wire = id; render(); },
  'model-list': () => attempt('model-list', 'Could not load models', async () => {
    const result = await loadModels(state.llmEditing);
    if (!result.ok || !result.models?.length) throw new Error(result.error || 'The provider returned no models');
    ui.modelList = result.models;
    ui.modelQuery = '';
    openSheet({ type: 'models' });
  }),
  'model-pick': ({ name }) => { state.llmEditing.model = name; state.llmTestResult = null; closeSheet(); },
  'model-test': () => {
    const error = checkModelForm();
    if (error) {
      state.llmTestResult = { ok: false, error };
      render();
      return undefined;
    }
    return attempt('model-test', 'Could not test', async () => {
      state.llmTestResult = null;
      state.llmTestResult = await testProfile(state.llmEditing);
    });
  },
  'model-save': () => {
    const error = checkModelForm();
    if (error) {
      state.llmTestResult = { ok: false, error };
      render();
      return;
    }
    const profile = state.llmEditing;
    saveModel(profile);
    state.llmEditing = null;
    go(ui.returnTo || 'settings/models');
    testModel(profile.id);
  },

  'default-mode': ({ id }) => { state.settings.defaults.mode = id; saveSettingsToDisk(state.settings); render(); },
  'defaults-reset': async () => {
    const accepted = await confirmAction({ title: 'Restore defaults', text: 'Saved default values are replaced with the built-in values.', confirm: 'Restore' });
    if (!accepted) return;
    state.settings = { provider: defaultProvider(), defaults: { ...DEFAULT_DEFAULTS } };
    saveSettingsToDisk(state.settings);
    notify('Original values restored', 'good');
    render();
  },
  'preferences-clear': async () => {
    const accepted = await confirmAction({ title: 'Clear preferences', text: 'AI models, API keys and default values are removed. Assessments are retained.', confirm: 'Clear', danger: true });
    if (!accepted) return;
    localStorage.removeItem(LS_KEY);
    localStorage.removeItem(LLM_KEY);
    Object.assign(state, { llmProfiles: [], llmStatus: {}, llmActiveId: '', llmRoleMap: Object.fromEntries(LLM_ROLES.map((role) => [role, ''])), llmEditing: null, newScan: null, settings: { provider: defaultProvider(), defaults: { ...DEFAULT_DEFAULTS } } });
    notify('Preferences cleared', 'good');
    render();
  },
  'prompt-save': ({ id }) => attempt('prompt', 'Could not save', async () => {
    const value = state.promptDrafts[id] ?? state.prompts.keys.find((key) => key.id === id)?.custom ?? '';
    const result = await api('PUT', '/api/prompts', { key: id, value });
    state.prompts = { keys: result.keys };
    delete state.promptDrafts[id];
    notify('Prompt saved', 'good');
  }),
  'prompt-reset': ({ id }) => attempt('prompt', 'Could not reset', async () => {
    const result = await api('POST', '/api/prompts/reset', { key: id });
    state.prompts = { keys: result.keys };
    delete state.promptDrafts[id];
    notify('Built-in prompt restored', 'good');
  }),

  'skill-install': () => {
    if (!ui.skillDraft.trim()) {
      notify('Enter the skill text first', 'bad');
      return undefined;
    }
    return attempt('skill', 'Could not add the skill', async () => {
      await api('POST', '/api/skills', { markdown: ui.skillDraft });
      ui.skillDraft = '';
      await refreshConfig();
      notify('Skill added', 'good');
    });
  },
  'skill-file': () => document.getElementById('file-skill').click(),
  'skill-open': ({ id }) => {
    const skill = state.config.skills.find((entry) => entry.id === id);
    const line = (name, values) => values?.length ? `<h3>${name}</h3><div class="tags">${values.map((value) => tag(value)).join('')}</div>` : '';
    openSheet({
      type: 'skill', id, title: 'Skill',
      body: `<h2 class="finding-title">${esc(skill.name)}</h2><p>${esc(skill.description)}</p>${line('Agents', skill.roles)}${line('Targets', skill.targets)}${line('Tags', skill.tags)}${skill.origin ? `<p class="note">Source: ${esc(skill.origin)}</p>` : ''}`,
      foot: skill.custom ? `<footer class="foot">${button('Delete skill', 'skill-delete', { kind: 'danger', values: { id } })}</footer>` : '',
    });
  },
  'skill-delete': async ({ id }) => {
    const accepted = await confirmAction({ title: 'Delete skill', text: 'The skill is no longer available to agents.', confirm: 'Delete', danger: true });
    if (!accepted) return;
    await attempt('skill', 'Could not delete', async () => {
      await api('DELETE', `/api/skills/${encodeURIComponent(id)}`);
      await refreshConfig();
      notify('Skill deleted');
    });
  },
  'knowledge-search': () => {
    const query = String(ui.knowledgeQuery || '').trim();
    if (!query) return undefined;
    return attempt('knowledge', 'Could not search', async () => {
      ui.knowledge = (await api('GET', `/api/kb/search?q=${encodeURIComponent(query)}&limit=15`)).results || [];
    });
  },
  'knowledge-open': async ({ id }) => {
    openSheet({ type: 'document', id: `kb-${id}`, title: 'Document', body: skeleton(3) });
    const { sheet } = ui;
    try {
      const result = await api('GET', `/api/kb/read?id=${encodeURIComponent(id)}&limit=400`);
      sheet.body = `<p class="note mono">${esc(result.path || '')}</p><div class="prose">${renderMarkdown((result.lines || []).join('\n'))}</div>${result.truncated ? '<p class="note">Only the first part is shown.</p>' : ''}`;
    } catch (error) {
      sheet.body = empty('Could not open the document', error.message);
    }
    render();
  },
  lesson: ({ id, step }) => attempt('lesson', 'Could not update', async () => {
    const body = { validate: { verdict: 'validated' }, promote: {}, reject: { reason: 'Rejected by operator' } }[step];
    await api('POST', `/api/lessons/${encodeURIComponent(id)}/${step}`, body);
    state.lessons = await api('GET', '/api/lessons');
  }),
  'tools-refresh': loadTools,
  'plugin-file': () => document.getElementById('file-plugin').click(),
  'plugin-reload': () => attempt('plugin-reload', 'Could not reload', async () => {
    state.pluginInfo = await api('POST', '/api/plugins/reload', {});
    notify('Plugins reloaded', 'good');
  }),
  'plugin-copy': ({ id }) => copy(state.pluginDocs?.[id] || '', 'Code copied'),
  'plugin-delete': async ({ id }) => {
    const accepted = await confirmAction({ title: 'Remove plugin', text: 'The plugin files are deleted and its tools are no longer available.', confirm: 'Remove', danger: true });
    if (!accepted) return;
    await attempt('plugin', 'Could not remove', async () => {
      const result = await api('DELETE', `/api/plugins/${encodeURIComponent(id)}`);
      state.pluginInfo = result.status || await api('GET', '/api/plugins');
      notify('Plugin removed');
    });
  },
};

document.addEventListener('click', (event) => {
  const node = event.target.closest('[data-action]');
  if (!node || node.disabled) return;
  const handler = actions[node.dataset.action];
  if (!handler) return;
  if (node.nodeName !== 'A') event.preventDefault();
  handler(node.dataset, node);
});

document.addEventListener('keydown', (event) => {
  const { target } = event;
  if (event.key === 'Escape' && ui.sheet) closeSheet();
  if ((event.key === 'Enter' || event.key === ' ') && target.matches?.('g[data-action]')) {
    event.preventDefault();
    actions[target.dataset.action](target.dataset, target);
  }
  if (event.key !== 'Enter' || event.isComposing) return;
  if (target.dataset?.enter && !event.shiftKey && matchMedia('(pointer: fine)').matches) {
    event.preventDefault();
    sendChat();
  } else if (target.dataset?.bind === 'ui.knowledgeQuery') {
    target.blur();
    actions['knowledge-search']();
  } else if (target.type === 'search') {
    target.blur();
  }
});

const isTextField = (node) => node instanceof HTMLElement && node.matches('textarea, input:not([type="checkbox"]):not([type="file"])');
document.addEventListener('focusin', ({ target }) => { if (isTextField(target)) document.body.classList.add('typing'); });
document.addEventListener('mousedown', (event) => { if (event.target.closest('.composer button')) event.preventDefault(); });
document.addEventListener('focusout', () => setTimeout(() => document.body.classList.toggle('typing', isTextField(document.activeElement)), 250));

let drag = null;
sheetRoot.addEventListener('touchstart', (event) => {
  if (event.target.closest('.sheet-bar') && !event.target.closest('button') && window.innerWidth < 600) {
    drag = { from: event.touches[0].clientY, by: 0, node: sheetRoot.querySelector('.sheet') };
  }
}, { passive: true });
sheetRoot.addEventListener('touchmove', (event) => {
  if (!drag) return;
  drag.by = Math.max(0, event.touches[0].clientY - drag.from);
  drag.node.style.transform = `translateY(${drag.by}px)`;
}, { passive: true });
sheetRoot.addEventListener('touchend', () => {
  if (!drag) return;
  const { by, node } = drag;
  drag = null;
  if (by > 110) closeSheet();
  else node.style.transform = '';
});

let pinch = null;
const spread = ([a, b]) => Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY);
document.addEventListener('touchstart', (event) => {
  const box = event.target.closest?.('.map-scroll');
  pinch = box && event.touches.length === 2 ? { box, distance: spread(event.touches), zoom: ui.mapZoom } : null;
}, { passive: true });
document.addEventListener('touchmove', (event) => {
  if (!pinch || event.touches.length !== 2) return;
  event.preventDefault();
  const [a, b] = event.touches;
  const frame = pinch.box.getBoundingClientRect();
  zoomMap(pinch.box, pinch.zoom * spread(event.touches) / pinch.distance, (a.clientX + b.clientX) / 2 - frame.left, (a.clientY + b.clientY) / 2 - frame.top);
}, { passive: false });
document.addEventListener('touchend', () => { pinch = null; });
document.addEventListener('touchcancel', () => { pinch = null; });

window.appBack = () => {
  const { name, id } = ui.route;
  if (ui.sheet) closeSheet();
  else if (name === 'new' && state.newScan?.step > 1) moveStep(state.newScan.step - 1);
  else if (name === 'new') go('home');
  else if (name === 'scan') go('scans');
  else if (name === 'settings' && id === 'model') go(ui.returnTo || 'settings/models');
  else if (name === 'settings' && id.startsWith('prompt-')) go('settings/prompts');
  else if (name === 'settings' && id && !ui.wide) go('settings');
  else if (name !== 'home') go('home');
  else return false;
  return true;
};

window.addEventListener('hashchange', onRoute);
window.addEventListener('resize', render);
document.addEventListener('visibilitychange', () => {
  if (document.hidden || !booted) return;
  refreshScans();
  if (state.scan && isRunning(state.scan) && state.es?.readyState !== EventSource.OPEN) openScan(state.scan.id, true);
});
setInterval(() => {
  if (booted && !document.hidden && (!ui.online || state.scans.some(isRunning))) refreshScans();
}, 5000);

async function boot() {
  bootError = '';
  render();
  try {
    const fonts = ['400 14px "IBM Plex Sans"', '600 14px "IBM Plex Sans"', '400 12px "IBM Plex Mono"', '600 12px "IBM Plex Mono"'];
    const [config, scans] = await Promise.all([api('GET', '/api/config'), api('GET', '/api/scans'), ...fonts.map((font) => document.fonts.load(font).catch(() => {}))]);
    state.config = config;
    state.scans = scans.scans || [];
  } catch (error) {
    bootError = error.message;
    render();
    return;
  }
  initModels();
  booted = true;
  ui.route = parseRoute();
  prepare();
  render();
  testAllModels();
}

onRender(() => {
  if (ui.route.name === 'scan' && state.scan?.id === ui.route.id) {
    if (ui.route.tab === 'setup') setupState(state.scan);
    if (ui.route.tab === 'report') loadReport(state.scan.id);
  }
  draw();
});
boot();
