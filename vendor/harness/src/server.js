import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Store, ROOT, recomputeStats } from './store.js';
import { createScanRecord, executeScan, continueScan, buildChatRuntime } from './engine.js';
import { normalizeProvider, testProvider, listProviderModels, discoverLocalProviders, PROVIDER_PRESETS } from './providers.js';
import { ROLES, promptCatalog } from './swarm.js';
import { normalizeGoalSpec, ensureGoalState } from './goal.js';
import { runAssessmentChat, runWorkspaceChat } from './chat.js';
import { buildMarkdown, buildJsonReport } from './report.js';
import { findBrowser } from './crawl.js';
import { serveDemo } from './demo.js';
import { listSkills, getSkill, installSkillMarkdown, installSkillZip, deleteCustomSkill, skillPackageFiles } from './skills.js';
import { sortFindings, newId } from './findings.js';
import { locateFinding, findingDetail, updateFinding, deleteFinding, incrementFinding, mergeFindings } from './finding-ops.js';
import { generatePdfBuffer } from './pdf-report.js';
import { kbStatus, kbSearch, kbRead, formatKbRead } from './kb.js';
import { toolCatalogSummary, ToolRunner } from './tools.js';
import { normalizeToolRunnerConfig } from './tools.js';
import { getPromptState, setPrompt, resetPrompts } from './prompts.js';
import { ShellRunner, detectPackageManagers } from './shell.js';
import { SEARCH_ENGINES } from './websearch.js';
import { addScopePatterns, removeScopePatterns, setScopeConfig, updateReportConfig, scopeSnapshot } from './scope-ops.js';
import { ensureExplorationGraph } from './graph.js';
import { listLessons, proposeLesson, validateLesson, promoteLesson, rejectLesson, lessonStats } from './lessons.js';
import { reloadCustomPlugins, pluginStatus } from './agent-tools.js';
import { installPluginPackage, removePluginPackage, pluginDocs } from './plugin-packages.js';
import { loadLoginEnv, createAuth } from './auth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(ROOT, 'public');
const PORT = Number(process.env.PORT) || 7788;
const HOST = process.env.HOST || '127.0.0.1';
// UI login (WEBAEGIS_UI_USER / WEBAEGIS_UI_PASSWORD, from the environment or .env).
loadLoginEnv(ROOT);
const auth = createAuth();
const UI_AUTH_REQUIRED = auth.required;
const LOGIN_PAGE = path.join(PUBLIC_DIR, 'login.html');
// Reachable without a session: the login page and its API, health checks, and the
// built-in vulnerable demo target (scans crawl it without a harness session).
const AUTH_OPEN_PATHS = new Set(['/login', '/login.html', '/logout', '/api/auth/login', '/api/auth/logout', '/api/auth/session', '/api/health', '/favicon.svg']);
const store = new Store();

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const PUBLIC_EXT = new Set(['.html', '.js', '.css', '.svg', '.png', '.ico', '.json', '.map']);

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

function sendText(res, status, text, type = 'text/plain; charset=utf-8', extra = {}) {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...extra });
  res.end(text);
}

function readRawBody(req, limit = 200_000) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { req.destroy(); resolve(''); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(''));
  });
}

function readBody(req, limit = 1_000_000) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('Request body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(new Error('Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function normalizeStringList(input) {
  if (!Array.isArray(input)) return [];
  return input.map((s) => String(s || '').trim()).filter(Boolean).slice(0, 20);
}

function normalizeScanConfig(body) {
  if (!body || body.authorized !== true) {
    const err = new Error('Authorization confirmation is required before scanning. Confirm you are allowed to test this target.');
    err.status = 400;
    throw err;
  }
  const rawTarget = String(body.target || '').trim();
  if (!rawTarget) { const e = new Error('Target URL is required'); e.status = 400; throw e; }
  let url;
  try { url = new URL(rawTarget); } catch { const e = new Error('Invalid target URL'); e.status = 400; throw e; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') { const e = new Error('Only http:// and https:// targets are supported'); e.status = 400; throw e; }
  url.hash = '';
  const mode = ['offline', 'solo', 'swarm'].includes(body.mode) ? body.mode : 'offline';
  const roleIds = ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'developer', 'reviewer', 'static-analyst', 'judge'];
  let provider;
  let providers = [];
  const roleProviders = {};
  if (mode === 'offline') {
    provider = { id: 'offline', label: 'Offline', wire: 'openai', baseUrl: '', model: '', apiKey: '' };
    providers = [];
  } else {
    const rawList = Array.isArray(body.providers) ? body.providers.filter((p) => p && typeof p === 'object').slice(0, 12) : [];
    for (let i = 0; i < rawList.length; i++) {
      const raw = rawList[i];
      if (!raw.baseUrl || !raw.model) continue;
      const p = normalizeProvider(raw);
      p.id = String(raw.id || `p${i + 1}`).slice(0, 60) || `p${i + 1}`;
      p.label = String(raw.label || p.id).slice(0, 100);
      providers.push(p);
    }
    if (!providers.length) {
      const raw = body.provider || {};
      if (!raw.baseUrl) { const e = new Error('Provider base URL is required for solo/swarm mode'); e.status = 400; throw e; }
      if (!raw.model) { const e = new Error('Provider model is required for solo/swarm mode'); e.status = 400; throw e; }
      const p = normalizeProvider(raw);
      p.id = String(raw.id || 'default').slice(0, 60);
      p.label = String(raw.label || 'Default').slice(0, 100);
      providers.push(p);
    }
    provider = providers[0];
    if (body.provider && typeof body.provider === 'object' && body.provider.baseUrl && body.provider.model) {
      const raw = body.provider;
      const wantId = String(raw.id || '').trim();
      const match = wantId ? providers.find((p) => p.id === wantId) : null;
      if (match) provider = match;
      else {
        const p = normalizeProvider(raw);
        p.id = wantId || 'default';
        p.label = String(raw.label || p.id).slice(0, 100);
        provider = p;
        if (!providers.some((x) => x.id === p.id)) providers.push(p);
      }
    }
    const rawRole = body.roleProviders && typeof body.roleProviders === 'object' ? body.roleProviders : {};
    for (const role of roleIds) {
      const id = String(rawRole[role] || '').trim();
      if (id && providers.some((p) => p.id === id)) roleProviders[role] = id;
    }
  }

  // Optional authenticated-crawl configuration (credentials are kept in memory only, never persisted).
  const rawAuth = body.auth && typeof body.auth === 'object' ? body.auth : {};
  const authMode = ['none', 'api-json', 'api-form', 'browser-form'].includes(rawAuth.mode) ? rawAuth.mode : 'none';
  const authHeaders = {};
  const rawHeaders = rawAuth.headers;
  if (rawHeaders && typeof rawHeaders === 'object' && !Array.isArray(rawHeaders)) {
    for (const [k, v] of Object.entries(rawHeaders)) {
      const key = String(k).trim();
      const val = String(v ?? '');
      if (key && val && !/[\r\n]/.test(key + val)) authHeaders[key] = val.slice(0, 2000);
    }
  } else if (typeof rawAuth.headersText === 'string') {
    for (const line of rawAuth.headersText.split('\n')) {
      const i = line.indexOf(':');
      if (i > 0) {
        const k = line.slice(0, i).trim();
        const v = line.slice(i + 1).trim();
        if (k && v && !/[\r\n]/.test(k)) authHeaders[k] = v.slice(0, 2000);
      }
    }
  }
  const auth = {
    mode: authMode,
    loginUrl: String(rawAuth.loginUrl || '').trim().slice(0, 500),
    username: String(rawAuth.username || '').slice(0, 300),
    password: String(rawAuth.password || '').slice(0, 500),
    usernameField: String(rawAuth.usernameField || 'username').trim().slice(0, 60) || 'username',
    passwordField: String(rawAuth.passwordField || 'password').trim().slice(0, 60) || 'password',
    tokenField: String(rawAuth.tokenField || '').trim().slice(0, 120),
    successUrlIncludes: String(rawAuth.successUrlIncludes || '').trim().slice(0, 200),
    usernameSelector: String(rawAuth.usernameSelector || '').trim().slice(0, 200),
    passwordSelector: String(rawAuth.passwordSelector || '').trim().slice(0, 200),
    submitSelector: String(rawAuth.submitSelector || '').trim().slice(0, 200),
    cookies: String(rawAuth.cookies || '').slice(0, 4000),
    headers: authHeaders,
    allowProbes: rawAuth.allowProbes === true,
  };
  const hasAuthCreds = Boolean(auth.username || auth.password);
  const hasManualSession = Boolean(auth.cookies || Object.keys(auth.headers).length);
  if (authMode !== 'none' && !hasAuthCreds && !hasManualSession) {
    const e = new Error('Provide a username and password, or manual auth headers/cookies, when authentication is enabled.'); e.status = 400; throw e;
  }
  if (hasAuthCreds && (!auth.username || !auth.password)) {
    const e = new Error('Both username and password are required for credential-based authentication.'); e.status = 400; throw e;
  }
  const rawAccounts = Array.isArray(body.accounts) ? body.accounts.slice(0, 8) : [];
  const accounts = [];
  for (let i = 0; i < rawAccounts.length; i++) {
    const a = rawAccounts[i] && typeof rawAccounts[i] === 'object' ? rawAccounts[i] : {};
    let label = String(a.label || a.name || `account${i + 1}`).trim().slice(0, 60);
    if (!/^[A-Za-z0-9_.-]+$/.test(label) || label === 'default') label = `account${i + 1}`;
    if (accounts.some((x) => x.label === label)) continue;
    const headers = {};
    if (a.headers && typeof a.headers === 'object' && !Array.isArray(a.headers)) {
      for (const [k, v] of Object.entries(a.headers).slice(0, 40)) {
        const key = String(k).trim();
        const val = String(v ?? '').slice(0, 3000);
        if (key && val && !/[\r\n]/.test(key + val)) headers[key] = val;
      }
    }
    accounts.push({
      label,
      role: String(a.role || '').slice(0, 80),
      username: String(a.username || '').slice(0, 300),
      password: String(a.password || '').slice(0, 500),
      headers,
      cookies: String(a.cookies || a.cookie || '').slice(0, 4000),
    });
  }
  const targets = [];
  const targetManifest = [];
  const scopeInclude = normalizeStringList(body.scopeInclude);
  const rawTargets = Array.isArray(body.targets) ? body.targets.slice(0, 8) : [];
  for (const item of rawTargets) {
    try {
      const raw = typeof item === 'string' ? item : String(item?.url || '');
      const tu = new URL(raw, url.href);
      if (!/^https?:$/i.test(tu.protocol)) continue;
      tu.hash = '';
      const href = tu.href;
      if (href !== url.href && !targets.includes(href)) {
        targets.push(href);
        targetManifest.push({
          url: href,
          label: String((typeof item === 'object' && item?.label) || (typeof item === 'object' && item?.name) || tu.host).slice(0, 100),
          role: String((typeof item === 'object' && item?.role) || '').slice(0, 60),
          tags: Array.isArray(item?.tags) ? item.tags.slice(0, 8).map((x) => String(x).slice(0, 40)) : [],
        });
      }
      if (tu.hostname.toLowerCase() !== url.hostname.toLowerCase() && !scopeInclude.some((p) => String(p).toLowerCase().includes(tu.hostname.toLowerCase()))) scopeInclude.push(tu.hostname);
    } catch { }
  }
  const goal = normalizeGoalSpec(body.goal, { target: url.href });
  const rawOob = body.oob && typeof body.oob === 'object' ? body.oob : {};
  const oob = {
    enabled: rawOob.enabled !== false,
    server: String(rawOob.server || '').trim().slice(0, 300),
    token: String(rawOob.token || '').slice(0, 300),
    pollIntervalMs: clampInt(rawOob.pollIntervalMs, 1000, 10000, 2000),
    waitSeconds: clampInt(rawOob.waitSeconds, 3, 45, 15),
    maxPayloads: clampInt(rawOob.maxPayloads, 1, 80, 20),
  };
  const rawGovernor = body.governor && typeof body.governor === 'object' ? body.governor : {};
  const governor = {
    maxPerRoute: clampInt(rawGovernor.maxPerRoute ?? body.maxRequestsPerRoute, 1, 50, 10),
    minIntervalMs: clampInt(rawGovernor.minIntervalMs, 0, 30000, 250),
    windowMs: clampInt(rawGovernor.windowMs, 100, 600000, 60000),
    hostConcurrency: clampInt(rawGovernor.hostConcurrency, 1, 32, 4),
  };

  return {
    target: url.href,
    authorized: true,
    mode,
    provider,
    providers,
    roleProviders,
    auth,
    useBrowser: body.useBrowser !== false,
    headless: body.headless !== false,
    sourceMaps: body.sourceMaps !== false,
    blockAssets: body.blockAssets !== false,
    maxPages: clampInt(body.maxPages, 1, 50, 20),
    maxDepth: clampInt(body.maxDepth, 0, 6, 3),
    maxScripts: clampInt(body.maxScripts, 10, 400, 120),
    timeoutMs: clampInt(body.timeoutMs, 5000, 60000, 25000),
    pageDelayMs: clampInt(body.pageDelayMs, 0, 3000, 150),
    scopeInclude,
    scopeExclude: normalizeStringList(body.scopeExclude),
    targets,
    targetManifest,
    accounts,
    oob,
    agenticProofGeneration: body.agenticProofGeneration !== false,
    candidateResolution: body.candidateResolution !== false,
    autoInvalidateUnresolvedCandidates: body.autoInvalidateUnresolvedCandidates !== false,
    candidateResolutionRounds: clampInt(body.candidateResolutionRounds, 1, 4, 3),
    cvePocWorkflow: body.cvePocWorkflow !== false,
    benchmark: body.benchmark === true,
    swarmConcurrency: clampInt(body.swarmConcurrency, 1, 6, 3),
    maxSteps: clampInt(body.maxSteps, 2, 20, 10),
    maxLlmCalls: clampInt(body.maxLlmCalls, 4, 200, 64),
    deepScan: body.deepScan !== false,
    maxInteractions: clampInt(body.maxInteractions, 0, 30, 12),
    activeTools: body.activeTools !== false,
    maxToolRuns: clampInt(body.maxToolRuns, 0, 40, 8),
    maxBrowserActions: clampInt(body.maxBrowserActions, 1, 300, 80),
    maxRequests: clampInt(body.maxRequests, 1, 500, 80),
    probeLimit: clampInt(body.probeLimit, 1, 200, 30),
    maxShellRuns: clampInt(body.maxShellRuns, 0, 500, 60),
    customInstructions: String(body.customInstructions || '').slice(0, 6000),
    goal,
    governor,
  };
}

const MAX_CONCURRENT_SCANS = Math.max(1, Math.min(8, Number(process.env.MAX_CONCURRENT_SCANS) || 2));
const scanQueue = [];
let activeScanRuns = 0;
function drainScanQueue() {
  while (activeScanRuns < MAX_CONCURRENT_SCANS && scanQueue.length) {
    const job = scanQueue.shift();
    activeScanRuns++;
    setImmediate(() => {
      Promise.resolve().then(job)
        .catch((e) => console.error('[engine] unexpected failure:', e))
        .finally(() => {
          activeScanRuns = Math.max(0, activeScanRuns - 1);
          drainScanQueue();
        });
    });
  }
}
function startScan(scan) {
  const controller = new AbortController();
  store.controllers.set(scan.id, controller);
  const run = async () => {
    if (controller.signal.aborted) {
      scan.status = 'cancelled';
      scan.error = 'Scan cancelled by user';
      scan.stage = 'done';
      scan.progress = 100;
      scan.finishedAt = new Date().toISOString();
      try { store.persist(scan); } catch { }
      store.emit(scan.id, 'scan', store.summary(scan));
      store.emit(scan.id, 'done', { id: scan.id, status: 'cancelled', error: scan.error, stats: scan.stats });
      return;
    }
    try {
      await executeScan(scan, { store, signal: controller.signal });
    } finally {
      store.controllers.delete(scan.id);
    }
  };
  if (activeScanRuns < MAX_CONCURRENT_SCANS) {
    activeScanRuns++;
    setImmediate(() => {
      Promise.resolve().then(run)
        .catch((e) => console.error('[engine] unexpected failure:', e))
        .finally(() => {
          activeScanRuns = Math.max(0, activeScanRuns - 1);
          drainScanQueue();
        });
    });
  } else {
    scan.status = 'queued';
    scan.stage = 'queued';
    scan.queuePosition = scanQueue.length + 1;
    try { store.persist(scan); } catch { }
    scanQueue.push(run);
  }
}

function applyContinuationProvider(scan, body = {}, fallbackMode = 'swarm') {
  const rawList = Array.isArray(body.providers) ? body.providers.filter((p) => p && typeof p === 'object').slice(0, 12) : [];
  const providers = [];
  for (let i = 0; i < rawList.length; i++) {
    const raw = rawList[i];
    if (!raw.baseUrl || !raw.model) continue;
    const p = normalizeProvider(raw);
    p.id = String(raw.id || `p${i + 1}`).slice(0, 60) || `p${i + 1}`;
    p.label = String(raw.label || p.id).slice(0, 100);
    providers.push(p);
  }
  if (!providers.length && body.provider && typeof body.provider === 'object' && body.provider.baseUrl && body.provider.model) {
    const raw = body.provider;
    const p = normalizeProvider(raw);
    p.id = String(raw.id || 'default').slice(0, 60);
    p.label = String(raw.label || p.id).slice(0, 100);
    providers.push(p);
  }
  if (!providers.length) return { ok: false, error: 'No complete LLM provider supplied. Connect an LLM connection in this browser before continuing or retesting with agents.' };
  let chosen = providers[0];
  if (body.provider && typeof body.provider === 'object' && body.provider.baseUrl && body.provider.model) {
    const wantId = String(body.provider.id || '').trim();
    const match = wantId ? providers.find((p) => p.id === wantId) : null;
    if (match) chosen = match;
    else {
      const raw = body.provider;
      const p = normalizeProvider(raw);
      p.id = wantId || 'default';
      p.label = String(raw.label || p.id).slice(0, 100);
      chosen = p;
      if (!providers.some((x) => x.id === p.id)) providers.push(p);
    }
  }
  scan.config.providers = providers;
  scan.config.provider = chosen;
  const roleIds = ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'developer', 'reviewer', 'static-analyst', 'judge'];
  const rawRole = body.roleProviders && typeof body.roleProviders === 'object' ? body.roleProviders : {};
  const roleProviders = {};
  for (const role of roleIds) {
    const rid = String(rawRole[role] || '').trim();
    if (rid && providers.some((p) => p.id === rid)) roleProviders[role] = rid;
  }
  scan.config.roleProviders = roleProviders;
  const wantedMode = ['solo', 'swarm'].includes(body.mode) ? body.mode : (['solo', 'swarm'].includes(scan.config.mode) ? scan.config.mode : fallbackMode);
  scan.config.mode = wantedMode === 'offline' ? fallbackMode : wantedMode;
  return { ok: true };
}

function startContinuation(scan, opts = {}) {
  const controller = new AbortController();
  store.controllers.set(scan.id, controller);
  scan.status = 'running';
  scan.error = '';
  scan.finishedAt = '';
  scan.stage = 'swarm';
  scan.progress = Math.max(Number(scan.progress) || 70, 72);
  store.emit(scan.id, 'scan', store.summary(scan));
  setImmediate(() => {
    continueScan(scan, { store, signal: controller.signal, ...opts })
      .catch((e) => console.error('[engine] continuation failure:', e))
      .finally(() => { store.controllers.delete(scan.id); });
  });
}

function workspaceStoreFile() {
  return path.join(ROOT, 'data', 'workspace-chats.json');
}

function workspaceLegacyFile() {
  return path.join(ROOT, 'data', 'workspace-chat.json');
}

function workspaceChatTitle(messages, fallback = 'New chat') {
  const firstUser = (messages || []).find((m) => m && m.role === 'user' && String(m.text || '').trim());
  if (firstUser) return String(firstUser.text).replace(/\s+/g, ' ').trim().slice(0, 70);
  const any = (messages || []).find((m) => m && String(m.text || '').trim());
  return any ? String(any.text).replace(/\s+/g, ' ').trim().slice(0, 70) : fallback;
}

function summarizeWorkspaceChat(chat) {
  const messages = Array.isArray(chat.messages) ? chat.messages : [];
  const last = messages[messages.length - 1];
  return {
    id: chat.id,
    title: chat.title || workspaceChatTitle(messages),
    createdAt: chat.createdAt || '',
    updatedAt: chat.updatedAt || chat.createdAt || '',
    messageCount: messages.length,
    preview: last ? String(last.text || '').replace(/\s+/g, ' ').slice(0, 120) : '',
  };
}

function saveWorkspaceStore(data) {
  try {
    fs.mkdirSync(path.dirname(workspaceStoreFile()), { recursive: true });
    fs.writeFileSync(workspaceStoreFile(), JSON.stringify(data, null, 2));
  } catch { }
}

function loadWorkspaceStore() {
  let data = null;
  try {
    const raw = JSON.parse(fs.readFileSync(workspaceStoreFile(), 'utf8'));
    if (raw && Array.isArray(raw.chats)) {
      data = {
        activeId: String(raw.activeId || ''),
        chats: raw.chats.filter((c) => c && c.id).map((c) => ({
          id: String(c.id),
          title: String(c.title || workspaceChatTitle(c.messages || [])),
          createdAt: c.createdAt || new Date().toISOString(),
          updatedAt: c.updatedAt || c.createdAt || new Date().toISOString(),
          messages: Array.isArray(c.messages) ? c.messages.slice(-100) : [],
        })),
      };
    }
  } catch { data = null; }
  if (!data) {
    data = { activeId: '', chats: [] };
    try {
      const legacy = JSON.parse(fs.readFileSync(workspaceLegacyFile(), 'utf8'));
      const msgs = Array.isArray(legacy) ? legacy.slice(-100) : [];
      if (msgs.length) {
        const now = new Date().toISOString();
        data.chats.push({ id: newId('wsc'), title: workspaceChatTitle(msgs, 'Workspace chat'), createdAt: now, updatedAt: now, messages: msgs });
        data.activeId = data.chats[0].id;
        saveWorkspaceStore(data);
      }
    } catch { /* no legacy history */ }
  }
  if (!data.activeId || !data.chats.some((c) => c.id === data.activeId)) {
    data.activeId = data.chats[0]?.id || '';
  }
  return data;
}

function ensureWorkspaceChat(storeData, chatId = '') {
  let chat = chatId ? storeData.chats.find((c) => c.id === chatId) : storeData.chats.find((c) => c.id === storeData.activeId);
  if (!chat) {
    const now = new Date().toISOString();
    chat = { id: newId('wsc'), title: 'New chat', createdAt: now, updatedAt: now, messages: [] };
    storeData.chats.unshift(chat);
  }
  storeData.activeId = chat.id;
  return chat;
}

function workspaceChatList(storeData) {
  return storeData.chats.slice().sort((a, b) => String(b.updatedAt || b.createdAt || '').localeCompare(String(a.updatedAt || a.createdAt || ''))).map(summarizeWorkspaceChat);
}

function updateScanGoal(scan, args) {
  if (!scan) return { error: 'Assessment not found.' };
  const spec = normalizeGoalSpec({ statement: args.statement || args.goal || '', criteria: args.criteria, tags: args.tags, type: args.type }, scan.config || {});
  if (!spec) return { error: 'A non-empty goal statement is required.' };
  scan.config = scan.config || {};
  scan.config.goal = spec;
  scan.goal = null;
  const goal = ensureGoalState(scan);
  return { ok: true, id: scan.id, goal: goal ? { statement: goal.spec.statement, status: goal.status, criteria: goal.criteria.map((c) => ({ id: c.id, text: c.text, status: c.status })) } : { statement: spec.statement, status: 'active' } };
}

function serveStatic(req, res, pathname) {
  const file = pathname === '/' ? '/index.html' : pathname;
  let full = path.resolve(PUBLIC_DIR, '.' + file);
  const inside = full === PUBLIC_DIR || full.startsWith(PUBLIC_DIR + path.sep);
  let exists = inside && fs.existsSync(full) && fs.statSync(full).isFile();
  if (!exists) {
    // SPA shell fallback for extension-less routes.
    if ((req.method === 'GET' || req.method === 'HEAD') && !file.startsWith('/api/') && !path.extname(file)) {
      full = path.join(PUBLIC_DIR, 'index.html');
      exists = fs.existsSync(full);
    }
  }
  if (!exists) return false;
  const ext = path.extname(full);
  if (!PUBLIC_EXT.has(ext)) return false;
  const body = fs.readFileSync(full);
  res.writeHead(200, { 'content-type': MIME[ext] || 'application/octet-stream', 'cache-control': 'no-store', 'content-length': body.length });
  res.end(req.method === 'HEAD' ? undefined : body);
  return true;
}

function attachStream(req, res, scan) {
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });
  res.write(': connected\n\n');
  res.write(`event: snapshot\ndata: ${JSON.stringify(store.publicScan(scan))}\n\n`);
  const unsubscribe = store.subscribe(scan.id, res);
  const heartbeat = setInterval(() => {
    try { res.write(`: ping ${Date.now()}\n\n`); } catch { }
  }, 15000);
  req.on('close', () => {
    clearInterval(heartbeat);
    unsubscribe();
  });
}

function configPayload() {
  const browser = findBrowser();
  const tr = normalizeToolRunnerConfig({});
  const shellInfo = new ShellRunner({ maxRuns: 0 }).status();
  return {
    name: 'WebAegis',
    version: '1.4.0',
    providers: PROVIDER_PRESETS,
    roles: ROLES.map((r) => ({ id: r.id, name: r.name, title: r.title, color: r.color, icon: r.icon, focus: r.focus })),
    browser: { available: Boolean(browser), engine: browser ? path.basename(browser) : '' },
    kb: kbStatus(),
    skills: listSkills(),
    tools: { configured: Boolean(tr.baseUrl), activeToolsDefault: true, maxToolRuns: 8, catalog: toolCatalogSummary() },
    capabilities: {
      shell: { available: true, platform: process.platform, packageManagers: detectPackageManagers() },
      web: { search: true, fetch: true, keyless: true, engines: SEARCH_ENGINES },
      httpRequests: { methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], sessionAuthenticated: true, scopePinned: true },
      browser: { actions: ['open', 'snapshot', 'click', 'type', 'eval', 'network'], fullInteraction: true },
      prompts: { manageable: true, roles: ROLES.map((r) => r.id), global: true },
    },
    prompts: { updatedAt: getPromptState().updatedAt || '', keys: ROLES.map((r) => r.id) },
    uiAuth: { required: UI_AUTH_REQUIRED },
    defaults: {
      mode: 'offline', maxPages: 20, maxDepth: 3, maxSteps: 10, swarmConcurrency: 3,
      maxLlmCalls: 64, useBrowser: true, headless: true, sourceMaps: true,
      deepScan: true, maxInteractions: 12, activeTools: true, maxToolRuns: 8,
      maxBrowserActions: 80, maxRequests: 80, probeLimit: 30, maxShellRuns: 60, customInstructions: '',
    },
    demoAuth: { apiLoginUrl: '/demo/api/login', pageLoginUrl: '/demo/login', mode: 'api-json', username: 'analyst', password: 'analyst123', usernameField: 'username', passwordField: 'password' },
    demoUrl: '/demo/',
  };
}

function triageFinding(scan, fid, status) {
  let f = (scan.findings || []).find((x) => x.id === fid || x.fingerprint === fid);
  let inCandidates = false;
  if (!f) { f = (scan.candidates || []).find((x) => x.id === fid || x.fingerprint === fid); if (f) inCandidates = true; }
  if (!f) return null;
  const allowed = ['open', 'confirmed', 'false_positive', 'fixed'];
  if (!allowed.includes(status)) return { error: 'Invalid status' };
  f.status = status;
  if (inCandidates) scan.candidates = sortFindings(scan.candidates); else scan.findings = sortFindings(scan.findings);
  recomputeStats(scan);
  store.persist(scan);
  store.emit(scan.id, 'finding_update', f);
  store.emit(scan.id, 'stats', scan.stats);
  return { finding: f };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = decodeURIComponent(url.pathname);
    const method = req.method || 'GET';

    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'SAMEORIGIN');
    res.setHeader('referrer-policy', 'no-referrer');

    // ---------- Login ----------
    if (pathname === '/login' || pathname === '/login.html') {
      if (method !== 'GET' && method !== 'HEAD') return sendText(res, 405, 'Method not allowed');
      if (!UI_AUTH_REQUIRED || auth.isAuthenticated(req)) {
        res.writeHead(302, { location: '/', 'cache-control': 'no-store' });
        return res.end();
      }
      const body = fs.readFileSync(LOGIN_PAGE);
      res.writeHead(200, { 'content-type': MIME['.html'], 'cache-control': 'no-store', 'content-length': body.length });
      return res.end(method === 'HEAD' ? undefined : body);
    }
    if (pathname === '/api/auth/login') {
      if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed' });
      const out = auth.login(req, await readBody(req, 10_000).catch(() => null));
      if (out.headers) for (const [k, v] of Object.entries(out.headers)) res.setHeader(k, v);
      return sendJson(res, out.status, out.body);
    }
    if (pathname === '/api/auth/session' && method === 'GET') return sendJson(res, 200, auth.status(req));
    if (pathname === '/logout' || (pathname === '/api/auth/logout' && method === 'POST')) {
      const headers = auth.logout(req);
      for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
      if (pathname === '/api/auth/logout') return sendJson(res, 200, { ok: true });
      res.writeHead(302, { location: UI_AUTH_REQUIRED ? '/login' : '/', 'cache-control': 'no-store' });
      return res.end();
    }

    // Everything else needs a signed-in session (or HTTP Basic) when login is enabled.
    if (UI_AUTH_REQUIRED && !AUTH_OPEN_PATHS.has(pathname) && pathname !== '/demo' && !pathname.startsWith('/demo/') && !auth.isAuthenticated(req)) {
      if (pathname.startsWith('/api/')) return sendJson(res, 401, { error: 'Authentication required', login: '/login' });
      if ((method === 'GET' || method === 'HEAD') && !path.extname(pathname)) {
        res.writeHead(302, { location: '/login', 'cache-control': 'no-store' });
        return res.end();
      }
      return sendText(res, 401, 'Authentication required');
    }

    // ---------- Demo target ----------
    if (pathname === '/demo' || pathname.startsWith('/demo/')) {
      if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') return sendText(res, 405, 'Method not allowed');
      let bodyText = '';
      if (method === 'POST') bodyText = await readRawBody(req);
      const out = serveDemo(pathname, method, { headers: req.headers, bodyText });
      if (!out) return sendText(res, 404, 'Demo route not found');
      const body = out.body || '';
      res.writeHead(out.status, { ...out.headers, 'content-length': Buffer.byteLength(body) });
      return res.end(method === 'HEAD' ? undefined : body);
    }

    // ---------- API ----------
    if (pathname.startsWith('/api/')) {
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true, name: 'WebAegis', version: '1.4.0', scans: store.scans.size, active: store.controllers.size, queued: scanQueue.length,
          browser: findBrowser() ? path.basename(findBrowser()) : null, uptimeSec: Math.round(process.uptime()),
        });
      }
      if (method === 'GET' && pathname === '/api/config') return sendJson(res, 200, configPayload());
      if (method === 'GET' && pathname === '/api/metrics') {
        const mem = process.memoryUsage();
        return sendJson(res, 200, {
          ok: true, uptimeSec: Math.round(process.uptime()), scans: store.scans.size,
          active: store.controllers.size, running: activeScanRuns, queued: scanQueue.length,
          maxConcurrentScans: MAX_CONCURRENT_SCANS,
          memory: { rss: mem.rss, heapUsed: mem.heapUsed, heapTotal: mem.heapTotal, external: mem.external },
          kb: kbStatus(),
          node: process.version, platform: process.platform,
        });
      }
      if (method === 'GET' && pathname === '/api/skills') return sendJson(res, 200, { skills: listSkills() });
      if (method === 'POST' && pathname === '/api/skills') {
        const body = await readBody(req, 400000);
        try {
          const skill = installSkillMarkdown(body.markdown ?? body.text ?? '', { overwrite: body.overwrite === true, origin: 'pasted in Settings', sourceUrl: body.sourceUrl ? String(body.sourceUrl).slice(0, 300) : '' });
          return sendJson(res, 201, { ok: true, skill });
        } catch (e) { return sendJson(res, 400, { ok: false, error: String(e.message || e) }); }
      }
      if (method === 'POST' && pathname === '/api/skills/upload') {
        const body = await readBody(req, 12_000_000);
        try {
          const raw = String(body.zipBase64 || body.base64 || '').replace(/^data:[^,]+,/, '');
          if (!raw) return sendJson(res, 400, { ok: false, error: 'zipBase64 is required' });
          const buf = Buffer.from(raw, 'base64');
          if (!buf.length) return sendJson(res, 400, { ok: false, error: 'Empty zip upload' });
          const result = installSkillZip(buf, { filename: String(body.filename || 'skills.zip').slice(0, 160), overwrite: body.overwrite === true });
          return sendJson(res, 201, { ok: true, installed: result.installed.map((s) => ({ id: s.id, name: s.name, description: s.description })), errors: result.errors });
        } catch (e) { return sendJson(res, 400, { ok: false, error: String(e.message || e) }); }
      }
      const skillMatch = pathname.match(/^\/api\/skills\/([a-z0-9_-]+)$/);
      if (skillMatch) {
        const skillId = skillMatch[1];
        if (method === 'GET') {
          const skill = getSkill(skillId);
          if (!skill) return sendJson(res, 404, { error: 'Skill not found' });
          const meta = listSkills().find((s) => s.id === skillId);
          return sendJson(res, 200, { skill: meta || null, files: skillPackageFiles(skillId) });
        }
        if (method === 'DELETE') {
          try { deleteCustomSkill(skillId); return sendJson(res, 200, { ok: true, id: skillId }); }
          catch (e) { return sendJson(res, /not found/i.test(String(e.message || e)) ? 404 : 400, { ok: false, error: String(e.message || e) }); }
        }
      }

      if (method === 'GET' && pathname === '/api/kb/status') return sendJson(res, 200, kbStatus());
      if (method === 'GET' && pathname === '/api/kb/search') {
        const q = String(url.searchParams.get('q') || '').trim();
        if (!q) return sendJson(res, 400, { error: 'q is required' });
        try {
          const results = kbSearch(q, { topK: Math.min(Math.max(1, Number(url.searchParams.get('limit')) || 5), 15), source: url.searchParams.get('source') || '' });
          return sendJson(res, 200, { query: q, results: results.map((r) => ({ id: r.id, source: r.source, title: r.title, path: r.path, score: r.score, excerpt: String(r.text).replace(/\s+/g, ' ').slice(0, 600) })) });
        } catch (e) { return sendJson(res, 500, { error: String(e.message || e) }); }
      }
      if (method === 'GET' && pathname === '/api/kb/read') {
        const idParam = url.searchParams.get('id') ?? url.searchParams.get('chunk_id');
        try {
          const result = kbRead({
            id: idParam === null || idParam === '' ? undefined : idParam,
            path: url.searchParams.get('path') || '',
            query: url.searchParams.get('query') || '',
            offset: url.searchParams.get('offset') ?? undefined,
            limit: url.searchParams.get('limit') ?? undefined,
          });
          if (result?.error) return sendJson(res, /Unknown knowledge-base chunk/.test(result.error) ? 404 : 400, { error: result.error });
          return sendJson(res, 200, { ...result, text: formatKbRead(result) });
        } catch (e) { return sendJson(res, 500, { error: String(e.message || e) }); }
      }
      if (method === 'GET' && pathname === '/api/tools') {
        const tr = normalizeToolRunnerConfig({});
        const runner = new ToolRunner({ target: 'http://127.0.0.1/', baseUrl: tr.baseUrl, token: tr.token, activeTools: tr.activeTools, maxToolRuns: tr.maxToolRuns });
        const health = await runner.health();
        let catalog = [];
        try { catalog = await runner.catalogStatus(); } catch { catalog = toolCatalogSummary().map((t) => ({ ...t, available: false, allowedByPolicy: t.risk !== 'active' || tr.activeTools })); }
        const shellInfo = new ShellRunner({ maxRuns: 0 }).status();
        return sendJson(res, 200, {
          configured: health.configured, ok: health.ok, error: health.error || '', url: health.configured ? tr.baseUrl.replace(/\/\/([^@/]+@)?/, '//') : '', activeTools: tr.activeTools, maxToolRuns: tr.maxToolRuns, catalog,
          shell: { available: shellInfo.available, platform: shellInfo.platform, shell: shellInfo.shell, cwd: shellInfo.cwd, packageManagers: shellInfo.packageManagers },
          web: { search: true, fetch: true, keyless: true, engines: SEARCH_ENGINES },
          httpRequests: { methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], sessionAuthenticated: true, scopePinned: true },
        });
      }

      if (method === 'GET' && pathname === '/api/plugins/docs') {
        return sendJson(res, 200, { ok: true, ...pluginDocs() });
      }
      if (method === 'GET' && pathname === '/api/plugins') {
        return sendJson(res, 200, { ok: true, ...pluginStatus() });
      }
      if (method === 'POST' && pathname === '/api/plugins/reload') {
        try {
          const loaded = await reloadCustomPlugins();
          return sendJson(res, 200, { ok: true, ...pluginStatus(), loaded });
        } catch (e) { return sendJson(res, 500, { ok: false, error: String(e.message || e) }); }
      }
      if (method === 'POST' && (pathname === '/api/plugins/upload' || pathname === '/api/plugins/install')) {
        const body = await readBody(req, 8_000_000);
        try {
          const installed = installPluginPackage({ filename: body.filename, base64: body.contentBase64 || body.zipBase64 || body.base64 || body.content || '', overwrite: body.overwrite === true });
          const loaded = await reloadCustomPlugins();
          const loadErrors = (pluginStatus().errors || []).filter((e) => String(e.file || '').startsWith(installed.dir));
          if (loadErrors.length) {
            try { removePluginPackage(installed.id); await reloadCustomPlugins(); } catch { }
            return sendJson(res, 400, { ok: false, error: `Plugin failed to load: ${loadErrors[0].error}`, errors: loadErrors });
          }
          return sendJson(res, 201, { ok: true, installed, status: pluginStatus(), loaded });
        } catch (e) {
          return sendJson(res, 400, { ok: false, error: String(e.message || e) });
        }
      }
      if (method === 'DELETE' && /^\/api\/plugins\/[a-z0-9_-]+$/.test(pathname)) {
        try {
          const id = pathname.split('/').pop();
          const removed = removePluginPackage(id);
          await reloadCustomPlugins();
          return sendJson(res, 200, { ok: true, removed, status: pluginStatus() });
        } catch (e) { return sendJson(res, 400, { ok: false, error: String(e.message || e) }); }
      }
      if (method === 'GET' && pathname === '/api/lessons') {
        return sendJson(res, 200, { lessons: listLessons({ status: url.searchParams.get('status') || '' }), stats: lessonStats() });
      }
      if (method === 'POST' && pathname === '/api/lessons') {
        const body = await readBody(req);
        const out = proposeLesson(body || {}, { scanId: String(body.scanId || ''), agent: 'operator', benchmark: body.benchmark === true });
        if (out.error) return sendJson(res, 400, out);
        return sendJson(res, 201, { ...out, stats: lessonStats() });
      }
      const lessonAction = pathname.match(/^\/api\/lessons\/([^/]+)\/(validate|promote|reject)$/);
      if (method === 'POST' && lessonAction) {
        const id = decodeURIComponent(lessonAction[1]);
        const action = lessonAction[2];
        let body = {};
        try { body = await readBody(req); } catch { body = {}; }
        const out = action === 'validate'
          ? validateLesson(id, { verdict: body.verdict || 'validated', notes: body.notes || '', validator: 'operator' })
          : action === 'promote'
            ? promoteLesson(id, { by: 'operator' })
            : rejectLesson(id, { reason: body.reason || body.notes || '', by: 'operator' });
        if (out.error) return sendJson(res, /not found/i.test(out.error) ? 404 : 400, out);
        return sendJson(res, 200, { ...out, stats: lessonStats() });
      }
      if (method === 'DELETE' && /^\/api\/lessons\/[^/]+$/.test(pathname)) {
        const id = decodeURIComponent(pathname.split('/').pop() || '');
        const out = rejectLesson(id, { reason: 'Deleted by operator', by: 'operator' });
        if (out.error) return sendJson(res, 404, out);
        return sendJson(res, 200, { ok: true, stats: lessonStats() });
      }

      if (method === 'GET' && pathname === '/api/prompts') {
        return sendJson(res, 200, promptCatalog());
      }
      if (method === 'PUT' && pathname === '/api/prompts') {
        const body = await readBody(req);
        try {
          setPrompt(String(body.key || ''), body.value ?? '');
          return sendJson(res, 200, { ok: true, ...promptCatalog() });
        } catch (e) { return sendJson(res, 400, { error: String(e.message || e) }); }
      }
      if (method === 'POST' && pathname === '/api/prompts/reset') {
        const body = await readBody(req).catch(() => ({}));
        try {
          resetPrompts(body.key !== undefined ? String(body.key) : 'all');
          return sendJson(res, 200, { ok: true, ...promptCatalog() });
        } catch (e) { return sendJson(res, 400, { error: String(e.message || e) }); }
      }

      if (method === 'POST' && pathname === '/api/provider/test') {
        const body = await readBody(req);
        if (!body.baseUrl || !body.model) return sendJson(res, 400, { ok: false, error: 'baseUrl and model are required' });
        const result = await testProvider(body);
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/provider/models') {
        const body = await readBody(req);
        if (!body.baseUrl) return sendJson(res, 400, { ok: false, error: 'baseUrl is required', models: [] });
        const result = await listProviderModels(body);
        return sendJson(res, 200, result);
      }
      if (method === 'GET' && pathname === '/api/provider/discover') {
        try {
          const found = await discoverLocalProviders();
          return sendJson(res, 200, { providers: found });
        } catch (e) {
          return sendJson(res, 200, { providers: [], error: String(e.message || e) });
        }
      }

      if (method === 'GET' && pathname === '/api/scans') {
        return sendJson(res, 200, { scans: store.list() });
      }

      if (method === 'POST' && pathname === '/api/scans') {
        const body = await readBody(req);
        const config = normalizeScanConfig(body);
        const scan = createScanRecord(config);
        store.create(scan);
        startScan(scan);
        return sendJson(res, 201, { scan: store.summary(scan) });
      }

      if (method === 'GET' && pathname === '/api/workspace/chats') {
        const storeData = loadWorkspaceStore();
        return sendJson(res, 200, { chats: workspaceChatList(storeData), activeId: storeData.activeId });
      }

      if (method === 'POST' && pathname === '/api/workspace/chats') {
        let body = {};
        try { body = await readBody(req); } catch { body = {}; }
        const storeData = loadWorkspaceStore();
        const now = new Date().toISOString();
        const chat = {
          id: newId('wsc'),
          title: String(body.title || 'New chat').trim().slice(0, 70) || 'New chat',
          createdAt: now,
          updatedAt: now,
          messages: [],
        };
        storeData.chats.unshift(chat);
        storeData.activeId = chat.id;
        saveWorkspaceStore(storeData);
        return sendJson(res, 201, { ok: true, chat: summarizeWorkspaceChat(chat), chats: workspaceChatList(storeData), activeId: storeData.activeId });
      }

      if (method === 'DELETE' && /^\/api\/workspace\/chats\/[^/]+$/.test(pathname)) {
        const chatId = decodeURIComponent(pathname.split('/').pop() || '');
        const storeData = loadWorkspaceStore();
        const idx = storeData.chats.findIndex((c) => c.id === chatId);
        if (idx < 0) return sendJson(res, 404, { error: 'Chat not found' });
        storeData.chats.splice(idx, 1);
        if (storeData.activeId === chatId) storeData.activeId = workspaceChatList(storeData)[0]?.id || '';
        saveWorkspaceStore(storeData);
        return sendJson(res, 200, { ok: true, chats: workspaceChatList(storeData), activeId: storeData.activeId });
      }

      if (method === 'GET' && pathname === '/api/workspace/chat') {
        const storeData = loadWorkspaceStore();
        const chat = ensureWorkspaceChat(storeData, String(url.searchParams.get('chatId') || '').trim());
        saveWorkspaceStore(storeData);
        return sendJson(res, 200, {
          messages: chat.messages || [], chatId: chat.id, chat: summarizeWorkspaceChat(chat),
          chats: workspaceChatList(storeData), activeId: storeData.activeId, scans: store.list(),
        });
      }

      if (method === 'POST' && pathname === '/api/workspace/chat') {
        const body = await readBody(req);
        const message = String(body.message || '').trim();
        if (!message) return sendJson(res, 400, { error: 'message is required' });
        const provider = body.provider && body.provider.baseUrl && body.provider.model ? body.provider : null;
        if (!provider) return sendJson(res, 400, { error: 'Connect an LLM connection before using workspace chat.' });
        const authorized = body.authorized === true;
        const storeData = loadWorkspaceStore();
        const chat = ensureWorkspaceChat(storeData, String(body.chatId || body.chat_id || '').trim());
        const history = Array.isArray(body.history) ? body.history : (chat.messages || []);
        const sideEffects = [];
        const actions = {
          getAssessment: async (id) => {
            const scan = store.get(String(id || '').trim());
            if (!scan) return { error: 'Assessment not found.' };
            return {
              id: scan.id, target: scan.config?.target || '', mode: scan.config?.mode || '', status: scan.status, stage: scan.stage,
              stats: scan.stats || {}, authStatus: scan.authStatus || {},
              scope: { scopeInclude: scan.config?.scopeInclude || [], scopeExclude: scan.config?.scopeExclude || [] },
              reportConfig: scopeSnapshot(scan).report,
              findings: (scan.findings || []).map((f) => ({ id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity, validation: f.validation?.state || '' })),
              candidates: (scan.candidates || []).map((f) => ({ id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity, validation: f.validation?.state || '' })),
              leads: (scan.leads || []).slice(0, 20).map((l) => ({ kind: l.kind, title: l.title, priority: l.priority })),
              plan: scan.plan ? { objective: scan.plan.objective, source: scan.plan.source, steps: (scan.plan.steps || []).map((s) => ({ id: s.id, title: s.title, agent: s.agent, status: s.status })) } : null,
              goal: scan.goal ? { statement: scan.goal.spec?.statement || '', status: scan.goal.status, criteria: scan.goal.criteria || [] } : null,
              blackboard: (scan.blackboard || []).slice(-10).map((b) => ({ agent: b.agentName || b.agentId, kind: b.kind, text: b.text })),
              recentLogs: (scan.logs || []).slice(-15).map((l) => l.message),
            };
          },
          createAssessment: async (args) => {
            try {
              const payload = {
                target: args.target,
                authorized,
                mode: args.mode || (provider ? 'swarm' : 'offline'),
                provider,
                providers: Array.isArray(body.providers) ? body.providers : undefined,
                roleProviders: body.roleProviders,
                useBrowser: args.useBrowser,
                deepScan: args.deepScan,
                maxPages: args.maxPages,
                maxDepth: args.maxDepth,
                maxSteps: args.maxSteps,
                maxLlmCalls: args.maxLlmCalls,
                customInstructions: args.customInstructions,
                goal: args.goal ? { statement: args.goal } : undefined,
              };
              const config = normalizeScanConfig(payload);
              const scan = createScanRecord(config);
              store.create(scan);
              startScan(scan);
              sideEffects.push({ type: 'created', scanId: scan.id, target: config.target });
              return { ok: true, id: scan.id, target: config.target, status: scan.status, mode: config.mode };
            } catch (e) { return { error: String(e.message || e) }; }
          },
          continueAssessment: async (args) => {
            const scan = store.get(String(args.id || '').trim());
            if (!scan) return { error: 'Assessment not found.' };
            if (store.controllers.has(scan.id)) return { error: 'Assessment is already running.' };
            const prov = applyContinuationProvider(scan, { ...body, mode: body.mode }, 'swarm');
            if (!prov.ok) return { error: prov.error };
            if (args.goal) {
              const g = updateScanGoal(scan, { statement: args.goal });
              if (g.error) return g;
            }
            if (args.instructions) scan.config.customInstructions = [scan.config.customInstructions, String(args.instructions)].filter(Boolean).join('\n').slice(0, 6000);
            startContinuation(scan, { kind: 'continue' });
            sideEffects.push({ type: 'continued', scanId: scan.id });
            return { ok: true, id: scan.id, status: 'running' };
          },
          updateGoal: async (args) => {
            const scan = store.get(String(args.id || '').trim());
            if (!scan) return { error: 'Assessment not found.' };
            const res = updateScanGoal(scan, args);
            if (!res.error) { store.persist(scan); sideEffects.push({ type: 'goal', scanId: scan.id }); }
            return res;
          },
          addScope: async (args) => {
            const scan = store.get(String(args.id || '').trim());
            if (!scan) return { error: 'Assessment not found.' };
            const input = Array.isArray(args.patterns) ? args.patterns : [args.pattern, args.scope, args.host, args.domain].filter(Boolean);
            const res = addScopePatterns(scan, input, { agent: 'workspace-chat', source: 'workspace-chat', reason: args.reason || '' });
            if (res.error) return res;
            if (res.changed) {
              store.persist(scan);
              store.emit(scan.id, 'scope', { ...res, scopeChanges: (scan.scopeChanges || []).slice(-10), by: 'workspace-chat' });
              store.emit(scan.id, 'config', { ...scopeSnapshot(scan), by: 'workspace-chat' });
              sideEffects.push({ type: 'scope', scanId: scan.id, action: 'add_scope', patterns: res.added });
            }
            return res;
          },
          removeScope: async (args) => {
            const scan = store.get(String(args.id || '').trim());
            if (!scan) return { error: 'Assessment not found.' };
            const input = Array.isArray(args.patterns) ? args.patterns : [args.pattern, args.scope, args.host, args.domain].filter(Boolean);
            const res = removeScopePatterns(scan, input, { agent: 'workspace-chat', source: 'workspace-chat', reason: args.reason || '' });
            if (res.error) return res;
            if (res.changed) {
              store.persist(scan);
              store.emit(scan.id, 'scope', { ...res, scopeChanges: (scan.scopeChanges || []).slice(-10), by: 'workspace-chat' });
              store.emit(scan.id, 'config', { ...scopeSnapshot(scan), by: 'workspace-chat' });
              sideEffects.push({ type: 'scope', scanId: scan.id, action: 'remove_scope', patterns: [...res.removed, ...res.excluded] });
            }
            return res;
          },
          retestFinding: async (args) => {
            const scan = store.get(String(args.id || '').trim());
            if (!scan) return { error: 'Assessment not found.' };
            if (store.controllers.has(scan.id)) return { error: 'Assessment is already running.' };
            const findingId = String(args.findingId || '').trim();
            const finding = [...(scan.findings || []), ...(scan.candidates || [])].find((f) => f && f.id === findingId);
            if (!finding) return { error: 'Finding not found in this assessment.' };
            const prov = applyContinuationProvider(scan, { ...body, mode: ['solo', 'swarm'].includes(body.mode) ? body.mode : 'solo' }, 'solo');
            if (!prov.ok) return { error: prov.error };
            startContinuation(scan, { kind: 'retest', findingId });
            sideEffects.push({ type: 'retested', scanId: scan.id, findingId });
            return { ok: true, id: scan.id, findingId, status: 'running' };
          },
        };
        let result;
        try {
          result = await runWorkspaceChat({ message, history, provider, authorized, scans: store.list(), actions });
        } catch (e) {
          return sendJson(res, 502, { error: String(e.message || e) });
        }
        const userMsg = { id: newId('chat'), role: 'user', text: message, at: new Date().toISOString() };
        const assistant = { id: newId('chat'), role: 'assistant', text: result.text, tools: result.events || [], at: new Date().toISOString() };
        const messages = [...history.filter((m) => m && (m.role === 'user' || m.role === 'assistant') && String(m.text || '').trim()), userMsg, assistant].slice(-100);
        chat.messages = messages;
        chat.updatedAt = new Date().toISOString();
        if (!chat.title || chat.title === 'New chat') chat.title = workspaceChatTitle(messages);
        storeData.activeId = chat.id;
        saveWorkspaceStore(storeData);
        return sendJson(res, 200, { ok: true, message: assistant, messages, chatId: chat.id, chat: summarizeWorkspaceChat(chat), chats: workspaceChatList(storeData), actions: sideEffects, scans: store.list() });
      }

      const scanMatch = pathname.match(/^\/api\/scans\/([A-Za-z0-9_-]+)(\/.*)?$/);
      if (scanMatch) {
        const id = scanMatch[1];
        const rest = scanMatch[2] || '';
        const scan = store.get(id);
        if (!scan) return sendJson(res, 404, { error: 'Scan not found' });

        if (method === 'GET' && rest === '') return sendJson(res, 200, { scan: store.publicScan(scan) });

        if (method === 'GET' && rest === '/stream') {
          attachStream(req, res, scan);
          return;
        }

        if (method === 'POST' && rest === '/cancel') {
          const controller = store.controllers.get(id);
          if (!controller) return sendJson(res, 409, { error: 'Scan is not running' });
          controller.abort();
          return sendJson(res, 202, { ok: true, id, status: 'cancelling' });
        }

        if (method === 'POST' && rest === '/continue') {
          if (store.controllers.has(id)) return sendJson(res, 409, { error: 'Scan is already running' });
          const body = await readBody(req);
          const prov = applyContinuationProvider(scan, body, 'swarm');
          if (!prov.ok) return sendJson(res, 400, { error: prov.error });
          const budgets = body.budgets && typeof body.budgets === 'object' ? body.budgets : null;
          startContinuation(scan, { kind: 'continue', budgets });
          return sendJson(res, 202, { ok: true, id, status: 'running', kind: 'continue' });
        }

        if (method === 'POST' && rest === '/retest') {
          if (store.controllers.has(id)) return sendJson(res, 409, { error: 'Scan is already running; wait for it to finish or cancel it before retesting.' });
          const body = await readBody(req);
          const findingId = String(body.findingId || '').trim();
          if (!findingId) return sendJson(res, 400, { error: 'findingId is required' });
          const finding = [...(scan.findings || []), ...(scan.candidates || [])].find((f) => f && f.id === findingId);
          if (!finding) return sendJson(res, 404, { error: 'Finding not found in this assessment' });
          const prov = applyContinuationProvider(scan, { ...body, mode: ['solo', 'swarm'].includes(body.mode) ? body.mode : 'solo' }, 'solo');
          if (!prov.ok) return sendJson(res, 400, { error: prov.error });
          const budgets = body.budgets && typeof body.budgets === 'object' ? body.budgets : null;
          startContinuation(scan, { kind: 'retest', findingId, budgets });
          return sendJson(res, 202, { ok: true, id, status: 'running', kind: 'retest', findingId });
        }

        if (method === 'POST' && rest === '/chat') {
          if (store.controllers.has(id)) return sendJson(res, 409, { error: 'Assessment is running. Wait for it to finish or cancel before chatting with live tools.' });
          const body = await readBody(req);
          const message = String(body.message || '').trim();
          if (!message) return sendJson(res, 400, { error: 'message is required' });
          const provider = body.provider && body.provider.baseUrl && body.provider.model ? body.provider : scan.config?.provider;
          if (!provider || !provider.baseUrl || !provider.model) return sendJson(res, 400, { error: 'Connect an LLM connection before using assessment chat.' });
          const emit = (type, payload) => store.emit(id, type, payload);
          const log = (level, msg) => {
            const entry = { t: Date.now(), level, message: msg };
            scan.logs = scan.logs || [];
            scan.logs.push(entry);
            if (scan.logs.length > 1400) scan.logs.splice(0, scan.logs.length - 1400);
            emit('log', entry);
          };
          const runtime = await buildChatRuntime(scan, { log, emit });
          let result;
          try {
            result = await runAssessmentChat({
              scan,
              message,
              history: Array.isArray(body.history) ? body.history : (scan.chat || []),
              provider,
              runtime,
              emit,
              log,
              actions: {
                continueAssessment: async ({ instructions, budgets } = {}) => {
                  if (store.controllers.has(id)) return { error: 'Assessment is already running.' };
                  const prov = applyContinuationProvider(scan, { ...body, mode: body.mode }, 'swarm');
                  if (!prov.ok) return { error: prov.error };
                  if (instructions) scan.config.customInstructions = [scan.config.customInstructions, String(instructions)].filter(Boolean).join('\n').slice(0, 6000);
                  startContinuation(scan, { kind: 'continue', budgets: budgets && typeof budgets === 'object' ? budgets : null });
                  return { started: true, id, status: 'running' };
                },
                retestFinding: async ({ findingId } = {}) => {
                  if (store.controllers.has(id)) return { error: 'Assessment is already running.' };
                  const fid = String(findingId || '').trim();
                  const finding = [...(scan.findings || []), ...(scan.candidates || [])].find((f) => f && f.id === fid);
                  if (!finding) return { error: 'Finding not found in this assessment.' };
                  const prov = applyContinuationProvider(scan, { ...body, mode: ['solo', 'swarm'].includes(body.mode) ? body.mode : 'solo' }, 'solo');
                  if (!prov.ok) return { error: prov.error };
                  startContinuation(scan, { kind: 'retest', findingId: fid });
                  return { started: true, id, findingId: fid, status: 'running' };
                },
              },
            });
          } catch (e) {
            await runtime.close();
            return sendJson(res, 502, { error: String(e.message || e) });
          }
          await runtime.close();
          const userMsg = { id: newId('chat'), role: 'user', text: message, at: new Date().toISOString() };
          const assistant = { id: newId('chat'), role: 'assistant', text: result.text, tools: result.events || [], at: new Date().toISOString() };
          scan.chat = [...(scan.chat || []), userMsg, assistant].slice(-100);
          scan.findings = sortFindings(scan.findings || []);
          recomputeStats(scan);
          try { ensureExplorationGraph(scan, true); } catch { }
          store.persist(scan);
          emit('chat', assistant);
          emit('stats', scan.stats);
          return sendJson(res, 200, { ok: true, message: assistant, chat: scan.chat, stats: scan.stats });
        }

        if (method === 'GET' && rest.startsWith('/screenshots/')) {
          const name = decodeURIComponent(rest.slice('/screenshots/'.length));
          if (!/^[A-Za-z0-9_.-]{1,120}\.png$/i.test(name)) return sendJson(res, 400, { error: 'Invalid screenshot name' });
          const scanKey = String(scan.id || 'scan').replace(/[^A-Za-z0-9_-]/g, '_');
          const file = path.join(ROOT, 'data', 'scans', scanKey, 'screenshots', name);
          if (!fs.existsSync(file)) return sendJson(res, 404, { error: 'Screenshot not found' });
          const buf = fs.readFileSync(file);
          res.writeHead(200, { 'content-type': 'image/png', 'content-length': buf.length, 'cache-control': 'private, max-age=300' });
          res.end(buf);
          return;
        }

        if (method === 'POST' && rest === '/findings/merge') {
          const body = await readBody(req);
          const primaryId = String(body.primaryId || body.primary_id || '').trim();
          const duplicateIds = Array.isArray(body.duplicateIds) ? body.duplicateIds : (Array.isArray(body.duplicate_ids) ? body.duplicate_ids : (body.duplicateId ? [body.duplicateId] : []));
          if (!primaryId) return sendJson(res, 400, { error: 'primaryId is required' });
          if (!duplicateIds.length) return sendJson(res, 400, { error: 'duplicateIds is required' });
          const out = mergeFindings(scan, primaryId, duplicateIds, { agent: String(body.agent || 'operator'), note: String(body.note || '') });
          if (out.error) return sendJson(res, /not found/i.test(out.error) ? 404 : 400, { error: out.error });
          scan.findings = sortFindings(scan.findings || []);
          recomputeStats(scan);
          store.persist(scan);
          store.emit(id, 'findings', scan.findings);
          store.emit(id, 'stats', scan.stats);
          return sendJson(res, 200, out);
        }

        if (method === 'POST' && /^\/findings\/[^/]+\/increment$/.test(rest)) {
          const fid = decodeURIComponent(rest.split('/')[2]);
          const body = await readBody(req);
          const out = incrementFinding(scan, fid, { by: body.by, evidence: body.evidence, note: body.note, source: String(body.source || 'operator'), agent: String(body.agent || 'operator') });
          if (out.error) return sendJson(res, /not found/i.test(out.error) ? 404 : 400, { error: out.error });
          recomputeStats(scan);
          store.persist(scan);
          store.emit(id, 'findings', scan.findings);
          store.emit(id, 'stats', scan.stats);
          return sendJson(res, 200, out);
        }

        if ((method === 'GET' || method === 'PATCH' || method === 'PUT' || method === 'DELETE') && /^\/findings\/[^/]+$/.test(rest)) {
          const fid = decodeURIComponent(rest.split('/')[2]);
          const hit = locateFinding(scan, fid);
          if (!hit) return sendJson(res, 404, { error: 'Finding not found in this assessment' });
          if (method === 'GET') return sendJson(res, 200, { finding: findingDetail(scan, hit.finding) });
          if (method === 'DELETE') {
            let body = {};
            try { body = await readBody(req); } catch { body = {}; }
            const out = deleteFinding(scan, fid, { reason: String(body.reason || url.searchParams.get('reason') || ''), agent: 'operator' });
            if (out.error) return sendJson(res, 404, { error: out.error });
            recomputeStats(scan);
            store.persist(scan);
            store.emit(id, 'findings', scan.findings);
            store.emit(id, 'stats', scan.stats);
            return sendJson(res, 200, out);
          }
          const body = await readBody(req);
          const out = updateFinding(scan, fid, body || {}, { agent: 'operator' });
          if (out.error) return sendJson(res, /not found/i.test(out.error) ? 404 : 400, { error: out.error });
          scan.findings = sortFindings(scan.findings || []);
          scan.candidates = sortFindings(scan.candidates || []);
          recomputeStats(scan);
          store.persist(scan);
          store.emit(id, 'findings', scan.findings);
          store.emit(id, 'stats', scan.stats);
          return sendJson(res, 200, out);
        }

        if ((method === 'PATCH' || method === 'PUT') && rest === '/config') {
          const body = await readBody(req);
          const meta = { agent: 'operator', source: 'configuration-tab', reason: String(body.reason || '').slice(0, 400) };
          let changed = false;
          if (body.addScope !== undefined) {
            const r = addScopePatterns(scan, body.addScope, meta);
            if (r.error) return sendJson(res, 400, { error: r.error });
            changed = changed || r.changed;
          }
          if (body.removeScope !== undefined) {
            const r = removeScopePatterns(scan, body.removeScope, meta);
            if (r.error) return sendJson(res, 400, { error: r.error });
            changed = changed || r.changed;
          }
          if (body.addExclude !== undefined) {
            const add = (Array.isArray(body.addExclude) ? body.addExclude : [body.addExclude]).map((x) => String(x || '').trim()).filter(Boolean);
            const r = setScopeConfig(scan, { scopeExclude: [...(scan.config.scopeExclude || []), ...add] }, meta);
            if (r.error) return sendJson(res, 400, { error: r.error });
            changed = changed || add.length > 0;
          }
          if (body.removeExclude !== undefined) {
            const rem = new Set((Array.isArray(body.removeExclude) ? body.removeExclude : [body.removeExclude]).map((x) => String(x || '').trim().toLowerCase()));
            const r = setScopeConfig(scan, { scopeExclude: (scan.config.scopeExclude || []).filter((x) => !rem.has(String(x || '').trim().toLowerCase())) }, meta);
            if (r.error) return sendJson(res, 400, { error: r.error });
            changed = true;
          }
          if (body.scopeInclude !== undefined || body.scopeExclude !== undefined) {
            const r = setScopeConfig(scan, { scopeInclude: body.scopeInclude, scopeExclude: body.scopeExclude }, meta);
            if (r.error) return sendJson(res, 400, { error: r.error });
            changed = changed || r.changed;
          }
          if (body.report !== undefined) {
            const r = updateReportConfig(scan, body.report, { by: 'operator' });
            changed = true;
          }
          if (body.accounts !== undefined) {
            const rawList = Array.isArray(body.accounts) ? body.accounts.slice(0, 8) : [];
            const cur = Array.isArray(scan.config.accounts) ? scan.config.accounts : [];
            const next = [];
            for (let i = 0; i < rawList.length; i++) {
              const a = rawList[i] && typeof rawList[i] === 'object' ? rawList[i] : {};
              let label = String(a.label || a.name || `account${i + 1}`).trim().slice(0, 60);
              if (!/^[A-Za-z0-9_.-]+$/.test(label) || label === 'default') label = `account${i + 1}`;
              if (next.some((x) => x.label === label)) continue;
              const prev = cur.find((x) => x && x.label === label) || null;
              const keepExisting = a.keepExisting === true || (!a.username && !a.password && !a.cookies && !a.headers && Boolean(prev));
              const headers = {};
              if (a.headers && typeof a.headers === 'object' && !Array.isArray(a.headers)) {
                for (const [k, v] of Object.entries(a.headers).slice(0, 40)) {
                  const key = String(k).trim(); const val = String(v ?? '').slice(0, 3000);
                  if (key && val && !/[\r\n]/.test(key + val)) headers[key] = val;
                }
              }
              next.push({
                label,
                role: String(a.role ?? prev?.role ?? '').slice(0, 80),
                username: a.username ? String(a.username).slice(0, 300) : (keepExisting ? String(prev?.username || '') : ''),
                password: a.password ? String(a.password).slice(0, 500) : (keepExisting ? String(prev?.password || '') : ''),
                headers: Object.keys(headers).length ? headers : (keepExisting ? (prev?.headers || {}) : {}),
                cookies: a.cookies || a.cookie ? String(a.cookies || a.cookie).slice(0, 4000) : (keepExisting ? String(prev?.cookies || '') : ''),
              });
            }
            scan.config.accounts = next;
            changed = true;
          }
          if (body.oob !== undefined && body.oob && typeof body.oob === 'object') {
            const cur = scan.config.oob && typeof scan.config.oob === 'object' ? scan.config.oob : {};
            const raw = body.oob;
            scan.config.oob = {
              enabled: raw.enabled !== undefined ? raw.enabled === true || raw.enabled === 'true' || raw.enabled === 'on' : cur.enabled !== false,
              server: raw.server !== undefined ? String(raw.server || '').trim().slice(0, 300) : String(cur.server || ''),
              token: raw.token ? String(raw.token).slice(0, 300) : String(cur.token || ''),
              pollIntervalMs: clampInt(raw.pollIntervalMs ?? cur.pollIntervalMs, 1000, 10000, 2000),
              waitSeconds: clampInt(raw.waitSeconds ?? cur.waitSeconds, 3, 45, 15),
              maxPayloads: clampInt(raw.maxPayloads ?? cur.maxPayloads, 1, 80, 20),
            };
            changed = true;
          }
          if (changed) {
            store.persist(scan);
            const snap = scopeSnapshot(scan);
            store.emit(id, 'scope', { ...snap, by: 'operator' });
            store.emit(id, 'config', { ...snap, by: 'operator' });
          }
          return sendJson(res, 200, { ok: true, changed, ...scopeSnapshot(scan), reportConfigMeta: scan.reportConfigMeta || null });
        }

        if (method === 'GET' && rest === '/export') {
          const format = (url.searchParams.get('format') || 'md').toLowerCase();
          if (format === 'pdf') {
            try {
              const buf = await generatePdfBuffer(scan);
              res.writeHead(200, { 'content-type': 'application/pdf', 'content-length': buf.length, 'content-disposition': `attachment; filename="webaegis-${id}.pdf"` });
              res.end(buf);
              return;
            } catch (e) { return sendJson(res, 503, { error: String(e.message || e) }); }
          }
          if (format === 'json') {
            const report = JSON.stringify(buildJsonReport(scan), null, 2);
            return sendText(res, 200, report, 'application/json; charset=utf-8', {
              'content-disposition': `attachment; filename="webaegis-${id}.json"`,
            });
          }
          const md = buildMarkdown(scan);
          const disposition = url.searchParams.get('inline') === '1' ? 'inline' : `attachment; filename="webaegis-${id}.md"`;
          return sendText(res, 200, md, 'text/markdown; charset=utf-8', { 'content-disposition': disposition });
        }

        if (method === 'POST' && /^\/findings\/[^/]+\/triage$/.test(rest)) {
          const fid = rest.split('/')[2];
          const body = await readBody(req);
          const result = triageFinding(scan, fid, String(body.status || ''));
          if (!result) return sendJson(res, 404, { error: 'Finding not found' });
          if (result.error) return sendJson(res, 400, { error: result.error });
          return sendJson(res, 200, result);
        }

        if (method === 'DELETE' && rest === '') {
          if (store.controllers.has(id)) return sendJson(res, 409, { error: 'Cancel the running scan first' });
          store.scans.delete(id);
          try { fs.unlinkSync(path.join(ROOT, 'data', 'scans', `${id}.json`)); } catch { }
          return sendJson(res, 200, { ok: true });
        }
      }

      return sendJson(res, 404, { error: 'Not found' });
    }

    // ---------- Static UI ----------
    if ((method === 'GET' || method === 'HEAD') && serveStatic(req, res, pathname)) return;

    return sendText(res, 404, 'Not found');
  } catch (e) {
    if (res.headersSent) { try { res.end(); } catch { } return; }
    const status = e.status || 500;
    if (status >= 500) console.error('[server] error:', e);
    return sendJson(res, status, { error: String(e.message || e) });
  }
});

server.listen(PORT, HOST, () => {
  const browser = findBrowser();
  console.log(`\n  WebAegis harness running at http://${HOST}:${PORT}`);
  console.log(`  Demo target:                http://${HOST}:${PORT}/demo/`);
  console.log(`  Browser engine:             ${browser ? browser : 'not found (static HTTP fallback will be used)'}`);
  console.log(`  Data directory:             ${path.join(ROOT, 'data')}`);
  console.log(`  UI authentication:          ${UI_AUTH_REQUIRED ? `enabled (login page at /login, user: ${auth.user})` : 'disabled (bind to loopback / use a proxy or set WEBAEGIS_UI_USER + WEBAEGIS_UI_PASSWORD)'}`);
  console.log(`  Kali sandbox:               ${process.env.KALI_TOOL_URL ? `configured at ${process.env.KALI_TOOL_URL}${process.env.KALI_TOKEN ? ' (token set)' : ' (WARNING: KALI_TOKEN is empty)'}` : 'not configured'}`);
  console.log('');
});

process.on('SIGINT', () => {
  for (const c of store.controllers.values()) { try { c.abort(); } catch { } }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 500);
});

export { server, store };
