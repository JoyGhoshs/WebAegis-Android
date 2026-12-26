import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SEVERITY_RANK, sortFindings, severityCounts, isValidFinding } from './findings.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA_DIR = path.join(ROOT, 'data');
const SCAN_DIR = path.join(DATA_DIR, 'scans');
const MAX_PERSISTED = 60;

export function sanitizePublicConfig(config = {}) {
  const out = { ...config };
  if (out.provider) {
    out.provider = { ...out.provider };
    delete out.provider.apiKey;
    delete out.provider.headers;
  }
  if (Array.isArray(out.providers)) {
    out.providers = out.providers.map((p) => {
      const q = { ...(p || {}) };
      delete q.apiKey;
      delete q.headers;
      return q;
    });
  }
  if (out.roleProviders && typeof out.roleProviders === 'object') out.roleProviders = { ...out.roleProviders };
  if (Array.isArray(out.accounts)) out.accounts = out.accounts.map((a) => ({ label: String(a?.label || ''), role: String(a?.role || ''), configured: true }));
  if (out.oob && typeof out.oob === 'object') { const o = { ...out.oob }; delete o.token; out.oob = o; }
  if (out.auth) {
    const a = { ...out.auth };
    // Never expose authentication secrets (password, cookies, auth headers, username).
    for (const k of ['password', 'username', 'cookies', 'headers', 'headersText', 'usernameSelector', 'passwordSelector', 'submitSelector', 'tokenField']) delete a[k];
    delete a.passwordField;
    delete a.usernameField;
    out.auth = a;
  }
  return out;
}

export class Store {
  constructor() {
    this.scans = new Map();
    this.subscribers = new Map();
    this.controllers = new Map();
    this._load();
  }

  _load() {
    try {
      fs.mkdirSync(SCAN_DIR, { recursive: true });
      const files = fs.readdirSync(SCAN_DIR).filter((f) => f.endsWith('.json'));
      const loaded = [];
      for (const file of files) {
        try {
          const raw = fs.readFileSync(path.join(SCAN_DIR, file), 'utf8');
          const scan = JSON.parse(raw);
          if (!scan?.id) continue;
          scan.scripts = (scan.scripts || []).map((s) => ({ ...s, content: '' }));
          if (scan.status === 'running' || scan.status === 'queued') {
            scan.status = 'error';
            scan.error = 'Server restarted while scan was running';
            scan.stage = 'done';
          }
          loaded.push(scan);
        } catch { /* skip corrupt file */ }
      }
      loaded.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      for (const scan of loaded.slice(0, MAX_PERSISTED)) this.scans.set(scan.id, scan);
    } catch { }
  }

  create(scan) {
    this.scans.set(scan.id, scan);
    return scan;
  }

  get(id) {
    return this.scans.get(id) || null;
  }

  list() {
    return [...this.scans.values()]
      .map((s) => this.summary(s))
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
  }

  summary(scan) {
    return {
      id: scan.id,
      target: scan.config?.target,
      mode: scan.config?.mode,
      status: scan.status,
      stage: scan.stage,
      progress: scan.progress,
      crawlerMode: scan.crawlerMode || '',
      createdAt: scan.createdAt,
      finishedAt: scan.finishedAt || '',
      stats: scan.stats || {},
      error: scan.error || '',
      provider: scan.config?.provider ? { wire: scan.config.provider.wire, model: scan.config.provider.model } : null,
      usage: scan.usage ? {
        llmCalls: Number(scan.usage.llmCalls) || 0,
        inputTokens: Number(scan.usage.inputTokens) || 0,
        outputTokens: Number(scan.usage.outputTokens) || 0,
        totalTokens: Number(scan.usage.totalTokens) || 0,
      } : null,
    };
  }

  publicScan(scan) {
    const scripts = (scan.scripts || []).map(({ content, ...meta }) => meta);
    const pages = (scan.pages || []).map(({ html, ...meta }) => meta);
    const apiSamples = (scan.apiSamples || []).map((s) => ({ ...s, responsePreview: String(s.responsePreview || '').slice(0, 800) }));
    const { _internal, _authSession, _resume, ...rest } = scan;
    return {
      ...rest,
      config: sanitizePublicConfig(scan.config || {}),
      scripts, pages, apiSamples,
      leads: scan.leads || [],
      candidates: scan.candidates || [],
      interactions: scan.interactions || [],
      browserActions: scan.browserActions || [],
      hardening: scan.hardening || [],
      techProfile: scan.techProfile || null,
      toolRuns: scan.toolRuns || [],
      shellRuns: scan.shellRuns || [],
      research: scan.research || [],
      requests: scan.requests || [],
      kbReferences: scan.kbReferences || [],
      plan: scan.plan || null,
      judge: scan.judge || null,
      proofSummary: scan.proofSummary || null,
      scriptContentsAvailable: false,
    };
  }

  persist(scan) {
    try {
      fs.mkdirSync(SCAN_DIR, { recursive: true });
      const clone = {
        ...scan,
        config: sanitizePublicConfig(scan.config || {}),
        scripts: (scan.scripts || []).map(({ content, ...meta }) => meta),
        pages: (scan.pages || []).map(({ html, ...meta }) => meta),
        apiSamples: (scan.apiSamples || []).map((s) => ({ ...s, responsePreview: String(s.responsePreview || '').slice(0, 800) })),
        candidates: scan.candidates || [],
        interactions: scan.interactions || [],
        browserActions: scan.browserActions || [],
        hardening: scan.hardening || [],
        techProfile: scan.techProfile || null,
        toolRuns: scan.toolRuns || [],
        shellRuns: scan.shellRuns || [],
        research: scan.research || [],
        requests: scan.requests || [],
        kbReferences: scan.kbReferences || [],
        plan: scan.plan || null,
        judge: scan.judge || null,
        proofSummary: scan.proofSummary || null,
        _internal: undefined,
        _authSession: undefined,
        _resume: undefined,
      };
      delete clone.controllers;
      fs.writeFileSync(path.join(SCAN_DIR, `${scan.id}.json`), JSON.stringify(clone));
      const files = fs.readdirSync(SCAN_DIR).filter((f) => f.endsWith('.json')).sort();
      while (files.length > MAX_PERSISTED) {
        const oldest = files.shift();
        try { fs.unlinkSync(path.join(SCAN_DIR, oldest)); } catch { }
      }
    } catch (e) {
      // Persistence is best-effort; never fail a scan for it.
      console.error('[store] persist failed:', e.message);
    }
  }

  subscribe(id, res) {
    if (!this.subscribers.has(id)) this.subscribers.set(id, new Set());
    this.subscribers.get(id).add(res);
    return () => {
      const set = this.subscribers.get(id);
      if (set) { set.delete(res); if (set.size === 0) this.subscribers.delete(id); }
    };
  }

  emit(id, type, payload) {
    const set = this.subscribers.get(id);
    if (!set || set.size === 0) return;
    const frame = `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of set) {
      try { res.write(frame); } catch { /* ignore broken pipe */ }
    }
  }
}

export function recomputeStats(scan) {
  const combined = [...(scan.findings || []), ...(scan.candidates || [])];
  const seen = new Set();
  const all = [];
  for (const f of combined) {
    if (!f || seen.has(f.id)) continue;
    seen.add(f.id);
    all.push(f);
  }
  const valid = all.filter(isValidFinding);
  const candidates = all.filter((f) => !isValidFinding(f));
  scan.findings = sortFindings(scan.findings || []);
  const bySeverity = severityCounts(valid);
  scan.stats = {
    pages: (scan.pages || []).length,
    scripts: (scan.scripts || []).length,
    endpoints: (scan.endpoints || []).length,
    networkRequests: scan.networkCount || 0,
    sourceMaps: (scan.sourceMaps || []).filter((m) => m.exposed).length,
    secrets: valid.filter((f) => f.category === 'secrets').length,
    findings: valid.length,
    candidates: candidates.length,
    confirmed: valid.filter((f) => f.validation?.state === 'confirmed').length,
    observed: valid.filter((f) => f.validation?.state === 'observed').length,
    leads: (scan.leads || []).length,
    forms: (scan.forms || []).length,
    apiSamples: (scan.apiSamples || []).length,
    verified: valid.filter((f) => f.validation?.state === 'confirmed').length,
    authenticated: Boolean(scan.authStatus?.ok),
    probes: (scan.probes || []).length,
    interactions: (scan.interactions || []).length,
    browserActions: (scan.browserActions || []).length,
    toolRuns: (scan.toolRuns || []).length,
    hardening: (scan.hardening || []).length,
    shellRuns: (scan.shellRuns || []).length,
    research: (scan.research || []).length,
    webSearches: (scan.research || []).filter((r) => r.kind === 'search').length,
    webFetches: (scan.research || []).filter((r) => r.kind === 'fetch').length,
    requests: (scan.requests || []).length,
    kbReferences: (scan.kbReferences || []).length,
    planSteps: (scan.plan?.steps || []).length,
    bySeverity,
    critical: bySeverity.critical,
    high: bySeverity.high,
  };
  return scan.stats;
}

export { ROOT, DATA_DIR, SCAN_DIR };
