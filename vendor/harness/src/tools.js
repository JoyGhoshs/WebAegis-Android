// Structured tool catalog + runner for the Kali toolbox container.
// Every tool is called with a builder-generated argv (no shell). Targets are pinned to the
// in-scope host; active scanners require the scan's `activeTools` permission; every run is logged.
import { TOOL_CATALOG } from './tool-catalog.js';
import { hostMatchesPattern, hostInScope } from './scope.js';

export { TOOL_CATALOG };

const DESTRUCTIVE_RE = /(?:^|\/|-|_)(?:logout|log-out|signout|sign-out|delete|destroy|remove|revoke|unsubscribe|deactivate|disable|cancel|refund|charge|pay|purchase|checkout|withdraw|transfer|reset)(?:$|\/|-|_|\?)/i;

function normalizeOptions(def, raw) {
  const out = {};
  const rawOpts = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  for (const [key, spec] of Object.entries(def.options || {})) {
    let v = rawOpts[key];
    if (v === undefined || v === null || v === '') v = spec.default;
    if (spec.type === 'enum') {
      const val = String(v);
      if (!spec.values.includes(val)) throw new Error(`Invalid option ${key}=${JSON.stringify(v)}. Allowed: ${spec.values.join(', ')}`);
      out[key] = val;
    } else if (spec.type === 'int') {
      const n = Number(v);
      if (!Number.isFinite(n) || n < spec.min || n > spec.max) throw new Error(`Invalid option ${key}=${JSON.stringify(v)}. Expected integer ${spec.min}..${spec.max}`);
      out[key] = String(Math.round(n));
    } else if (spec.type === 'string') {
      const val = String(v);
      if (spec.pattern && !new RegExp(spec.pattern).test(val)) throw new Error(`Invalid option ${key}=${JSON.stringify(v)}.`);
      if (val.length > (spec.maxLength || 80)) throw new Error(`Option ${key} is too long.`);
      out[key] = val;
    }
  }
  return out;
}

export function normalizeToolRunnerConfig(raw = {}) {
  const baseUrl = String(raw.baseUrl || process.env.KALI_TOOL_URL || '').trim().replace(/\/+$/, '');
  return {
    baseUrl,
    token: String(raw.token || process.env.KALI_TOKEN || '').trim(),
    activeTools: raw.activeTools !== false,
    maxToolRuns: Math.min(Math.max(0, Number(raw.maxToolRuns ?? 8)), 30),
    timeoutMs: Math.min(Math.max(5000, Number(raw.timeoutMs) || 95000), 180000),
  };
}

export class ToolRunner {
  constructor({ target, origin, scopeInclude = [], scopeExclude = [], baseUrl, token, activeTools = true, maxToolRuns = 8, timeoutMs = 95000, fetchImpl = fetch } = {}) {
    this.target = target || '';
    this.origin = origin || (target ? new URL(target).origin : '');
    this.targetHost = target ? new URL(target).hostname : '';
    this.scopeInclude = Array.isArray(scopeInclude) ? scopeInclude : [];
    this.scopeExclude = Array.isArray(scopeExclude) ? scopeExclude : [];
    this.baseUrl = String(baseUrl || '').trim().replace(/\/+$/, '');
    this.token = String(token || '').trim();
    this.activeTools = activeTools !== false;
    this.maxToolRuns = Math.min(Math.max(0, Number(maxToolRuns) || 0), 30);
    this.timeoutMs = Math.min(Math.max(5000, Number(timeoutMs) || 95000), 180000);
    this.fetchImpl = fetchImpl;
    this.runs = 0;
    this.healthCache = null;
  }

  get configured() { return Boolean(this.baseUrl); }
  get remaining() { return Math.max(0, this.maxToolRuns - this.runs); }

  extendRuns(n) {
    this.maxToolRuns = Math.min(this.maxToolRuns + Math.max(0, Math.trunc(Number(n) || 0)), 300);
    return this.remaining;
  }

  _scopeMatch(host) {
    return hostInScope(this.scopeInclude, host);
  }
  _scopeAllowed(host) {
    if (!host) return false;
    const h = host.toLowerCase();
    if (hostInScope(this.scopeExclude, h)) return false;
    if (h === this.targetHost.toLowerCase()) return true;
    return this._scopeMatch(h);
  }

  _validateTarget(def, rawTarget) {
    const raw = String(rawTarget || '').trim();
    if (!raw) throw new Error('target is required');
    if (/[\s\r\n]/.test(raw) || raw.length > 500) throw new Error('Invalid target value');
    if (def.targetType === 'host') {
      let host = raw;
      try { if (/^https?:\/\//i.test(raw)) host = new URL(raw).hostname; } catch { /* treat as host */ }
      if (!/^[A-Za-z0-9.\-:[\]]+$/.test(host)) throw new Error('Invalid host target (use a hostname or IP)');
      if (!this._scopeAllowed(host)) throw new Error(`Target host '${host}' is outside the scan scope (${this.targetHost}). Add it to scopeInclude to allow it.`);
      return host;
    }
    if (def.targetType === 'text') {
      if (raw.startsWith('-') || !/^[A-Za-z0-9][A-Za-z0-9 ._:@/+,-]{0,179}$/.test(raw)) throw new Error('Invalid text query target');
      return raw;
    }
    let u;
    try { u = new URL(raw, this.origin); } catch { throw new Error('Invalid URL target'); }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http/https URLs are allowed.');
    if (!this._scopeAllowed(u.hostname)) throw new Error(`Target host '${u.hostname}' is outside the scan scope (${this.targetHost}). Add it to scopeInclude to allow it.`);
    if (DESTRUCTIVE_RE.test(u.pathname + u.search)) throw new Error('Refusing a target path that looks state-changing (delete/pay/reset/…).');
    u.hash = '';
    return u.href;
  }

  async health() {
    if (!this.configured) return { configured: false, ok: false, available: [], error: 'Kali tool server not configured (set KALI_TOOL_URL / run via docker compose).' };
    if (this.healthCache && Date.now() - this.healthCache.t < 15000) return this.healthCache.v;
    let v;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 3500);
      const res = await this.fetchImpl(`${this.baseUrl}/health`, { headers: this.token ? { 'X-WebAegis-Token': this.token } : {}, signal: ctrl.signal });
      clearTimeout(timer);
      const data = await res.json().catch(() => ({}));
      if (res.ok) v = { configured: true, ok: true, available: Array.isArray(data.available) ? data.available : [], error: '' };
      else v = { configured: true, ok: false, available: [], error: `Tool server HTTP ${res.status}` };
    } catch (e) {
      v = { configured: true, ok: false, available: [], error: String(e.message || e).slice(0, 160) };
    }
    this.healthCache = { t: Date.now(), v };
    return v;
  }

  async listWordlists() {
    if (!this.configured) return { ok: false, error: 'Kali tool server not configured.', wordlists: [] };
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      const res = await this.fetchImpl(`${this.baseUrl}/wordlists`, { headers: this.token ? { 'X-WebAegis-Token': this.token } : {}, signal: ctrl.signal });
      clearTimeout(timer);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, error: data.error || `Tool server HTTP ${res.status}`, wordlists: [] };
      return {
        ok: true,
        roots: Array.isArray(data.roots) ? data.roots : [],
        wordlists: Array.isArray(data.wordlists) ? data.wordlists : [],
      };
    } catch (e) {
      return { ok: false, error: String(e.message || e).slice(0, 180), wordlists: [] };
    }
  }

  async catalogStatus() {
    const h = await this.health();
    const available = new Set(h.available || []);
    return TOOL_CATALOG.map((def) => ({
      id: def.id, title: def.title, category: def.category, risk: def.risk, binary: def.binary, description: def.description,
      available: Boolean(h.ok && (available.has(def.binary) || (def.altBinary && available.has(def.altBinary)))),
      allowedByPolicy: def.risk !== 'active' || this.activeTools,
      options: Object.fromEntries(Object.entries(def.options || {}).map(([k, v]) => [k, { type: v.type, values: v.values, default: v.default, min: v.min, max: v.max, description: v.description }])),
    }));
  }

  catalogPromptText() {
    const lines = [];
    for (const def of TOOL_CATALOG) {
      const opts = Object.entries(def.options || {}).map(([k, v]) => `${k}=${v.values ? `[${v.values.join('|')}]` : v.type}`).join(' ');
      const riskNote = def.risk === 'active' ? (this.activeTools ? 'active-allowed' : 'active-DISABLED') : 'safe';
      lines.push(`- ${def.id} (${riskNote}; target: ${def.targetType}) — ${def.description}${opts ? ` Options: ${opts}` : ''}`);
    }
    return lines.join('\n');
  }

  async run({ tool, target, options, reason } = {}) {
    const def = TOOL_CATALOG.find((t) => t.id === tool);
    if (!def) throw new Error(`Unknown tool '${tool}'. Use tool_list to see available tools.`);
    if (def.risk === 'active' && !this.activeTools) throw new Error(`Tool '${tool}' is an active scanner and is disabled for this scan (enable "Active Kali tools" only on authorized targets).`);
    if (this.runs >= this.maxToolRuns) throw new Error(`Tool-run budget exhausted (${this.maxToolRuns} per scan).`);
    if (!this.configured) throw new Error('Kali tool runner is not configured. Start the stack with docker compose (harness + kali) or set KALI_TOOL_URL.');
    const h = await this.health();
    if (!h.ok) throw new Error(`Kali tool server is unreachable: ${h.error}`);
    const avail = new Set(h.available || []);
    if (!avail.has(def.binary) && !(def.altBinary && avail.has(def.altBinary))) throw new Error(`Tool binary '${def.binary}' is not installed in the Kali container.`);
    const cleanTarget = this._validateTarget(def, target);
    const opts = normalizeOptions(def, options);
    const argv = def.build({ target: cleanTarget, options: opts });
    if (!Array.isArray(argv) || argv.length === 0 || argv.length > 24) throw new Error('Internal tool argument build failed');
    for (const a of argv) {
      if (typeof a !== 'string' || a.length > 400 || /[\r\n\0]/.test(a)) throw new Error('Invalid tool argument');
    }
    const timeoutMs = Math.min(def.timeoutMs || this.timeoutMs, this.timeoutMs);
    this.runs++;
    const t0 = Date.now();
    let data;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs + 5000);
      const res = await this.fetchImpl(`${this.baseUrl}/run`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(this.token ? { 'X-WebAegis-Token': this.token } : {}) },
        body: JSON.stringify({ binary: def.binary, args: argv, timeoutMs, tool: def.id }),
        signal: ctrl.signal,
      });
      clearTimeout(timer);
      data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `Kali tool server HTTP ${res.status}`);
    } catch (e) {
      const msg = String(e.message || e).includes('aborted') ? `Tool timed out after ${Math.round(timeoutMs / 1000)}s` : String(e.message || e);
      throw new Error(`Tool run failed: ${msg}`);
    }
    const output = String(data.output || '').slice(0, 12000);
    return {
      ok: Boolean(data.ok), exitCode: data.exitCode ?? -1, timedOut: Boolean(data.timedOut),
      tool: def.id, title: def.title, target: cleanTarget, options: opts, argvPreview: `${def.binary} ${argv.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(' ')}`.slice(0, 400),
      durationMs: data.durationMs ?? (Date.now() - t0), output, outputPreview: output.replace(/\s+/g, ' ').slice(0, 700),
      reason: String(reason || '').slice(0, 220), at: new Date().toISOString(),
    };
  }
}

export function toolCatalogSummary() {
  return TOOL_CATALOG.map((t) => ({ id: t.id, title: t.title, category: t.category, risk: t.risk, binary: t.binary, description: t.description }));
}
