// Provider adapters: one neutral chat/tool contract, two wire formats.
// - OpenAI-compatible:  POST {base}/chat/completions  (tools: {type:"function", function:{...}}, response_format json_schema)
// - Anthropic-compatible: POST {base}/v1/messages      (tools: {name, input_schema}, tool_use/tool_result blocks, output_config.format)
import fs from 'node:fs';

function isInContainer() {
  try {
    if (fs.existsSync('/.dockerenv')) return true;
    if (fs.existsSync('/run/.containerenv')) return true;
    const cg = fs.existsSync('/proc/1/cgroup') ? fs.readFileSync('/proc/1/cgroup', 'utf8') : '';
    return /docker|containerd|kubepods|podman/i.test(cg);
  } catch { return false; }
}

function providerBaseCandidates(wire, baseUrl) {
  const raw = String(baseUrl || '').trim().replace(/\/+$/, '');
  const out = [];
  const add = (b) => { const v = String(b || '').trim().replace(/\/+$/, ''); if (v && !out.includes(v)) out.push(v); };
  add(raw);
  let u;
  try { u = new URL(raw); } catch { return out; }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const loopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0';
  if (!loopback) return out;
  const alias = String(process.env.WEBAEGIS_PROVIDER_HOST_ALIAS || '').trim();
  if (alias) {
    try { const x = new URL(raw); x.hostname = alias; add(x.href); } catch { }
  }
  if (isInContainer()) {
    for (const h of ['host.docker.internal', 'gateway.docker.internal']) {
      try { const x = new URL(raw); x.hostname = h; add(x.href); } catch { }
    }
  } else {
    for (const h of ['127.0.0.1', 'localhost']) {
      if (h === host || (host === '::1' && h === '127.0.0.1')) continue;
      try { const x = new URL(raw); x.hostname = h; add(x.href); } catch { }
    }
  }
  return out;
}

function providerEndpointCandidates(wire, baseUrl) {
  const urls = [];
  for (const base of providerBaseCandidates(wire, baseUrl)) {
    const url = wire === 'anthropic' ? anthropicUrl(base) : openaiUrl(base);
    if (!urls.includes(url)) urls.push(url);
  }
  return urls;
}

function describeFetchError(e, url) {
  const cause = e && e.cause ? e.cause : null;
  const nested = Array.isArray(cause?.errors) ? cause.errors : [];
  const first = nested.find((x) => x?.code) || nested[0] || null;
  const code = String(cause?.code || cause?.errno || first?.code || e?.code || e?.errno || '').trim();
  const parts = [];
  for (const x of [cause, ...nested]) {
    if (!x) continue;
    const msg = x.message ? String(x.message).replace(/\s+/g, ' ').trim() : '';
    const where = [x.syscall, x.address ? `${x.address}${x.port ? `:${x.port}` : ''}` : ''].filter(Boolean).join(' ');
    const text = [msg, where && !msg.includes(where) ? where : ''].filter(Boolean).join(' ');
    if (text && !parts.includes(text)) parts.push(text);
  }
  if (!parts.length && e?.message && e.message !== 'fetch failed') parts.push(String(e.message).slice(0, 220));
  const detail = parts.join('; ').slice(0, 320);
  const head = code ? `Provider unreachable (${code})` : 'Provider unreachable (fetch failed)';
  return { code: code || 'FETCH_FAILED', detail, message: `${head} at ${url}${detail ? `: ${detail}` : ''}` };
}

function providerNetworkHint(originalBaseUrl, tried) {
  let host = '';
  try { host = new URL(String(originalBaseUrl || '')).hostname.toLowerCase(); } catch { }
  const loop = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0';
  if (isInContainer() && loop) {
    return ` The harness is running in Docker. With host networking localhost is the host (verify the provider is running on that port); with bridge networking localhost is the container, so use host.docker.internal or set WEBAEGIS_PROVIDER_HOST_ALIAS to the provider's host IP. Tried: ${tried.join(', ')}`;
  }
  if (loop) return ` Make sure the provider is running and listening on ${host} (Tried: ${tried.join(', ')}).`;
  return ` Check that the URL is reachable from this machine (DNS/firewall/TLS), and that it points to the API base path (for OpenAI-compatible endpoints usually ending in /v1). Tried: ${tried.join(', ')}`;
}

const DEFAULT_BASE = {
  openai: 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com/v1',
};

const DEFAULT_MODEL = {
  openai: 'gpt-4o-mini',
  anthropic: 'claude-sonnet-4-5',
};

function clamp(n, min, max, fallback) {
  const v = Number(n);
  if (!Number.isFinite(v)) return fallback;
  return Math.min(max, Math.max(min, v));
}

function sanitizeHeaders(input) {
  let obj = input;
  if (typeof input === 'string') {
    try { obj = input.trim() ? JSON.parse(input) : {}; } catch { obj = {}; }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return {};
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!k || v === undefined || v === null) continue;
    const key = String(k).trim();
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(key)) continue;
    out[key] = String(v).replace(/[\r\n]/g, '');
  }
  return out;
}

export function normalizeProvider(raw = {}) {
  const wire = String(raw.wire || 'openai').toLowerCase() === 'anthropic' ? 'anthropic' : 'openai';
  const baseUrl = String(raw.baseUrl || DEFAULT_BASE[wire]).trim().replace(/\/+$/, '');
  return {
    id: raw.id ? String(raw.id).slice(0, 60) : '',
    label: raw.label ? String(raw.label).slice(0, 100) : '',
    wire,
    baseUrl,
    apiKey: String(raw.apiKey || '').trim(),
    model: String(raw.model || DEFAULT_MODEL[wire]).trim(),
    headers: sanitizeHeaders(raw.headers),
    temperature: clamp(raw.temperature, 0, 2, 0.2),
    maxTokens: clamp(raw.maxTokens, 64, 32000, 2048),
    timeoutMs: clamp(raw.timeoutMs, 5000, 600000, 120000),
    authStyle: raw.authStyle === 'bearer' ? 'bearer' : 'x-api-key',
    anthropicVersion: String(raw.anthropicVersion || '2023-06-01'),
  };
}

export function openaiUrl(base) {
  let b = String(base || DEFAULT_BASE.openai).replace(/\/+$/, '');
  if (/\/chat\/completions$/.test(b)) return b;
  try {
    const u = new URL(b);
    if (u.pathname === '/' || u.pathname === '') b += '/v1';
  } catch { /* keep as-is */ }
  return b + '/chat/completions';
}

export function anthropicUrl(base) {
  let b = String(base || DEFAULT_BASE.anthropic).replace(/\/+$/, '');
  if (/\/messages$/.test(b)) return b;
  try {
    const u = new URL(b);
    if (u.pathname === '/' || u.pathname === '') b += '/v1';
  } catch { /* keep as-is */ }
  return b + '/messages';
}

export function toOpenAITools(tools) {
  return (tools || []).map((t) => ({
    type: 'function',
    function: {
      name: t.name,
      description: t.description || '',
      parameters: t.parameters || { type: 'object', properties: {} },
    },
  }));
}

export function toAnthropicTools(tools) {
  return (tools || []).map((t) => ({
    name: t.name,
    description: t.description || '',
    input_schema: t.parameters || { type: 'object', properties: {} },
  }));
}

function stringifyContent(content) {
  if (typeof content === 'string') return content;
  try { return JSON.stringify(content); } catch { return String(content ?? ''); }
}

export function toOpenAIMessages(system, messages) {
  const out = [];
  if (system) out.push({ role: 'system', content: system });
  for (const m of messages) {
    if (m.role === 'user') {
      out.push({ role: 'user', content: stringifyContent(m.content) });
    } else if (m.role === 'assistant') {
      const msg = { role: 'assistant', content: m.content || null };
      if (m.toolCalls?.length) {
        msg.tool_calls = m.toolCalls.map((tc) => ({
          id: tc.id,
          type: 'function',
          function: { name: tc.name, arguments: typeof tc.arguments === 'string' ? tc.arguments : JSON.stringify(tc.arguments || {}) },
        }));
      }
      out.push(msg);
    } else if (m.role === 'tool') {
      out.push({ role: 'tool', tool_call_id: m.toolCallId, content: stringifyContent(m.content) });
    }
  }
  return out;
}

function safeParseArgs(args) {
  if (args && typeof args === 'object') return args;
  if (typeof args !== 'string') return {};
  try {
    const parsed = JSON.parse(args);
    return parsed && typeof parsed === 'object' ? parsed : { value: parsed };
  } catch {
    const extracted = extractJson(args);
    return extracted && typeof extracted === 'object' ? extracted : {};
  }
}

export function toAnthropicMessages(messages) {
  const out = [];
  const pushMerged = (role, blocks) => {
    if (!blocks.length) return;
    const last = out[out.length - 1];
    if (last && last.role === role) last.content.push(...blocks);
    else out.push({ role, content: blocks });
  };
  for (const m of messages) {
    if (m.role === 'user') {
      pushMerged('user', [{ type: 'text', text: stringifyContent(m.content) }]);
    } else if (m.role === 'assistant') {
      const blocks = [];
      if (m.content) blocks.push({ type: 'text', text: stringifyContent(m.content) });
      for (const tc of m.toolCalls || []) {
        blocks.push({ type: 'tool_use', id: tc.id, name: tc.name, input: safeParseArgs(tc.arguments) });
      }
      if (blocks.length) pushMerged('assistant', blocks);
    } else if (m.role === 'tool') {
      pushMerged('user', [{ type: 'tool_result', tool_use_id: m.toolCallId, content: stringifyContent(m.content) }]);
    }
  }
  return out;
}

export function extractJson(text) {
  if (text == null) return null;
  if (typeof text === 'object') return text;
  let s = String(text).trim();
  if (!s) return null;
  const fence = s.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) s = fence[1].trim();
  try { return JSON.parse(s); } catch { /* continue */ }
  const candidates = [];
  const firstObj = s.indexOf('{');
  const firstArr = s.indexOf('[');
  if (firstObj >= 0) candidates.push([firstObj, s.lastIndexOf('}')]);
  if (firstArr >= 0) candidates.push([firstArr, s.lastIndexOf(']')]);
  candidates.sort((a, b) => a[0] - b[0]);
  for (const [a, b] of candidates) {
    if (a >= 0 && b > a) {
      try { return JSON.parse(s.slice(a, b + 1)); } catch { /* continue */ }
    }
  }
  return null;
}

function providerError(status, bodyText, url) {
  let detail = bodyText || '';
  try {
    const parsed = JSON.parse(bodyText);
    detail = parsed?.error?.message || parsed?.error?.type || parsed?.message || detail;
  } catch { /* keep raw */ }
  detail = String(detail).replace(/\s+/g, ' ').slice(0, 500);
  const authHint = status === 401 || status === 403 ? ' — the provider is reachable but rejected authentication; check the API key.' : '';
  const err = new Error(`Provider request failed (${status}) at ${url}: ${detail}${authHint}`);
  err.status = status;
  err.body = detail;
  err.bodyFull = String(bodyText || '').slice(0, 6000);
  return err;
}

const providerGates = new Map();
const PROVIDER_THROTTLE_STATUSES = new Set([429, 503]);

function providerGateKey(baseUrl, wire = 'openai') {
  return `${wire}:${String(baseUrl || '').replace(/\/+$/, '').toLowerCase()}`;
}

function providerEnvInt(name, fallback, min, max) {
  const v = Number(process.env[name]);
  if (!Number.isFinite(v)) return fallback;
  return Math.min(max, Math.max(min, Math.round(v)));
}

function retryAfterHeaderMs(headers) {
  try {
    const raw = headers?.get ? headers.get('retry-after') : headers?.['retry-after'];
    if (!raw) return 0;
    const sec = Number(raw);
    if (Number.isFinite(sec)) return Math.max(0, Math.min(60000, Math.round(sec * 1000)));
    const at = Date.parse(raw);
    if (Number.isFinite(at)) return Math.max(0, Math.min(60000, at - Date.now()));
  } catch { }
  return 0;
}

function getProviderGate(baseUrl, wire = 'openai') {
  const key = providerGateKey(baseUrl, wire);
  let gate = providerGates.get(key);
  if (!gate) {
    const maxConcurrency = providerEnvInt('WEBAEGIS_PROVIDER_CONCURRENCY', 4, 1, 8);
    gate = {
      key, baseUrl: String(baseUrl || ''), wire,
      limit: maxConcurrency, maxConcurrency, active: 0, cooldownUntil: 0,
      baseDelayMs: providerEnvInt('WEBAEGIS_PROVIDER_RETRY_BASE_MS', 1200, 0, 60000),
      maxDelayMs: providerEnvInt('WEBAEGIS_PROVIDER_RETRY_MAX_MS', 8000, 100, 120000),
      maxRetries: providerEnvInt('WEBAEGIS_PROVIDER_MAX_RETRIES', 2, 0, 12),
      penalty: 0, successes: 0, throttled: 0, lastStatus: 0, lastDelayMs: 0,
      lastThrottleAt: '', lastReason: '', updatedAt: '',
    };
    providerGates.set(key, gate);
  }
  return gate;
}

function providerSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

async function acquireProviderSlot(gate) {
  for (;;) {
    const waitCooldown = gate.cooldownUntil - Date.now();
    if (waitCooldown > 0) { await providerSleep(Math.min(waitCooldown, 2000)); continue; }
    if (gate.active >= gate.maxConcurrency || gate.active >= gate.limit) { await providerSleep(25); continue; }
    gate.active++;
    return;
  }
}

function releaseProviderSlot(gate) {
  gate.active = Math.max(0, gate.active - 1);
}

function noteProviderSuccess(gate) {
  gate.successes++;
  gate.updatedAt = new Date().toISOString();
  if (gate.penalty > 0) gate.penalty = Math.max(0, gate.penalty - 1);
  if (gate.penalty === 0 && gate.successes % 2 === 0) gate.limit = Math.min(gate.maxConcurrency, gate.limit + 1);
}

function noteProviderThrottle(gate, status, headers, bodyText) {
  const now = Date.now();
  const retryAfter = retryAfterHeaderMs(headers);
  const exp = Math.min(gate.maxDelayMs, gate.baseDelayMs * (2 ** Math.min(gate.penalty, 3)));
  const jitter = gate.baseDelayMs > 0 ? Math.floor(Math.random() * Math.max(50, Math.min(600, gate.baseDelayMs * 0.25))) : 0;
  const delay = Math.min(gate.maxDelayMs, Math.max(retryAfter, exp) + jitter);
  gate.penalty = Math.min(gate.penalty + 1, 4);
  gate.limit = 1;
  gate.throttled++;
  gate.lastStatus = status;
  gate.lastDelayMs = delay;
  gate.lastThrottleAt = new Date(now).toISOString();
  gate.lastReason = String(bodyText || '').replace(/\s+/g, ' ').slice(0, 220);
  gate.cooldownUntil = Math.max(gate.cooldownUntil, now + delay);
  gate.updatedAt = new Date(now).toISOString();
  return delay;
}

export function isProviderThrottleError(e) {
  const status = Number(e?.status || 0);
  return PROVIDER_THROTTLE_STATUSES.has(status) || e?.providerThrottled === true;
}

export function providerGateSnapshot(rawConfig = null) {
  const list = rawConfig?.baseUrl
    ? [getProviderGate(rawConfig.baseUrl, rawConfig.wire || 'openai')]
    : [...providerGates.values()];
  return list.map((g) => ({
    key: g.key, baseUrl: g.baseUrl, wire: g.wire, active: g.active, limit: g.limit, maxConcurrency: g.maxConcurrency,
    cooldownRemainingMs: Math.max(0, g.cooldownUntil - Date.now()), throttled: g.throttled, lastStatus: g.lastStatus,
    lastDelayMs: g.lastDelayMs, lastThrottleAt: g.lastThrottleAt, lastReason: g.lastReason, penalty: g.penalty,
  }));
}

export function resetProviderGate(rawConfig = null) {
  if (rawConfig?.baseUrl) providerGates.delete(providerGateKey(rawConfig.baseUrl, rawConfig.wire || 'openai'));
  else providerGates.clear();
}

async function postJson(urls, headers, body, timeoutMs, originalBaseUrl = '') {
  const endpoints = Array.isArray(urls) ? urls : [urls];
  const attempts = [];
  const gate = getProviderGate(originalBaseUrl || endpoints[0] || '');
  for (let i = 0; i < endpoints.length; i++) {
    const url = endpoints[i];
    let finalCode = 'FETCH_FAILED';
    let finalDetail = '';
    let networkTry = 0;
    let throttleRetries = 0;
    for (;;) {
      await acquireProviderSlot(gate);
      let slotReleased = false;
      const releaseSlot = () => { if (!slotReleased) { slotReleased = true; releaseProviderSlot(gate); } };
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', ...headers },
          body: JSON.stringify(body),
          signal: controller.signal,
        });
        const text = await res.text();
        if (!res.ok) {
          const err = providerError(res.status, text, url);
          if (PROVIDER_THROTTLE_STATUSES.has(res.status)) {
            if (throttleRetries < gate.maxRetries) {
              throttleRetries++;
              const delay = noteProviderThrottle(gate, res.status, res.headers, text);
              err.providerThrottled = true;
              err.retryAfterMs = delay;
              err.attempt = throttleRetries;
              releaseSlot();
              continue;
            }
            const delay = noteProviderThrottle(gate, res.status, res.headers, text);
            err.providerThrottled = true;
            err.retryAfterMs = delay;
          }
          throw err;
        }
        noteProviderSuccess(gate);
        try {
          return { data: JSON.parse(text), endpoint: url };
        } catch {
          throw new Error(`Provider returned non-JSON response from ${url}: ${text.slice(0, 200)}`);
        }
      } catch (e) {
        if (e && e.providerThrottled && e.status && PROVIDER_THROTTLE_STATUSES.has(e.status)) throw e;
        if (e && e.status && e.status !== 0) throw e;
        if (e && e.name === 'AbortError') {
          finalCode = 'ETIMEDOUT';
          finalDetail = `timed out after ${Math.round(timeoutMs / 1000)}s`;
          break;
        }
        const info = describeFetchError(e, url);
        finalCode = info.code;
        finalDetail = info.detail;
        if (networkTry < 1) {
          networkTry++;
          releaseSlot();
          await providerSleep(250);
          continue;
        }
        break;
      } finally {
        clearTimeout(timer);
        releaseSlot();
      }
    }
    const label = finalCode === 'FETCH_FAILED' ? 'fetch failed' : finalCode;
    attempts.push(`${url} → ${label}${finalDetail ? ` (${finalDetail})` : ''}`);
    if (i < endpoints.length - 1) continue;
    const tried = endpoints.slice(0, i + 1);
    const err = new Error(`Provider unreachable. Attempts: ${attempts.join('; ')}.${providerNetworkHint(originalBaseUrl || url, tried)}`);
    err.status = 0;
    err.causeCode = finalCode;
    err.tried = tried;
    throw err;
  }
  throw new Error('Provider request failed');
}

async function chatOpenAI(cfg, req) {
  const urls = providerEndpointCandidates('openai', cfg.baseUrl);
  const url = urls[0];
  const headers = { ...cfg.headers };
  const hasAuth = Object.keys(headers).some((k) => k.toLowerCase() === 'authorization');
  if (!hasAuth && cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;

  const messages = toOpenAIMessages(req.system, req.messages);
  const tools = req.tools?.length ? toOpenAITools(req.tools) : null;
  const maxTokens = clamp(req.maxTokens || cfg.maxTokens, 32, 32000, cfg.maxTokens);
  let maxField = /^(?:o[134](?:-|$)|gpt-5|gpt-6)/i.test(cfg.model) ? 'max_completion_tokens' : 'max_tokens';
  let formatMode = req.jsonSchema ? 'json_schema' : null;
  let sendTools = Boolean(tools);

  for (let attempt = 0; attempt < 6; attempt++) {
    const body = { model: cfg.model, messages, temperature: cfg.temperature };
    body[maxField] = maxTokens;
    if (sendTools && tools) {
      body.tools = tools;
      body.tool_choice = 'auto';
    }
    if (formatMode === 'json_schema' && req.jsonSchema) {
      body.response_format = { type: 'json_schema', json_schema: { name: req.schemaName || 'webaegis_result', strict: false, schema: req.jsonSchema } };
    } else if (formatMode === 'json_object') {
      body.response_format = { type: 'json_object' };
    }
    let data;
    let usedEndpoint = url;
    try {
      const out = await postJson(urls, headers, body, cfg.timeoutMs, cfg.baseUrl);
      data = out.data;
      usedEndpoint = out.endpoint;
    } catch (e) {
      const m = String(e.message || '').toLowerCase();
      if (e.status === 400 && formatMode && /response_format|json_schema|json schema|structured|schema/.test(m)) {
        formatMode = formatMode === 'json_schema' ? 'json_object' : null;
        continue;
      }
      if (e.status === 400 && maxField === 'max_tokens' && /max_tokens|max_completion_tokens/.test(m)) {
        maxField = 'max_completion_tokens';
        continue;
      }
      if (e.status === 400 && /temperature/.test(m) && body.temperature !== undefined) {
        delete body.temperature;
        cfg = { ...cfg, temperature: undefined };
        continue;
      }
      if ((e.status === 400 || e.status === 422) && sendTools && /tool|function|tool_choice|unsupported|not support/i.test(m)) {
        sendTools = false;
        continue;
      }
      if ((!e.status || e.status === 0) && formatMode) {
        formatMode = null;
        continue;
      }
      if ((!e.status || e.status === 0) && sendTools) {
        sendTools = false;
        continue;
      }
      throw e;
    }
    const message = data?.choices?.[0]?.message || {};
    let text = '';
    if (typeof message.content === 'string') text = message.content;
    else if (Array.isArray(message.content)) text = message.content.map((p) => (typeof p === 'string' ? p : p?.text || '')).join('');
    if (message.refusal && !text) text = '';
    const toolCalls = (message.tool_calls || []).map((tc) => ({
      id: tc.id || `call_${Math.random().toString(36).slice(2, 10)}`,
      name: tc.function?.name || tc.name || '',
      arguments: safeParseArgs(tc.function?.arguments ?? tc.arguments),
    }));
    return { text, toolCalls, usage: normalizeUsage(data?.usage), finishReason: data?.choices?.[0]?.finish_reason || '', raw: data, wire: 'openai', endpoint: usedEndpoint };
  }
  throw new Error('Provider request failed after retries');
}

async function chatAnthropic(cfg, req) {
  const urls = providerEndpointCandidates('anthropic', cfg.baseUrl);
  const url = urls[0];
  const headers = { 'anthropic-version': cfg.anthropicVersion, ...cfg.headers };
  if (!Object.keys(headers).some((k) => k.toLowerCase() === 'x-api-key') && !Object.keys(headers).some((k) => k.toLowerCase() === 'authorization')) {
    if (cfg.apiKey) {
      if (cfg.authStyle === 'bearer') headers.authorization = `Bearer ${cfg.apiKey}`;
      else headers['x-api-key'] = cfg.apiKey;
    }
  }
  const messages = toAnthropicMessages(req.messages);
  const tools = req.tools?.length ? toAnthropicTools(req.tools) : null;
  const maxTokens = clamp(req.maxTokens || cfg.maxTokens, 32, 32000, cfg.maxTokens);
  let formatMode = req.jsonSchema ? 'output_config' : null;
  let sendTemperature = cfg.temperature !== undefined && cfg.temperature !== null;
  let sendTools = Boolean(tools);

  for (let attempt = 0; attempt < 6; attempt++) {
    const body = { model: cfg.model, max_tokens: maxTokens, messages };
    if (req.system) body.system = req.system;
    if (sendTemperature) body.temperature = cfg.temperature;
    if (sendTools && tools) {
      body.tools = tools;
      body.tool_choice = { type: 'auto' };
    }
    if (formatMode === 'output_config' && req.jsonSchema) {
      body.output_config = { format: { type: 'json_schema', schema: req.jsonSchema } };
    }
    let data;
    let usedEndpoint = url;
    try {
      const out = await postJson(urls, headers, body, cfg.timeoutMs, cfg.baseUrl);
      data = out.data;
      usedEndpoint = out.endpoint;
    } catch (e) {
      const m = String(e.message || '').toLowerCase();
      if (e.status === 400 && formatMode && /output_config|json_schema|schema|format|structured/.test(m)) {
        formatMode = null;
        continue;
      }
      if (e.status === 400 && sendTemperature && /temperature/.test(m)) {
        sendTemperature = false;
        continue;
      }
      if ((e.status === 400 || e.status === 422) && sendTools && /tool|function|tool_choice|unsupported|not support/i.test(m)) {
        sendTools = false;
        continue;
      }
      if ((!e.status || e.status === 0) && formatMode) {
        formatMode = null;
        continue;
      }
      if ((!e.status || e.status === 0) && sendTools) {
        sendTools = false;
        continue;
      }
      throw e;
    }
    const blocks = Array.isArray(data?.content) ? data.content : [];
    const text = blocks.filter((b) => b.type === 'text').map((b) => b.text || '').join('\n').trim();
    const toolCalls = blocks.filter((b) => b.type === 'tool_use').map((b) => ({
      id: b.id || `toolu_${Math.random().toString(36).slice(2, 10)}`,
      name: b.name || '',
      arguments: b.input && typeof b.input === 'object' ? b.input : safeParseArgs(b.input),
    }));
    return { text, toolCalls, usage: normalizeUsage(data?.usage), finishReason: data?.stop_reason || '', raw: data, wire: 'anthropic', endpoint: usedEndpoint };
  }
  throw new Error('Provider request failed after retries');
}

function normalizeUsage(usage) {
  if (!usage) return { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
  const inputTokens = Number(usage.prompt_tokens ?? usage.input_tokens ?? 0) || 0;
  const outputTokens = Number(usage.completion_tokens ?? usage.output_tokens ?? 0) || 0;
  const totalTokens = Number(usage.total_tokens ?? (inputTokens + outputTokens)) || (inputTokens + outputTokens);
  return { inputTokens, outputTokens, totalTokens };
}

function sanitizeProviderText(text, aggressive = false) {
  if (typeof text !== 'string' || !text) return text;
  let out = text.replace(/\{\{([\s\S]{0,1200}?)\}\}/g, (m, inner) => {
    const risky = inner.length > 40 || /__|popen|globals|subprocess|system\s*\(|exec\s*\(|import\s|cycler|joiner|lipsum|builtins|\bmro\b|class\s*\.|os\.|request\b|application\b/i.test(inner);
    return aggressive || risky ? '{{[filtered template expression]}}' : m;
  });
  out = out.replace(/<\s*\/?\s*script\b/gi, (m) => m.replace('<', '[').replace('>', ']'));
  out = out.replace(/javascript\s*:/gi, 'javascript[colon]');
  if (aggressive) {
    out = out.replace(/\b(os\.popen|subprocess\.Popen|Runtime\.getRuntime|system\s*\()/gi, (m) => m.replace(/\./g, '[.]').replace(/\s+/g, '_'));
    out = out.replace(/\b(UNION\s+SELECT|OR\s+1\s*=\s*1|AND\s+1\s*=\s*1)\b/gi, (m) => m.replace(/\s+/g, '_'));
    out = out.replace(/(?:\.\.\/){2,}/g, '..[slash]');
  }
  return out;
}

function sanitizeProviderValue(value, aggressive = false) {
  if (typeof value === 'string') return sanitizeProviderText(value, aggressive);
  if (Array.isArray(value)) return value.map((v) => sanitizeProviderValue(v, aggressive));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = sanitizeProviderValue(v, aggressive);
    return out;
  }
  return value;
}

function sanitizeProviderRequest(req, aggressive = false) {
  return {
    ...req,
    system: sanitizeProviderText(req.system || '', aggressive),
    messages: sanitizeProviderValue(req.messages || [], aggressive),
  };
}

/**
 * Neutral chat entry point.
 * request: { system, messages, tools?, jsonSchema?, schemaName?, maxTokens?, temperature? }
 * messages: { role:'user', content } | { role:'assistant', content?, toolCalls?:[{id,name,arguments}] } | { role:'tool', toolCallId, name?, content }
 */
export async function chat(rawConfig, request) {
  const cfg = normalizeProvider(rawConfig);
  const req = {
    system: request.system || '',
    messages: request.messages || [],
    tools: request.tools || null,
    jsonSchema: request.jsonSchema || null,
    schemaName: request.schemaName || 'webaegis_result',
    maxTokens: request.maxTokens,
    temperature: request.temperature,
  };
  const send = (r) => (cfg.wire === 'anthropic' ? chatAnthropic(cfg, r) : chatOpenAI(cfg, r));
  const safeReq = sanitizeProviderRequest(req, false);
  try {
    return await send(safeReq);
  } catch (e) {
    if (Number(e?.status) === 403) {
      const aggressive = sanitizeProviderRequest(req, true);
      const changed = aggressive.system !== safeReq.system || JSON.stringify(aggressive.messages) !== JSON.stringify(safeReq.messages);
      if (changed) {
        const out = await send(aggressive);
        if (out && typeof out === 'object') out.providerSanitized = true;
        return out;
      }
    }
    throw e;
  }
}

export async function testProvider(rawConfig) {
  const cfg = normalizeProvider(rawConfig);
  const started = Date.now();
  const endpoints = providerEndpointCandidates(cfg.wire, cfg.baseUrl);
  const endpoint = endpoints[0] || '';
  try {
    const res = await chat(cfg, {
      system: 'You are a connectivity check. Reply briefly.',
      messages: [{ role: 'user', content: 'Reply with OK.' }],
      maxTokens: 24,
      temperature: 0,
    });
    return {
      ok: true,
      wire: cfg.wire,
      model: cfg.model,
      endpoint: res.endpoint || endpoint,
      latencyMs: Date.now() - started,
      sample: String(res.text || '').slice(0, 200),
      toolCalling: 'native',
    };
  } catch (e) {
    let error = String(e.message || e);
    if (!e.status) {
      try {
        const probe = await listProviderModels(cfg);
        if (probe.ok) {
          error += ` The models endpoint is reachable (${probe.models.length} model(s) returned), but the chat-completions request failed at the network layer. This usually means the upstream router/model closed the connection or a proxy blocked the POST — try another model on the same router or a direct provider endpoint.`;
        }
      } catch { }
    }
    return { ok: false, wire: cfg.wire, model: cfg.model, endpoint: e.tried?.[0] || endpoint, tried: e.tried || endpoints, latencyMs: Date.now() - started, error };
  }
}

function modelsUrlCandidates(wire, baseUrl) {
  const out = [];
  for (const base of providerBaseCandidates(wire, baseUrl)) {
    let b = base.replace(/\/+$/, '').replace(/\/chat\/completions$/, '').replace(/\/messages$/, '');
    try {
      const u = new URL(b);
      if (u.pathname === '/' || u.pathname === '') b += '/v1';
    } catch { /* keep */ }
    const url = `${b}/models`;
    if (!out.includes(url)) out.push(url);
  }
  return out;
}

export async function listProviderModels(rawConfig = {}) {
  const cfg = normalizeProvider(rawConfig);
  const started = Date.now();
  const urls = modelsUrlCandidates(cfg.wire, cfg.baseUrl);
  const headers = { accept: 'application/json', ...cfg.headers };
  const hasHeader = (name) => Object.keys(headers).some((k) => k.toLowerCase() === name);
  if (cfg.wire === 'anthropic') {
    if (!hasHeader('anthropic-version')) headers['anthropic-version'] = cfg.anthropicVersion;
    if (!hasHeader('x-api-key') && !hasHeader('authorization') && cfg.apiKey) {
      if (cfg.authStyle === 'bearer') headers.authorization = `Bearer ${cfg.apiKey}`;
      else headers['x-api-key'] = cfg.apiKey;
    }
  } else if (!hasHeader('authorization') && cfg.apiKey) {
    headers.Authorization = `Bearer ${cfg.apiKey}`;
  }
  const attempts = [];
  for (let i = 0; i < urls.length; i++) {
    const url = urls[i];
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const res = await fetch(url, { headers, signal: controller.signal, redirect: 'follow' });
      const text = await res.text();
      if (!res.ok) throw providerError(res.status, text, url);
      let data;
      try { data = JSON.parse(text); } catch {
        return { ok: false, error: `Provider returned non-JSON from ${url}`, endpoint: url, tried: urls, latencyMs: Date.now() - started };
      }
      const arr = Array.isArray(data?.data) ? data.data : Array.isArray(data?.models) ? data.models : Array.isArray(data) ? data : [];
      const models = [...new Set(arr.map((m) => (typeof m === 'string' ? m : (m?.id || m?.name || m?.model || ''))).filter(Boolean))];
      return { ok: true, models, endpoint: url, latencyMs: Date.now() - started };
    } catch (e) {
      if (e && e.status && e.status !== 0) {
        return { ok: false, error: String(e.message || e), endpoint: url, tried: urls, latencyMs: Date.now() - started };
      }
      const label = e?.name === 'AbortError' ? 'ETIMEDOUT' : 'fetch failed';
      attempts.push(`${url} → ${label}`);
      if (i === urls.length - 1) {
        return { ok: false, error: `Provider unreachable. Attempts: ${attempts.join('; ')}.${providerNetworkHint(cfg.baseUrl, urls)}`, tried: urls, latencyMs: Date.now() - started };
      }
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, error: 'Provider unreachable', tried: urls, latencyMs: Date.now() - started };
}

export async function discoverLocalProviders() {
  const skip = new Set([Number(process.env.PORT || 7788), Number(process.env.KALI_PORT || 9099)]);
  const ports = [...new Set([8001, 8000, 11434, 1234, 7860, 8080, 8888, 5000, 3000, 9000, 4000, 5001, 8081, 11435, 12434, 18080, 11436, 12345, 8082, 8002, 7000])].filter((p) => !skip.has(p));
  const probe = async (url) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 900);
    try {
      const res = await fetch(url, { headers: { accept: 'application/json, text/plain, */*' }, signal: controller.signal });
      const text = await res.text();
      let data = null;
      try { data = JSON.parse(text); } catch { data = null; }
      return { status: res.status, ok: res.ok, data, text: text.slice(0, 300) };
    } catch { return null; } finally { clearTimeout(timer); }
  };
  const out = [];
  await Promise.all(ports.map(async (port) => {
    const base = `http://127.0.0.1:${port}`;
    const [root, models, tags] = await Promise.all([
      probe(`${base}/`),
      probe(`${base}/v1/models`),
      port === 11434 ? probe(`${base}/api/tags`) : Promise.resolve(null),
    ]);
    let cand = null;
    if (tags?.ok && Array.isArray(tags.data?.models)) {
      cand = { id: `ollama-${port}`, label: 'Ollama', wire: 'openai', baseUrl: `${base}/v1`, requiresAuth: false, modelsCount: tags.data.models.length, source: 'ollama' };
    } else if (root?.data && typeof root.data === 'object' && (root.data.openai || root.data.name || root.data.anthropic)) {
      const basePath = root.data.openai?.base_url || '/v1';
      const label = String(root.data.name || root.data.version || `Local provider :${port}`);
      const models401 = models && (models.status === 401 || models.status === 403);
      const count = Array.isArray(models?.data?.data) ? models.data.data.length : undefined;
      cand = {
        id: `${label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}-${port}`,
        label, wire: 'openai', baseUrl: `${base}${basePath === '/' ? '/v1' : basePath}`,
        requiresAuth: Boolean(models401), modelsCount: count, source: 'gateway', version: String(root.data.version || ''),
      };
    } else if (models?.ok && models.data && Array.isArray(models.data.data)) {
      cand = { id: `openai-compatible-${port}`, label: `OpenAI-compatible :${port}`, wire: 'openai', baseUrl: `${base}/v1`, requiresAuth: false, modelsCount: models.data.data.length, source: 'openai-models' };
    } else if (models && [401, 403].includes(models.status) && models.data && /auth|credential|api.?key/i.test(JSON.stringify(models.data))) {
      cand = { id: `local-auth-${port}`, label: `Local OpenAI-compatible :${port}`, wire: 'openai', baseUrl: `${base}/v1`, requiresAuth: true, source: 'auth-required' };
    }
    if (cand) out.push({ ...cand, port });
  }));
  out.sort((a, b) => a.port - b.port);
  return out;
}

export const PROVIDER_PRESETS = [
  { id: 'openai', label: 'OpenAI', wire: 'openai', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
  { id: 'anthropic', label: 'Anthropic', wire: 'anthropic', baseUrl: 'https://api.anthropic.com/v1', model: 'claude-sonnet-4-5' },
  { id: 'openrouter', label: 'OpenRouter', wire: 'openai', baseUrl: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4o-mini' },
  { id: 'ollama', label: 'Ollama (local)', wire: 'openai', baseUrl: 'http://127.0.0.1:11434/v1', model: 'qwen2.5-coder:14b', hint: 'In Docker, 127.0.0.1 is the container — the harness auto-retries via host.docker.internal; make Ollama listen on 0.0.0.0 (OLLAMA_HOST=0.0.0.0).' },
  { id: 'lmstudio', label: 'LM Studio (local)', wire: 'openai', baseUrl: 'http://127.0.0.1:1234/v1', model: 'local-model', hint: 'In Docker, 127.0.0.1 is the container — the harness auto-retries via host.docker.internal; enable "Serve on local network" in LM Studio.' },
  { id: 'custom', label: 'Custom endpoint', wire: 'openai', baseUrl: '', model: '' },
];
