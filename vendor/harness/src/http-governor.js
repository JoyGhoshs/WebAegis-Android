const DEFAULTS = {
  maxPerRoute: 10,
  windowMs: 60000,
  minIntervalMs: 250,
  routeConcurrency: 1,
  hostConcurrency: 4,
  dedupeTtlMs: 8000,
  blockCooldownMs: [8000, 20000, 40000],
  maxCooldownMs: 60000,
};

function num(v, def, min, max) {
  const n = Number(v);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, n));
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(Object.assign(new Error('Scan cancelled'), { cancelled: true }));
    const t = setTimeout(() => { cleanup(); resolve(); }, Math.max(0, ms));
    const onAbort = () => { cleanup(); reject(Object.assign(new Error('Scan cancelled'), { cancelled: true })); };
    function cleanup() { clearTimeout(t); signal?.removeEventListener?.('abort', onAbort); }
    signal?.addEventListener?.('abort', onAbort, { once: true });
  });
}

function headerValue(headers, name) {
  if (!headers) return '';
  if (typeof headers.get === 'function') return String(headers.get(name) || '');
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? String(headers[key] ?? '') : '';
}

function headerMap(headers) {
  const out = {};
  if (!headers) return out;
  if (typeof headers.forEach === 'function') { headers.forEach((v, k) => { out[String(k).toLowerCase()] = String(v); }); return out; }
  for (const [k, v] of Object.entries(headers)) out[String(k).toLowerCase()] = String(v ?? '');
  return out;
}

function retryAfterMs(headers) {
  const raw = headerValue(headers, 'retry-after');
  if (!raw) return 0;
  const sec = Number(raw);
  if (Number.isFinite(sec)) return Math.max(0, Math.min(60000, Math.round(sec * 1000)));
  const at = Date.parse(raw);
  if (Number.isFinite(at)) return Math.max(0, Math.min(60000, at - Date.now()));
  return 0;
}

export function classifyBlock(status, headers, bodyPreview = '') {
  const code = Number(status) || 0;
  const h = headerMap(headers);
  const text = `${String(bodyPreview || '')} ${JSON.stringify(h)}`.toLowerCase();
  if (code === 429) return 'rate_limited';
  if (code === 403 || code === 406) {
    if (/rate.?limit|too many requests|retry-after/.test(text) || h['retry-after']) return 'rate_limited';
    if (/cloudflare|cf-ray|cf-mitigated|akamai|incapsula|imperva|sucuri|aws.?waf|waf|request blocked|web application firewall|challenge|captcha|bot detection|access denied.*(waf|firewall)/i.test(text)) return 'waf';
    return 'forbidden';
  }
  if (code === 503 || code === 502 || code === 504) return 'unavailable';
  return '';
}

export function blockGuidance(type) {
  if (type === 'waf') return 'WAF/challenge/block detected: pause and change approach - slower pacing, fresh session/cookies, different headers/UA, browser interaction, alternate endpoint/version, payload encoding or method. Do not resend the identical request.';
  if (type === 'rate_limited') return 'Rate limit detected: back off (respect Retry-After), reduce concurrency, and try a different path/method or wait before retrying. Do not hammer the same endpoint.';
  if (type === 'forbidden') return '403 forbidden: check authentication/session/role/CSRF or permissions; try an authorized alternate route/account rather than brute forcing this one.';
  if (type === 'unavailable') return 'Upstream unavailable: slow down and retry later or use another approach.';
  return '';
}

export class GovernorLimitError extends Error {
  constructor(message, info = {}) {
    super(message);
    this.name = 'GovernorLimitError';
    this.code = 'GOVERNOR_LIMIT';
    this.retryAfterMs = info.retryAfterMs || 0;
    this.route = info.route || '';
    this.guidance = info.guidance || 'This endpoint has reached the pacing cap for the current window. Slow down, try a different endpoint/method/payload, and do not repeat identical requests.';
  }
}

export function createRequestGovernor(options = {}) {
  const cfg = { ...DEFAULTS, ...(options && typeof options === 'object' ? options : {}) };
  cfg.maxPerRoute = num(cfg.maxPerRoute, DEFAULTS.maxPerRoute, 1, 500);
  cfg.windowMs = num(cfg.windowMs, DEFAULTS.windowMs, 100, 600000);
  cfg.minIntervalMs = num(cfg.minIntervalMs, DEFAULTS.minIntervalMs, 0, 30000);
  cfg.routeConcurrency = num(cfg.routeConcurrency, DEFAULTS.routeConcurrency, 1, 8);
  cfg.hostConcurrency = num(cfg.hostConcurrency, DEFAULTS.hostConcurrency, 1, 32);
  cfg.dedupeTtlMs = num(cfg.dedupeTtlMs, DEFAULTS.dedupeTtlMs, 0, 300000);
  cfg.maxCooldownMs = num(cfg.maxCooldownMs, DEFAULTS.maxCooldownMs, 0, 600000);
  const cooldowns = Array.isArray(cfg.blockCooldownMs) && cfg.blockCooldownMs.length ? cfg.blockCooldownMs : DEFAULTS.blockCooldownMs;
  cfg.blockCooldownMs = cooldowns.map((x) => num(x, 8000, 0, 600000));
  const routes = new Map();
  const hostActive = new Map();
  const cache = new Map();
  const counters = { acquired: 0, deduped: 0, blocked: 0, forbidden: 0, waf: 0, rateLimited: 0, unavailable: 0, limitErrors: 0 };
  const startedAt = Date.now();

  function routeInfo(url, method = 'GET') {
    let u;
    try { u = new URL(String(url || '')); } catch { return { host: '', route: `${method} ${String(url || '').slice(0, 200)}`, key: `${method} ${String(url || '').slice(0, 300)}` }; }
    const host = u.host.toLowerCase();
    const normPath = u.pathname
      .replace(/\/\d+(?=\/|$)/g, '/{id}')
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}');
    const queryKeys = [...new Set([...u.searchParams.keys()])].sort();
    const route = `${method} ${normPath}${queryKeys.length ? `?${queryKeys.join('&')}` : ''}`;
    return { host, route, key: `${host}|${route}` };
  }

  function ensureRoute(key, host, route) {
    let st = routes.get(key);
    if (!st) {
      st = { key, host, route, inFlight: 0, lastStartAt: 0, starts: [], cooldownUntil: 0, total: 0, blocked: 0, lastStatus: 0, lastBlockType: '', lastDelayMs: 0, lastGuidance: '' };
      routes.set(key, st);
    }
    return st;
  }

  function prune(st, now) {
    const cutoff = now - cfg.windowMs;
    while (st.starts.length && st.starts[0] < cutoff) st.starts.shift();
  }

  function dedupeKey({ method = 'GET', url = '', body = '' } = {}) {
    const m = String(method || 'GET').toUpperCase();
    if (m !== 'GET' && m !== 'HEAD') return '';
    try {
      const u = new URL(String(url));
      return `${m} ${u.origin}${u.pathname}${u.search}`;
    } catch { return `${m} ${String(url)}`; }
  }

  function getCached(key) {
    if (!key) return null;
    const hit = cache.get(key);
    if (!hit) return null;
    if (Date.now() > hit.expiresAt) { cache.delete(key); return null; }
    return hit.value;
  }

  function setCached(key, value) {
    if (!key) return;
    cache.set(key, { value, expiresAt: Date.now() + cfg.dedupeTtlMs });
    if (cache.size > 120) {
      const oldest = [...cache.entries()].sort((a, b) => a[1].expiresAt - b[1].expiresAt).slice(0, cache.size - 100);
      for (const [k] of oldest) cache.delete(k);
    }
  }

  async function acquire({ url, method = 'GET', signal, purpose = '' } = {}) {
    const m = String(method || 'GET').toUpperCase();
    const { host, route, key } = routeInfo(url, m);
    const st = ensureRoute(key, host, route);
    const hostKey = host || 'unknown';
    for (;;) {
      if (signal?.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });
      const now = Date.now();
      prune(st, now);
      if (st.starts.length >= cfg.maxPerRoute) {
        const waitMs = Math.max(0, st.starts[0] + cfg.windowMs - now);
        counters.limitErrors++;
        throw new GovernorLimitError(`Rate guard: ${st.route} reached ${st.starts.length}/${cfg.maxPerRoute} attempts in ${Math.round(cfg.windowMs / 1000)}s (${purpose || 'request'}); retry in ~${Math.ceil(waitMs / 1000)}s or use another route/method.`, { retryAfterMs: waitMs, route: st.route });
      }
      const cooldownUntil = Math.max(st.cooldownUntil, hostCooldown(hostKey));
      if (cooldownUntil > now) {
        await sleep(Math.min(cooldownUntil - now, 5000), signal);
        continue;
      }
      if (st.inFlight >= cfg.routeConcurrency || (hostActive.get(hostKey) || 0) >= cfg.hostConcurrency) {
        await sleep(25, signal);
        continue;
      }
      const interval = cfg.minIntervalMs > 0 ? Math.max(0, st.lastStartAt + cfg.minIntervalMs - Date.now()) : 0;
      if (interval > 0) {
        await sleep(Math.min(interval, 2000), signal);
        continue;
      }
      const t = Date.now();
      prune(st, t);
      st.starts.push(t);
      st.lastStartAt = t;
      st.inFlight++;
      st.total++;
      hostActive.set(hostKey, (hostActive.get(hostKey) || 0) + 1);
      counters.acquired++;
      let released = false;
      return {
        key, host, route, startedAt: t,
        release() {
          if (released) return;
          released = true;
          st.inFlight = Math.max(0, st.inFlight - 1);
          hostActive.set(hostKey, Math.max(0, (hostActive.get(hostKey) || 1) - 1));
        },
      };
    }
  }

  function hostCooldown(hostKey) {
    let until = 0;
    for (const st of routes.values()) if (st.host === hostKey && st.cooldownUntil > until) until = st.cooldownUntil;
    return until;
  }

  function observe(lease, { status, headers, bodyPreview = '' } = {}) {
    if (!lease) return { blocked: false };
    const st = routes.get(lease.key) || (lease.key ? ensureRoute(lease.key, lease.host || '', lease.route || '') : null);
    const code = Number(status) || 0;
    if (st) { st.lastStatus = code; }
    const type = classifyBlock(code, headers, bodyPreview);
    if (!type) return { blocked: false, blockType: '', cooldownMs: 0, guidance: '' };
    const now = Date.now();
    const retryAfter = retryAfterMs(headers);
    if (st) {
      st.blocked++;
      st.blockCount = (st.blockCount || 0) + 1;
      const base = cfg.blockCooldownMs[Math.min(st.blockCount - 1, cfg.blockCooldownMs.length - 1)];
      const delay = Math.min(cfg.maxCooldownMs, Math.max(retryAfter, base) + Math.floor(Math.random() * Math.max(50, Math.min(800, base * 0.15))));
      st.cooldownUntil = now + delay;
      st.lastBlockType = type;
      st.lastDelayMs = delay;
      st.lastGuidance = blockGuidance(type);
    }
    counters.blocked++;
    if (type === 'waf') counters.waf++;
    else if (type === 'rate_limited') counters.rateLimited++;
    else if (type === 'forbidden') counters.forbidden++;
    else if (type === 'unavailable') counters.unavailable++;
    const base = cfg.blockCooldownMs[0];
    return {
      blocked: true,
      blockType: type,
      cooldownMs: st ? st.lastDelayMs : base,
      retryAfterMs: retryAfter,
      guidance: blockGuidance(type),
    };
  }

  function snapshot() {
    const now = Date.now();
    const rows = [...routes.values()].map((st) => ({
      route: st.route, host: st.host, total: st.total, blocked: st.blocked, lastStatus: st.lastStatus,
      lastBlockType: st.lastBlockType || '', lastDelayMs: st.lastDelayMs || 0,
      cooldownRemainingMs: Math.max(0, st.cooldownUntil - now),
      windowAttempts: st.starts.filter((t) => t > now - cfg.windowMs).length,
    })).sort((a, b) => b.total - a.total);
    const totals = rows.reduce((acc, r) => {
      acc.total += r.total; acc.blocked += r.blocked;
      return acc;
    }, { total: 0, blocked: 0 });
    return {
      config: { maxPerRoute: cfg.maxPerRoute, windowMs: cfg.windowMs, minIntervalMs: cfg.minIntervalMs, routeConcurrency: cfg.routeConcurrency, hostConcurrency: cfg.hostConcurrency, dedupeTtlMs: cfg.dedupeTtlMs, blockCooldownMs: [...cfg.blockCooldownMs] },
      startedAt: new Date(startedAt).toISOString(), updatedAt: new Date(now).toISOString(),
      counters: { ...counters, routes: rows.length, routeRequests: totals.total, routeBlocked: totals.blocked },
      routes: rows.slice(0, 60),
    };
  }

  function markDeduped() { counters.deduped++; }

  return { config: cfg, acquire, observe, dedupeKey, getCached, setCached, markDeduped, snapshot, routes };
}

export function defaultGovernorOptions(config = {}) {
  const g = config.governor && typeof config.governor === 'object' ? config.governor : {};
  const goalLimit = Number(config.goal?.constraints?.maxAttemptsPerRoute) || 0;
  return {
    ...(goalLimit ? { maxPerRoute: Math.min(50, goalLimit) } : {}),
    ...(config.maxRequestsPerRoute ? { maxPerRoute: Math.min(50, Number(config.maxRequestsPerRoute) || 10) } : {}),
    ...(g.maxPerRoute ? { maxPerRoute: Math.min(50, Number(g.maxPerRoute) || 10) } : {}),
    ...(g.minIntervalMs !== undefined ? { minIntervalMs: Number(g.minIntervalMs) } : {}),
    ...(g.maxPerRoute ? { maxPerRoute: Number(g.maxPerRoute) } : {}),
    ...(g.windowMs ? { windowMs: Number(g.windowMs) } : {}),
    ...(g.blockCooldownMs ? { blockCooldownMs: g.blockCooldownMs } : {}),
    ...(g.hostConcurrency ? { hostConcurrency: Number(g.hostConcurrency) } : {}),
  };
}
