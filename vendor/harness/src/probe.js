import { makeFinding } from './findings.js';
import { hostInScope } from './scope.js';
import { stealthHeaders, mergeHeaders } from './stealth.js';

export function parseCookiePairs(raw) {
  const pairs = [];
  for (const part of String(raw || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name) pairs.push([name, value]);
  }
  return pairs;
}

export function cookieHeaderFromCookies(cookies, hostname = '') {
  const out = [];
  for (const c of cookies || []) {
    if (!c || !c.name) continue;
    const domain = String(c.domain || '').replace(/^\./, '').toLowerCase();
    if (hostname && domain && !hostname.toLowerCase().endsWith(domain) && !domain.endsWith(hostname.toLowerCase())) continue;
    out.push(`${c.name}=${c.value ?? ''}`);
  }
  return out.join('; ');
}

export function hostFromUrl(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

function safeJson(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  try { return JSON.parse(text); } catch { return null; }
}

// Whitelisted, read-only, same-origin GET prober. Used for (a) bounded deterministic authorization
// boundary checks and (b) the swarm's http_get tool. Opt-in per scan via auth.allowProbes.
export function createProbeClient({ target, session = {}, allow = false, authenticated = false, maxProbes = 12, timeoutMs = 15000, signal, governor = null }) {
  const origin = new URL(target).origin;
  const sessionHeaders = session.headers && typeof session.headers === 'object' ? session.headers : {};
  const sessionCookie = session.cookie || '';
  let limit = Math.min(Math.max(1, Number(maxProbes) || 12), 200);
  const probes = [];
  const destructiveRe = /(?:^|\/|-|_)(?:logout|log-out|signout|sign-out|delete|destroy|remove|revoke|unsubscribe|deactivate|disable|cancel|refund|charge|pay|purchase|checkout|withdraw|transfer|reset|deactivate)(?:$|\/|-|_|\?)/i;

  async function get(rawUrl, reason = '') {
    if (!allow) {
      throw new Error('Active read-only probing is disabled for this scan. Enable "Allow safe read-only GET probes" in the scan configuration first.');
    }
    if (!authenticated) {
      throw new Error('Active probing requires a verified authenticated session. Provide credentials or login configuration and confirm the login succeeded.');
    }
    let url;
    try { url = new URL(rawUrl, origin); } catch { throw new Error('Invalid probe URL'); }
    if (url.origin !== origin) throw new Error('Only same-origin GET probes are allowed.');
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('Only http/https URLs can be probed.');
    if (destructiveRe.test(url.pathname + url.search)) throw new Error('Refusing to probe a potentially state-changing route.');
    if (probes.length >= limit) throw new Error(`Probe budget exhausted (${limit} read-only GET probes per scan).`);
    if (signal?.aborted) throw new Error('Scan cancelled');
    const headers = mergeHeaders(stealthHeaders({ accept: 'application/json, text/plain, text/html, */*' }), sessionHeaders);
    if (sessionCookie && !Object.keys(headers).some((k) => k.toLowerCase() === 'cookie')) headers.cookie = sessionCookie;
    let lease = null;
    if (governor) lease = await governor.acquire({ url: url.href, method: 'GET', signal, purpose: 'read-only probe' });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url.href, { method: 'GET', headers, redirect: 'manual', signal: controller.signal });
      const ct = res.headers.get('content-type') || '';
      let text = '';
      try { text = await res.text(); } catch { text = ''; }
      const gov = governor && lease ? governor.observe(lease, { status: res.status, headers: res.headers, bodyPreview: text.slice(0, 2000) }) : { blocked: false };
      const rec = {
        id: `probe_${probes.length + 1}`,
        url: url.href,
        method: 'GET',
        status: res.status,
        contentType: ct,
        length: text.length,
        bodyPreview: text.slice(0, 4000),
        at: new Date().toISOString(),
        ...(gov?.blocked ? { governor: gov } : {}),
      };
      probes.push(rec);
      return { ...rec, reason: String(reason || '').slice(0, 220) };
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('Probe timed out');
      throw e;
    } finally {
      clearTimeout(timer);
      lease?.release();
    }
  }

  return { get, probes, allow, authenticated, origin, get limit() { return limit; }, extend(n) { limit = Math.min(limit + Math.max(0, Math.trunc(Number(n) || 0)), 1200); return limit; }, remaining() { return Math.max(0, limit - probes.length); } };
}

// Deterministic authorization-boundary check: for numeric object IDs observed in the authenticated
// session's GET JSON API calls, request the neighbouring identifier (read-only) and confirm whether
// another object's record is returned. Gated by auth.allowProbes + verified login.
export async function runAuthzProbes({ scan, crawlData, probeGet, addFinding, log }) {
  const added = [];
  if (!scan.config?.auth?.allowProbes) return added;
  if (!scan.authStatus?.ok) {
    log?.('info', 'Active authorization probes skipped: no verified authenticated session.');
    return added;
  }
  const origin = crawlData.origin;
  const samples = crawlData.apiSamples || [];
  const candidates = [];
  const seenTemplates = new Set();
  const addCandidate = (c) => {
    if (seenTemplates.has(c.template)) return;
    seenTemplates.add(c.template);
    candidates.push(c);
  };
  for (const s of samples) {
    if (String(s.method || 'GET').toUpperCase() !== 'GET') continue;
    if (!(s.status >= 200 && s.status < 300)) continue;
    if (!/json/i.test(s.contentType || '')) continue;
    let u;
    try { u = new URL(s.url); } catch { continue; }
    if (u.origin !== origin) continue;
    const m = u.pathname.match(/^(.*\/)(\d{1,12})(\/?)$/);
    if (m) {
      addCandidate({
        template: `${m[1]}{id}${m[3]}`, sample: s, ownId: Number(m[2]), ownUrl: u.href,
        build: (id) => `${u.origin}${m[1]}${id}${m[3]}${u.search}`,
      });
      continue;
    }
    for (const [k, v] of u.searchParams) {
      if (/^(?:id|.*_id|userId|accountId|orderId|invoiceId|profileId|customerId)$/i.test(k) && /^\d{1,12}$/.test(v)) {
        addCandidate({
          template: `${u.pathname}?${k}={id}`, sample: s, ownId: Number(v), ownUrl: u.href,
          build: (id) => { const n = new URL(u.href); n.searchParams.set(k, String(id)); return n.href; },
        });
        break;
      }
    }
  }
  if (!candidates.length) {
    log?.('info', 'Active authorization probes: no numeric object identifiers observed in authenticated GET JSON requests.');
    return added;
  }
  let checked = 0;
  const probeLimit = Math.max(1, Number(scan.config?.probeLimit) || 30);
  for (const c of candidates.slice(0, 3)) {
    if ((scan.probes?.length || 0) >= probeLimit) break;
    const ownObj = safeJson(c.sample.responsePreview);
    if (!ownObj || typeof ownObj !== 'object' || Array.isArray(ownObj)) continue;
    for (const neighbor of [c.ownId + 1, c.ownId - 1]) {
      if (neighbor <= 0 || (scan.probes?.length || 0) >= probeLimit) continue;
      let res;
      try {
        res = await probeGet(c.build(neighbor), `Authorization boundary check vs own object #${c.ownId}`);
      } catch (e) {
        log?.('warn', `Authorization probe failed: ${e.message}`);
        break;
      }
      checked++;
      if (res.status < 200 || res.status >= 300) continue;
      const nb = safeJson(res.bodyPreview);
      if (!nb || typeof nb !== 'object' || Array.isArray(nb)) continue;
      const ownKeys = Object.keys(ownObj);
      const nbKeys = Object.keys(nb);
      const shared = nbKeys.filter((k) => ownKeys.includes(k));
      const differs = JSON.stringify(ownObj) !== JSON.stringify(nb);
      const idMatches = ['id', 'userId', 'accountId', 'customerId', 'profileId', 'orderId', 'invoiceId']
        .some((k) => nb[k] !== undefined && Number(nb[k]) === neighbor);
      if (shared.length >= 2 && differs && idMatches) {
        const finding = makeFinding({
          type: 'bola-idor',
          title: `BOLA/IDOR: GET ${c.template} returns another user's object`,
          category: 'access-control',
          severity: 'high',
          confidence: 'confirmed',
          verified: true,
          validation: { state: 'confirmed', method: 'read-only-probe', note: 'Confirmed by a single same-origin read-only GET to a neighbouring object id using the authenticated session; values withheld.' },
          cwe: 'CWE-639',
          cvss: { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' },
          summary: `Authenticated as the session's own account, the harness requested ${c.template.replace('{id}', String(c.ownId))} and then the neighbouring object id ${neighbor}. The server returned a different object whose identifier matches the requested id (HTTP ${res.status}), showing that object ownership is not enforced for this endpoint.`,
          impact: 'Any authenticated user can read other users\' records by changing the object identifier, exposing personal or business data (IDOR/BOLA). The deterministic check made a single read-only GET against one neighbouring identifier; do not enumerate further.',
          evidence: {
            file: res.url, endpoint: res.url, line: 0,
            snippet: `Own request: GET ${c.sample.url} -> ${c.sample.status}\nProbe:       GET ${res.url} -> ${res.status} (object id ${nb.id ?? neighbor})\nShared fields: ${shared.slice(0, 10).join(', ')}\nResponse differs from own object: yes\nOnly field names are shown; values are withheld from the report.`,
            key: `bola:${c.template}`,
          },
          poc: `1. Authenticate as a normal user. 2. Request your own object at ${c.sample.url}. 3. Change the identifier to an adjacent value (${neighbor}); the response contains that object's data. Test only with accounts you control and do not dump other users' data when reporting.`,
          remediation: 'Enforce object-level authorization on the server for every request: derive allowed object IDs from the authenticated session and verify ownership (or use unguessable identifiers bound to the session). Never rely on the client to supply authorized object IDs.',
          references: [
            'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-Testing_for_Broken_Object_Level_Authorization',
            'https://cwe.mitre.org/data/definitions/639.html',
          ],
          tags: ['access-control', 'idor', 'bola', 'behavioral-proof', 'verified'],
          source: 'probe:access-control',
        });
        const saved = addFinding(finding);
        added.push(saved?.finding || finding);
        log?.('warn', `Verified BOLA/IDOR with read-only probe: GET ${c.template.replace('{id}', String(neighbor))} returned object id ${neighbor}`);
        break;
      }
    }
  }
  log?.('info', `Active authorization probes complete: ${checked} read-only GET request(s), ${added.length} verified finding(s).`);
  return added;
}

const REQUEST_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

// General agent HTTP client: any method, headers and body, authenticated with the crawl session.
// Targets are pinned to the authorized scope (target host + scopeInclude, scopeExclude wins).
// Every request is bounded by a budget and recorded (metadata only; bodies are returned to the caller).
export function createRequestClient({ target, origin, session = {}, scopeInclude = [], scopeExclude = [], maxRequests = 80, timeoutMs = 20000, signal, governor = null } = {}) {
  const baseOrigin = origin || new URL(target).origin;
  const targetHost = (() => { try { return new URL(baseOrigin).hostname.toLowerCase(); } catch { return ''; } })();
  const sessionHeaders = session.headers && typeof session.headers === 'object' ? session.headers : {};
  const sessionCookie = session.cookie || '';
  const mr = Number(maxRequests);
  let limit = Number.isFinite(mr) && mr >= 0 ? Math.min(Math.trunc(mr), 500) : 80;
  const requests = [];
  const hostAllowed = (host) => {
    const h = String(host || '').toLowerCase();
    if (!h) return false;
    if (hostInScope(scopeExclude, h)) return false;
    if (targetHost && h === targetHost) return true;
    return hostInScope(scopeInclude, h);
  };

  async function request({ method = 'GET', url: rawUrl, headers: extraHeaders = {}, body, contentType, reason = '' } = {}) {
    const m = String(method || 'GET').toUpperCase();
    if (!REQUEST_METHODS.includes(m)) throw new Error(`Unsupported HTTP method '${m}'. Use one of: ${REQUEST_METHODS.join(', ')}`);
    let u;
    try { u = new URL(String(rawUrl || '').trim(), baseOrigin); } catch { throw new Error('Invalid request URL'); }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http/https URLs are allowed.');
    if (!hostAllowed(u.hostname)) throw new Error(`Host '${u.hostname}' is outside the authorized scan scope (target host: ${targetHost}). Add a scopeInclude pattern for additional authorized hosts.`);
    if (limit > 0 && requests.length >= limit) throw new Error(`HTTP request budget exhausted (${limit} requests per scan).`);
    if (signal?.aborted) throw new Error('Scan cancelled');
    let headers = mergeHeaders(stealthHeaders({ accept: '*/*' }), sessionHeaders);
    if (extraHeaders && typeof extraHeaders === 'object' && !Array.isArray(extraHeaders)) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        const key = String(k).trim();
        const val = String(v ?? '');
        if (key && !/[\r\n]/.test(key + val)) headers = mergeHeaders(headers, { [key]: val.slice(0, 8000) });
      }
    }
    if (sessionCookie && !Object.keys(headers).some((k) => k.toLowerCase() === 'cookie')) headers.cookie = sessionCookie;
    let payload;
    if (body !== undefined && body !== null && m !== 'GET' && m !== 'HEAD') {
      const hasCt = Object.keys(headers).some((k) => k.toLowerCase() === 'content-type');
      if (typeof body === 'string') {
        payload = body;
        if (contentType && !hasCt) headers['content-type'] = String(contentType).slice(0, 120);
        else if (!hasCt) headers['content-type'] = /^\s*[\[{]/.test(body) ? 'application/json' : 'application/x-www-form-urlencoded';
      } else {
        payload = JSON.stringify(body);
        if (!hasCt) headers['content-type'] = 'application/json';
      }
    } else if (contentType) {
      headers['content-type'] = String(contentType).slice(0, 120);
    }
    const cacheKey = governor ? governor.dedupeKey({ method: m, url: u.href, body: payload || '' }) : '';
    if (cacheKey) {
      const cached = governor.getCached(cacheKey);
      if (cached) {
        governor.markDeduped?.();
        return { ...cached, deduped: true, at: new Date().toISOString(), reason: String(reason || cached.reason || '').slice(0, 220) };
      }
    }
    let lease = null;
    if (governor) lease = await governor.acquire({ url: u.href, method: m, signal, purpose: reason || 'agent request' });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(Math.max(1000, Number(timeoutMs) || 20000), 120000));
    try {
      const res = await fetch(u.href, { method: m, headers, body: payload, redirect: 'manual', signal: controller.signal });
      const ct = res.headers.get('content-type') || '';
      let text = '';
      if (m !== 'HEAD') { try { text = await res.text(); } catch { text = ''; } }
      const gov = governor && lease ? governor.observe(lease, { status: res.status, headers: res.headers, bodyPreview: text.slice(0, 2000) }) : { blocked: false };
      const rec = {
        id: `req_${requests.length + 1}`,
        url: u.href, method: m, status: res.status, ok: res.status >= 200 && res.status < 400,
        contentType: ct, length: text.length, location: res.headers.get('location') || '',
        bodyPreview: text.slice(0, 8000), at: new Date().toISOString(), reason: String(reason || '').slice(0, 220),
        ...(gov?.blocked ? { governor: gov } : {}),
      };
      requests.push(rec);
      if (cacheKey && res.status >= 200 && res.status < 400) governor.setCached(cacheKey, rec);
      return rec;
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('HTTP request timed out');
      throw e;
    } finally {
      clearTimeout(timer);
      lease?.release();
    }
  }

  return { request, requests, get limit() { return limit; }, extend(n) { if (limit > 0) limit = Math.min(limit + Math.max(0, Math.trunc(Number(n) || 0)), 3000); return limit; }, remaining() { return limit === 0 ? Infinity : Math.max(0, limit - requests.length); }, origin: baseOrigin, hostAllowed };
}
