const USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1',
];

const ACCEPT_LANGUAGES = [
  'en-US,en;q=0.9',
  'en-US,en;q=0.9,es;q=0.8',
  'en-GB,en;q=0.9',
  'en-CA,en;q=0.9,fr;q=0.6',
  'en-US,en;q=0.8,de;q=0.7',
  'en-AU,en;q=0.9',
];

const LOCALES = ['en-US', 'en-GB', 'en-CA', 'en-AU'];

function pick(list) {
  return list[Math.floor(Math.random() * list.length)];
}

export function randomUserAgent() {
  return pick(USER_AGENTS);
}

export function randomAcceptLanguage() {
  return pick(ACCEPT_LANGUAGES);
}

export function randomLocale() {
  return pick(LOCALES);
}

export function mergeHeaders(base = {}, extra = {}) {
  const out = { ...base };
  for (const [k, v] of Object.entries(extra || {})) {
    if (v === undefined || v === null) continue;
    for (const existing of Object.keys(out)) {
      if (existing.toLowerCase() === String(k).toLowerCase()) delete out[existing];
    }
    out[String(k).trim()] = String(v);
  }
  return out;
}

export function platformForUserAgent(ua) {
  if (/Windows NT/i.test(ua)) return '"Windows"';
  if (/Android/i.test(ua)) return '"Android"';
  if (/iPhone|iPad|iPod/i.test(ua)) return '"iOS"';
  if (/Macintosh/i.test(ua)) return '"macOS"';
  if (/Linux/i.test(ua)) return '"Linux"';
  return '"Windows"';
}

export function stealthHeaders({ accept, userAgent, referer, mobile, extra = {} } = {}) {
  const ua = userAgent || randomUserAgent();
  const chromeMatch = ua.match(/Chrome\/(\d+)\./);
  const edge = /Edg\//.test(ua);
  const isMobile = mobile ?? /Mobile|Android|iPhone/i.test(ua);
  const h = {
    'user-agent': ua,
    accept: accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'accept-language': randomAcceptLanguage(),
    'upgrade-insecure-requests': '1',
    'sec-fetch-dest': 'document',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-site': referer ? 'same-origin' : 'none',
  };
  if (referer) h.referer = referer;
  if (chromeMatch) {
    const major = chromeMatch[1];
    h['sec-ch-ua'] = edge
      ? `"Microsoft Edge";v="${major}", "Chromium";v="${major}", "Not_A Brand";v="24"`
      : `"Google Chrome";v="${major}", "Chromium";v="${major}", "Not_A Brand";v="24"`;
    h['sec-ch-ua-mobile'] = isMobile ? '?1' : '?0';
    h['sec-ch-ua-platform'] = platformForUserAgent(ua);
  }
  if (isMobile) h['sec-fetch-dest'] = 'document';
  return mergeHeaders(h, extra);
}

export function isBlockedResponse({ status = 0, headers = {}, body = '' } = {}) {
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) h[String(k).toLowerCase()] = String(v || '');
  const s = Number(status) || 0;
  const text = String(body || '').slice(0, 120000);
  if ([403, 406, 429, 503].includes(s)) {
    if (h['cf-ray'] || h['cf-mitigated'] || h['x-iinfo'] || h['x-sucuri-id'] || h['x-amzn-waf'] || /cloudflare|akamai|incapsula|sucuri|big-?ip|waf|mod_security/i.test(`${h.server || ''} ${h.via || ''}`)) return { blocked: true, kind: 'waf', status: s };
    if (/Attention Required!|Just a moment|Request unsuccessful|Access Denied|Request blocked|captcha|challenge|rate limit|too many requests/i.test(text)) return { blocked: true, kind: 'challenge-or-rate-limit', status: s };
    if (s === 429) return { blocked: true, kind: 'rate-limit', status: s };
  }
  if (/Attention Required!\s*\|\s*Cloudflare|Just a moment\.\.\.|cf-chl-|__cf_chl|Incapsula incident ID|Sucuri WebSite Firewall|The requested URL was rejected/i.test(text)) return { blocked: true, kind: 'challenge', status: s };
  return { blocked: false, kind: '', status: s };
}
