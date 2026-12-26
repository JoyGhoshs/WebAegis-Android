import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_FILE = path.resolve(__dirname, 'wappalyzer-data.json');
let index = null;
const patternCache = new Map();

function sanitizeRegex(raw) {
  let s = String(raw || '').replace(/\(\?i\)/g, '');
  s = s.replace(/\[\^?\[:alnum:\]\]/g, (m) => (m.includes('^') ? '[^A-Za-z0-9]' : '[A-Za-z0-9]'));
  s = s.replace(/\[\^?\[:alpha:\]\]/g, (m) => (m.includes('^') ? '[^A-Za-z]' : '[A-Za-z]'));
  s = s.replace(/\[\^?\[:digit:\]\]/g, (m) => (m.includes('^') ? '[^0-9]' : '[0-9]'));
  s = s.replace(/\[\^?\[:space:\]\]/g, (m) => (m.includes('^') ? '[^\\s]' : '\\s'));
  s = s.replace(/\[\^?\[:xdigit:\]\]/g, (m) => (m.includes('^') ? '[^A-Fa-f0-9]' : '[A-Fa-f0-9]'));
  s = s.replace(/\[\^?\[:word:\]\]/g, (m) => (m.includes('^') ? '[^\\w]' : '\\w'));
  s = s.replace(/\[\^?\[:punct:\]\]/g, () => '[^\\w\\s]');
  let out = '';
  let inClass = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && i + 1 < s.length) { out += c + s[i + 1]; i++; continue; }
    if (c === '[') inClass = true;
    else if (c === ']') inClass = false;
    if (!inClass && c === '+') { out += '{1,250}'; continue; }
    if (!inClass && c === '*') { out += '{0,250}'; continue; }
    out += c;
  }
  return out;
}

function toLiteral(regexStr) {
  if (!regexStr || regexStr.includes('|')) return '';
  const runs = regexStr.match(/[A-Za-z0-9_./-]{4,}/g);
  if (!runs) return '';
  let best = '';
  for (const r of runs) if (r.length > best.length) best = r;
  if (!best) return '';
  const idx = regexStr.indexOf(best);
  const next = regexStr[idx + best.length] || '';
  if (next === '?' || next === '*') return '';
  return best.toLowerCase();
}

function parsePattern(raw, allowEmpty = false) {
  const key = `${allowEmpty ? 'e' : 'n'}:${raw}`;
  if (patternCache.has(key)) return patternCache.get(key);
  if (typeof raw !== 'string' || raw.length > 800) { patternCache.set(key, null); return null; }
  const parts = raw.split('\\;');
  const regexPart = parts[0];
  let versionTpl = '';
  let confidence = 100;
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    if (/^version:/i.test(p)) versionTpl = p.replace(/^version:/i, '');
    else if (/^confidence:/i.test(p)) {
      const n = Number(p.replace(/^confidence:/i, ''));
      if (Number.isFinite(n)) confidence = n;
    }
  }
  if (!regexPart) {
    if (!allowEmpty) { patternCache.set(key, null); return null; }
    const p = { empty: true, versionTpl, confidence };
    patternCache.set(key, p);
    return p;
  }
  try {
    const clean = sanitizeRegex(regexPart);
    const re = new RegExp(clean, 'i');
    const p = { re, versionTpl, confidence, literal: toLiteral(clean) };
    patternCache.set(key, p);
    return p;
  } catch {
    patternCache.set(key, null);
    return null;
  }
}

function evalPattern(pat, text, folded, allowEmpty = false) {
  if (!pat) return null;
  if (pat.empty) return allowEmpty ? { matched: true, version: '' } : null;
  if (pat.literal && !folded.includes(pat.literal)) return null;
  const m = pat.re.exec(text);
  if (!m) return null;
  let version = '';
  if (pat.versionTpl) version = pat.versionTpl.replace(/\\(\d+)/g, (s, n) => m[Number(n)] || '');
  version = String(version || '').replace(/[^0-9A-Za-z._-]/g, '').replace(/^[._-]+|[._-]+$/g, '').slice(0, 30);
  return { matched: true, version };
}

function loadIndex() {
  if (index) return index;
  let db = { apps: {} };
  try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch { db = { apps: {} }; }
  const apps = db.apps || {};
  const headers = new Map();
  const cookies = new Map();
  const meta = new Map();
  const html = [];
  const scriptSrc = [];
  const scripts = [];
  const js = [];
  const appCats = {};
  const push = (map, key, entry) => {
    const k = String(key || '').toLowerCase();
    if (!map.has(k)) map.set(k, []);
    map.get(k).push(entry);
  };
  for (const [name, app] of Object.entries(apps)) {
    appCats[name] = Array.isArray(app.cats) ? app.cats : [];
    for (const [h, raw] of Object.entries(app.headers || {})) {
      const pat = parsePattern(raw, true);
      if (pat) push(headers, h, { app: name, pat });
    }
    for (const [c, raw] of Object.entries(app.cookies || {})) {
      const pat = parsePattern(raw, true);
      if (pat) push(cookies, c, { app: name, pat });
    }
    for (const [m, arr] of Object.entries(app.meta || {})) {
      for (const raw of Array.isArray(arr) ? arr : []) {
        const pat = parsePattern(raw, true);
        if (pat) push(meta, m, { app: name, pat });
      }
    }
    for (const raw of app.html || []) {
      const pat = parsePattern(raw, false);
      if (pat) html.push({ app: name, pat });
    }
    for (const raw of app.scriptSrc || []) {
      const pat = parsePattern(raw, false);
      if (pat) scriptSrc.push({ app: name, pat });
    }
    for (const raw of app.scripts || []) {
      const pat = parsePattern(raw, false);
      if (pat) scripts.push({ app: name, pat });
    }
    for (const [key, raw] of Object.entries(app.js || {})) {
      let keyRe = null;
      try { keyRe = new RegExp(key, 'i'); } catch { keyRe = null; }
      js.push({ app: name, key: String(key || ''), keyRe, verPat: parsePattern(String(raw || ''), true) });
    }
  }
  index = { apps, appCats, headers, cookies, meta, html, scriptSrc, scripts, js };
  return index;
}

export function detectWappalyzer({ headers = {}, html = '', scriptContent = '', scriptUrls = [], cookies = {}, meta = {} } = {}) {
  const idx = loadIndex();
  const matches = new Map();
  const hit = (app, version, confidence) => {
    const cur = matches.get(app);
    if (!cur) matches.set(app, { name: app, version: version || '', confidence: confidence || 100 });
    else {
      if (version && (!cur.version || version.length > cur.version.length)) cur.version = version;
      if ((confidence || 100) > cur.confidence) cur.confidence = confidence || 100;
    }
  };
  const headerMap = {};
  for (const [k, v] of Object.entries(headers)) headerMap[String(k).toLowerCase()] = String(v ?? '').toLowerCase();
  for (const [hk, hv] of Object.entries(headerMap)) {
    for (const e of idx.headers.get(hk) || []) {
      const r = evalPattern(e.pat, hv, hv, true);
      if (r) hit(e.app, r.version, e.pat.confidence);
    }
  }
  for (const [ck, cv] of Object.entries(cookies)) {
    const lk = String(ck || '').toLowerCase();
    const lv = String(cv ?? '').toLowerCase();
    for (const e of idx.cookies.get(lk) || []) {
      const r = evalPattern(e.pat, lv, lv, true);
      if (r) hit(e.app, r.version, e.pat.confidence);
    }
  }
  for (const [mk, mv] of Object.entries(meta)) {
    const lk = String(mk || '').toLowerCase();
    const entries = idx.meta.get(lk);
    if (!entries) continue;
    for (const val of [].concat(mv)) {
      const lv = String(val ?? '').toLowerCase();
      for (const e of entries) {
        const r = evalPattern(e.pat, lv, lv, true);
        if (r) hit(e.app, r.version, e.pat.confidence);
      }
    }
  }
  const foldedHtml = String(html || '').toLowerCase().slice(0, 1200000);
  const foldedScripts = String(scriptContent || '').toLowerCase().slice(0, 1500000);
  const foldedUrls = (Array.isArray(scriptUrls) ? scriptUrls : []).map((u) => String(u || '').toLowerCase());
  for (const e of idx.html) {
    const r = evalPattern(e.pat, foldedHtml, foldedHtml, false);
    if (r) hit(e.app, r.version, e.pat.confidence);
  }
  for (const e of idx.scriptSrc) {
    for (const u of foldedUrls) {
      const r = evalPattern(e.pat, u, u, false);
      if (r) { hit(e.app, r.version, e.pat.confidence); break; }
    }
  }
  for (const e of idx.scripts) {
    const r = evalPattern(e.pat, foldedScripts, foldedScripts, false);
    if (r) hit(e.app, r.version, e.pat.confidence);
  }
  for (const e of idx.js) {
    let present = foldedScripts.includes(e.key.toLowerCase());
    if (!present && e.keyRe) { try { present = e.keyRe.test(foldedScripts); } catch { present = false; } }
    if (!present) continue;
    let version = '';
    if (e.verPat && !e.verPat.empty) {
      const r = evalPattern(e.verPat, foldedScripts, foldedScripts, false);
      if (r) version = r.version;
    }
    hit(e.app, version, 100);
  }
  const queue = [...matches.keys()];
  const seen = new Set(queue);
  while (queue.length) {
    const name = queue.shift();
    const app = idx.apps[name];
    if (!app?.implies) continue;
    for (const imp of app.implies) {
      if (seen.has(imp)) continue;
      seen.add(imp);
      const base = matches.get(name);
      if (!matches.has(imp)) matches.set(imp, { name: imp, version: '', confidence: base?.confidence || 100, impliedBy: name });
      if (idx.apps[imp]) queue.push(imp);
    }
  }
  const out = [];
  for (const m of matches.values()) {
    const app = idx.apps[m.name] || {};
    out.push({
      name: m.name,
      version: m.version || '',
      categories: idx.appCats[m.name] || app.cats || [],
      cpe: app.cpe || '',
      website: app.website || '',
      description: app.description || '',
      confidence: m.confidence || 100,
      impliedBy: m.impliedBy || '',
    });
  }
  return out;
}

export function classifyWaf(technologies = [], { headers = {}, html = '', cookies = [] } = {}) {
  const providers = new Set();
  const notes = [];
  const add = (name, note) => { if (name) providers.add(name); if (note && notes.length < 12) notes.push(note); };
  const h = {};
  for (const [k, v] of Object.entries(headers || {})) h[String(k).toLowerCase()] = String(v || '').toLowerCase();
  for (const t of technologies) {
    const cats = (t.categories || []).join(' ');
    if (/cloudflare/i.test(t.name) && (/cdn|firewall|waf|security/i.test(cats) || h['cf-ray'] || h['cf-cache-status'])) add('Cloudflare');
    if (/akamai/i.test(t.name)) add('Akamai');
    if (/imperva|incapsula/i.test(t.name)) add('Imperva/Incapsula');
    if (/sucuri/i.test(t.name)) add('Sucuri');
    if (/aws waf/i.test(t.name)) add('AWS WAF');
    if (/f5|big-?ip/i.test(t.name)) add('F5 BIG-IP');
    if (/modsecurity/i.test(t.name)) add('ModSecurity');
    if (/wordfence/i.test(t.name)) add('Wordfence');
    if (/cloudfront/i.test(t.name)) add('AWS CloudFront');
    if (/fastly/i.test(t.name)) add('Fastly');
    if (/azure.*(front door|waf)/i.test(t.name)) add('Azure Front Door / WAF');
    if (/google.*(cloud armor|cloud cdn)/i.test(t.name)) add('Google Cloud Armor/CDN');
    if (/barracuda|citrix|netscaler|fortinet|fortiweb|radware|wallarm|ddos-guard|qrator|stormwall/i.test(t.name) && /firewall|waf|ddos|security/i.test(cats)) add(t.name);
  }
  if (h['cf-ray'] || h['cf-cache-status'] || h['cf-mitigated'] || /cloudflare/.test(h.server || '')) add('Cloudflare');
  if (h['x-iinfo'] || h['x-cdn'] === 'incapsula' || Object.keys(h).some((k) => k.startsWith('x-iinfo'))) add('Imperva/Incapsula');
  if (h['x-sucuri-id'] || h['x-sucuri-cache'] || /sucuri/.test(h.server || '')) add('Sucuri');
  if (h['x-amz-cf-id'] || h['x-amz-cf-pop'] || /cloudfront/.test(h.via || '')) add('AWS CloudFront');
  if (h['x-akamai-transformed'] || h['x-akamai-request-id'] || /akamaighost/.test(h.server || '')) add('Akamai');
  if (/big-?ip|f5/.test(h.server || '') || h['x-wa-info'] || Object.keys(h).some((k) => /^ts[0-9a-f]{4,}$/i.test(k))) add('F5 BIG-IP');
  if (Object.keys(h).some((k) => /^wordfence/i.test(k))) add('Wordfence');
  if (h['x-azure-ref'] || /azure/i.test(h.server || '')) add('Azure Front Door / WAF');
  if (Object.keys(h).some((k) => k === 'awselb' || k === 'x-amzn-requestid') && /(waf|403)/.test(`${h.server || ''} ${h['x-amzn-errortype'] || ''}`)) add('AWS WAF');
  if (Object.keys(h).some((k) => /^x-amzn-waf/i.test(k))) add('AWS WAF');
  if (Object.keys(h).some((k) => /^mod_security/i.test(k))) add('ModSecurity');
  if (Object.keys(h).some((k) => /^x-waf/i.test(k))) add('Generic WAF');
  const cookieNames = (cookies || []).map((c) => String(c?.name || '').toLowerCase());
  if (cookieNames.some((c) => /^(__cf|cf_clearance)/.test(c))) add('Cloudflare');
  if (cookieNames.some((c) => /incap_ses|visid_incap/.test(c))) add('Imperva/Incapsula');
  if (cookieNames.some((c) => /wordfence|wfwaf/.test(c))) add('Wordfence');
  if (cookieNames.some((c) => /^aws-waf/.test(c))) add('AWS WAF');
  const body = String(html || '').slice(0, 150000);
  let challenge = false;
  if (/Attention Required!\s*\|\s*Cloudflare|Just a moment\.\.\.|Enable JavaScript and cookies to continue|cf-chl-|__cf_chl/i.test(body)) { add('Cloudflare'); challenge = true; }
  if (/Request unsuccessful\.\s*Incapsula|Incapsula incident ID/i.test(body)) { add('Imperva/Incapsula'); challenge = true; }
  if (/Sucuri WebSite Firewall|Access Denied - Sucuri/i.test(body)) { add('Sucuri'); challenge = true; }
  if (/Wordfence|This site is protected by Wordfence/i.test(body)) add('Wordfence');
  if (/The requested URL was rejected\.\s*Please consult with your administrator|support ID is/i.test(body)) { add('F5 BIG-IP'); challenge = true; }
  if (/Request blocked|AWS WAF|Access Denied.*cloudfront/i.test(body) && /blocked|denied/i.test(body)) add('AWS WAF');
  if (/captcha|hcaptcha|recaptcha|turnstile|challenge-platform/i.test(body) && providers.size) challenge = true;
  return { detected: providers.size > 0, providers: [...providers], challenge, notes };
}
