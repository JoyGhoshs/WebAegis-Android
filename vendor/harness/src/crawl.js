import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { parseCookiePairs, cookieHeaderFromCookies } from './probe.js';

const MAX_SCRIPT_BYTES = 1_500_000;
const MAX_SCRIPTS = 140;
import { stealthHeaders, randomUserAgent, randomAcceptLanguage, mergeHeaders } from './stealth.js';
import { urlMatchesPattern, hostMatchesPattern } from './scope.js';

const ASSERT_EXT = /\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|css|woff2?|ttf|eot|otf|mp4|webm|ogg|mp3|wav|flac|pdf|zip|gz|tar|7z|rar)$/i;
const SKIP_LINK_RE = /^(?:javascript:|mailto:|tel:|data:|blob:|#)/i;
const NON_NAV_RE = /(?:logout|log-out|signout|sign-out|delete|destroy|unsubscribe|revoke)/i;

function sha1(value) {
  return crypto.createHash('sha1').update(String(value)).digest('hex');
}

export function normalizeUrl(u, base) {
  try {
    const url = new URL(u, base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    url.hash = '';
    return url.href;
  } catch {
    return null;
  }
}

export function findBrowser() {
  const env = process.env.CHROME_PATH || process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || process.env.BROWSER_PATH;
  if (env && fs.existsSync(env)) return env;
  const local = process.env.LOCALAPPDATA || '';
  const pf = process.env.PROGRAMFILES || 'C:\\Program Files';
  const pf86 = process.env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';
  const candidates = process.platform === 'win32'
    ? [
        path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        local ? path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe') : '',
        path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      ]
    : process.platform === 'darwin'
      ? [
          '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
          '/Applications/Chromium.app/Contents/MacOS/Chromium',
          '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
        ]
      : [
          '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
          '/snap/bin/chromium', '/usr/bin/microsoft-edge',
        ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return '';
}

function selectHeaders(headers) {
  const keys = ['content-type', 'content-security-policy', 'strict-transport-security', 'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'server', 'x-powered-by', 'access-control-allow-origin', 'access-control-allow-credentials'];
  const out = {};
  for (const k of keys) if (headers[k] !== undefined) out[k] = Array.isArray(headers[k]) ? headers[k].join(', ') : String(headers[k]);
  return out;
}

function extractSourceMapRef(content) {
  const m = content.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"*]+)/) || content.match(/\/\*[#@]\s*sourceMappingURL=([^\s'"*]+)\s*\*\//);
  return m ? m[1].trim() : '';
}

function extractInlineHandlers(html) {
  const handlers = [];
  const re = /\son[a-z]+\s*=\s*("([^"]*)"|'([^']*)')/gi;
  let m;
  let guard = 0;
  while ((m = re.exec(html)) !== null && guard++ < 200) {
    const code = m[2] ?? m[3] ?? '';
    if (code.trim()) handlers.push(code.trim().slice(0, 5000));
  }
  return handlers;
}

function parseLinksFromHtml(html, baseUrl) {
  const links = [];
  const re = /<a\b[^>]+href\s*=\s*["']([^"']+)["']/gi;
  let m;
  let guard = 0;
  while ((m = re.exec(html)) !== null && guard++ < 500) {
    if (SKIP_LINK_RE.test(m[1])) continue;
    const abs = normalizeUrl(m[1], baseUrl);
    if (abs) links.push(abs);
  }
  return links;
}

function extractScriptSrcs(html, baseUrl) {
  const srcs = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const abs = normalizeUrl(m[1], baseUrl);
    if (abs) srcs.push(abs);
  }
  const preload = /<link\b[^>]*rel\s*=\s*["'](?:modulepreload|preload)["'][^>]*href\s*=\s*["']([^"']+\.m?js[^"']*)["'][^>]*>/gi;
  while ((m = preload.exec(html)) !== null) {
    const abs = normalizeUrl(m[1], baseUrl);
    if (abs) srcs.push(abs);
  }
  return srcs;
}

function extractSpaRoutes(content) {
  const routes = new Set();
  const patterns = [
    /\bpath\s*:\s*['"`](\/[A-Za-z0-9_\-/.]{1,80})['"`]/g,
    /\bto\s*:\s*['"`](\/[A-Za-z0-9_\-/.]{1,80})['"`]/g,
    /\bhref\s*[:=]\s*['"`](\/[A-Za-z0-9_\-/.]{1,80})['"`]/g,
    /\bnavigate\s*\(\s*['"`](\/[A-Za-z0-9_\-/.]{1,80})['"`]/g,
    /\broute\s*\(\s*['"`](\/[A-Za-z0-9_\-/.]{1,80})['"`]/g,
  ];
  for (const re of patterns) {
    let m;
    let guard = 0;
    while ((m = re.exec(content)) !== null && guard++ < 100) {
      const p = m[1];
      if (p.length > 90) continue;
      if (/\.[a-z0-9]{2,4}$/i.test(p)) continue;
      if (/^\/(?:api|v\d+|graphql|gql|rest|assets|static|_next|_nuxt|cdn|images?|fonts?)\b/i.test(p)) continue;
      if (/^\/{2,}/.test(p)) continue;
      routes.add(p);
    }
  }
  return [...routes];
}

function parseInlineScriptsFromHtml(html) {
  const out = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  let index = 0;
  while ((m = re.exec(html)) !== null) {
    if (/\bsrc\s*=/i.test(m[1])) continue;
    if (/\btype\s*=\s*["'](?:application\/ld\+json|application\/json|text\/template|importmap)["']/i.test(m[1])) continue;
    if (m[2].trim()) out.push({ index: index++, content: m[2] });
  }
  return out;
}

function parseSetCookies(setCookies, fallbackDomain) {
  const out = [];
  for (const raw of setCookies || []) {
    const parts = String(raw).split(';').map((p) => p.trim());
    const [nameVal, ...attrs] = parts;
    const eq = nameVal.indexOf('=');
    if (eq <= 0) continue;
    const name = nameVal.slice(0, eq).trim();
    let domain = fallbackDomain || '';
    let sameSite = '';
    let secure = false;
    let httpOnly = false;
    for (const a of attrs) {
      const lower = a.toLowerCase();
      if (lower === 'secure') secure = true;
      else if (lower === 'httponly') httpOnly = true;
      else if (lower.startsWith('domain=')) domain = a.slice(7).trim();
      else if (lower.startsWith('samesite=')) sameSite = a.slice(9).trim();
    }
    out.push({ name, domain, secure, httpOnly, sameSite: sameSite || 'unset' });
  }
  return out;
}

function redactBodyForPreview(text) {
  const raw = String(text || '');
  if (!raw) return '';
  try {
    const obj = JSON.parse(raw);
    const walk = (v, depth) => {
      if (depth > 6) return v;
      if (Array.isArray(v)) return v.slice(0, 30).map((x) => walk(x, depth + 1));
      if (v && typeof v === 'object') {
        const out = {};
        for (const [k, val] of Object.entries(v)) {
          out[k] = /pass(word|wd)?$|secret|token|otp|pin$|cvv|cardNumber|authorization/i.test(k) ? '[redacted]' : walk(val, depth + 1);
        }
        return out;
      }
      return v;
    };
    return JSON.stringify(walk(obj, 0)).slice(0, 1500);
  } catch {
    return raw.replace(/(password|passwd|pwd|token|secret|otp|pin)=([^&\s]+)/gi, '$1=[redacted]').slice(0, 1200);
  }
}

function parseFormsFromHtml(html, baseUrl) {
  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let m;
  let guard = 0;
  while ((m = formRe.exec(html)) !== null && guard++ < 60) {
    const attrs = m[1];
    const inner = m[2];
    const attrVal = (chunk, name) => {
      const re = new RegExp('\\b' + name + '\\s*=\\s*["\']([^"\']*)["\']', 'i');
      const hit = chunk.match(re);
      return hit ? hit[1] : '';
    };
    const actionRaw = attrVal(attrs, 'action');
    const method = (attrVal(attrs, 'method') || 'get').toUpperCase();
    const inputs = [];
    const inputRe = /<(input|select|textarea)\b([^>]*)>/gi;
    let im;
    let ig = 0;
    while ((im = inputRe.exec(inner)) !== null && ig++ < 40) {
      const a = im[2];
      inputs.push({
        name: attrVal(a, 'name'),
        type: (attrVal(a, 'type') || im[1].toLowerCase()).toLowerCase(),
        id: attrVal(a, 'id'),
        placeholder: attrVal(a, 'placeholder'),
        autocomplete: attrVal(a, 'autocomplete'),
        hidden: attrVal(a, 'type').toLowerCase() === 'hidden',
      });
    }
    let action = '';
    try { action = actionRaw ? new URL(actionRaw, baseUrl).href : baseUrl; } catch { action = actionRaw; }
    forms.push({
      action, method, id: attrVal(attrs, 'id'),
      hasPassword: inputs.some((i) => i.type === 'password'),
      inputs, pageUrl: baseUrl,
    });
  }
  return forms;
}

function parseSetCookiePairs(setCookies) {
  const out = [];
  for (const raw of setCookies || []) {
    const first = String(raw).split(';')[0];
    const idx = first.indexOf('=');
    if (idx <= 0) continue;
    out.push([first.slice(0, idx).trim(), first.slice(idx + 1).trim()]);
  }
  return out;
}

function emptyAuthStatus(mode = 'none') {
  return { configured: false, ok: false, mode, loginUrl: '', note: '', headerNames: [], cookieProvided: false };
}

class Collector {
  constructor(options, ctx) {
    this.options = options;
    this.ctx = ctx;
    this.scripts = [];
    this.scriptUrls = new Set();
    this.scriptHashes = new Map();
    this.pages = [];
    this.network = [];
    this.sourceMaps = [];
    this.storage = { localStorage: [], sessionStorage: [] };
    this.cookies = [];
    this.headers = {};
    this.mainDocument = null;
    this.warnings = [];
    this.mapRefs = [];
    this.mapUrls = new Set();
    this.apiSamples = [];
    this.forms = [];
    this.authStatus = emptyAuthStatus();
    this.authSession = { headers: {}, cookie: '' };
    this.interactions = [];
    this.routeQueue = [];
    this.routesSeen = new Set();
    this.maxScripts = Math.min(Number(options.maxScripts) || MAX_SCRIPTS, 300);
    this.deepScan = options.deepScan !== false;
  }

  addForm(form) {
    if (!form) return;
    const key = `${form.method}|${form.action}|${(form.inputs || []).map((i) => i.name).join(',')}`;
    if (this.forms.some((f) => f.key === key)) return;
    this.forms.push({ ...form, key });
    this.ctx.emit?.('form', form);
  }

  log(level, message) {
    this.ctx.emit?.('log', { level, message, t: Date.now() });
  }

  addScript({ url, content, kind = 'external', pageUrl = '', inline = false }) {
    if (!content || typeof content !== 'string') return null;
    let text = content;
    if (text.length > MAX_SCRIPT_BYTES) {
      text = text.slice(0, MAX_SCRIPT_BYTES);
    }
    const hash = sha1(text);
    if (this.scripts.length >= this.maxScripts) return null;
    if (kind === 'external' && this.scriptUrls.has(url)) return null;
    if (kind === 'inline' || kind === 'sourcemap-source') {
      if (this.scriptHashes.has(hash) && this.scriptHashes.get(hash).kind === kind) return null;
    }
    const script = {
      id: `s${this.scripts.length + 1}`,
      url,
      kind,
      content: text,
      size: text.length,
      lines: text.split('\n').length,
      pageUrl,
      inline,
      hash: hash.slice(0, 12),
      sourceMapUrl: '',
    };
    this.scripts.push(script);
    if (kind === 'external') this.scriptUrls.add(url);
    this.scriptHashes.set(hash, script);
    const ref = extractSourceMapRef(text);
    if (ref && !/^data:/i.test(ref)) {
      const resolved = normalizeUrl(ref, url) || (url.startsWith('http') ? normalizeUrl(ref, url) : null);
      if (resolved && !this.mapUrls.has(resolved + '|' + url)) {
        this.mapUrls.add(resolved + '|' + url);
        script.sourceMapUrl = resolved;
        this.mapRefs.push({ mapUrl: resolved, scriptUrl: url });
      }
    }
    if (this.deepScan) {
      for (const route of extractSpaRoutes(text)) {
        if (!this.routesSeen.has(route)) {
          this.routesSeen.add(route);
          if (this.routeQueue.length < 60) this.routeQueue.push(route);
        }
      }
    }
    this.ctx.emit?.('script', {
      id: script.id, url: script.url, kind: script.kind, size: script.size, lines: script.lines, pageUrl: script.pageUrl, inline: script.inline,
    });
    return script;
  }

  addPage(page) {
    this.pages.push(page);
    this.ctx.emit?.('page', page);
  }
}

function inScope(url, origin, options) {
  const includes = Array.isArray(options.scopeInclude) ? options.scopeInclude.filter(Boolean) : [];
  const excludes = Array.isArray(options.scopeExclude) ? options.scopeExclude.filter(Boolean) : [];
  try {
    const u = new URL(url);
    const hostHit = (p) => urlMatchesPattern(p, url) || hostMatchesPattern(p, u.hostname);
    if (excludes.some(hostHit)) return false;
    if (includes.some(hostHit)) return true;
    return u.origin === origin;
  } catch {
    return false;
  }
}

function apiLoginCandidates(target, auth) {
  const out = [];
  const add = (u) => { try { const abs = new URL(u, target).href; if (!out.includes(abs)) out.push(abs); } catch { } };
  if (auth.loginUrl) add(auth.loginUrl);
  for (const p of ['api/login', 'login', 'api/auth/login', 'api/signin', 'auth/login']) add(new URL(p, target).href);
  const origin = (() => { try { return new URL(target).origin; } catch { return target; } })();
  for (const p of ['/api/login', '/login', '/api/auth/login', '/auth/login', '/api/v1/login', '/api/signin', '/signin']) add(`${origin}${p}`);
  return out;
}

async function browserFormLogin(context, target, auth, timeout, collector) {
  const username = String(auth.username || '');
  const password = String(auth.password || '');
  const cookiesBefore = (await context.cookies()).length;
  const origin = (() => { try { return new URL(target).origin; } catch { return ''; } })();
  const candidates = [];
  const add = (u) => { try { const abs = new URL(u, target).href; if (/^https?:/i.test(abs) && !candidates.includes(abs)) candidates.push(abs); } catch { } };
  if (auth.loginUrl) add(auth.loginUrl);
  add(target);
  const probe = await context.newPage();
  try {
    await probe.goto(target, { waitUntil: 'domcontentloaded', timeout: Math.min(timeout, 12000) }).catch(() => {});
    const links = await probe.evaluate(() => [...document.querySelectorAll('a[href]')].map((a) => ({ href: a.href, text: (a.innerText || a.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim() })).filter((x) => /log.?in|sign.?in|auth|account/i.test(`${x.href} ${x.text}`))).catch(() => []);
    for (const l of links.slice(0, 5)) add(l.href);
  } finally { await probe.close().catch(() => { }); }
  for (const p of ['login', 'signin', 'sign-in', 'auth/login']) add(new URL(p, target).href);
  for (const p of ['/login', '/signin', '/sign-in', '/auth/login', '/account/login', '/users/sign_in', '/wp-login.php']) add(`${origin}${p}`);
  let loginPage = null;
  let detectedUrl = '';
  for (const url of candidates) {
    const page = await context.newPage();
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(timeout, 12000) });
      const hasPass = await page.locator('input[type="password"]').count().catch(() => 0);
      if (hasPass > 0) { loginPage = page; detectedUrl = page.url(); break; }
    } catch { }
    await page.close().catch(() => { });
  }
  if (!loginPage) throw new Error('No login form with a password field was auto-detected. Provide loginUrl or selectors if the login page is nonstandard.');
  try {
    if (auth.usernameSelector) {
      await loginPage.locator(auth.usernameSelector).first().fill(username, { timeout: 5000 }).catch(() => {});
      await loginPage.locator(auth.passwordSelector || 'input[type="password"]').first().fill(password, { timeout: 5000 });
      await loginPage.locator(auth.submitSelector || 'button[type="submit"], input[type="submit"], button').first().click({ timeout: 5000 }).catch(async () => { await loginPage.locator('input[type="password"]').first().press('Enter'); });
    } else {
      const detected = await loginPage.evaluate(() => {
        const pass = document.querySelector('input[type="password"]');
        if (!pass) return { error: 'no password input' };
        const scope = pass.form || pass.closest('form') || document;
        const inputs = [...scope.querySelectorAll('input')];
        const skip = new Set(['password', 'hidden', 'submit', 'button', 'checkbox', 'radio', 'file', 'image', 'reset']);
        const score = (el) => {
          const s = `${el.name || ''} ${el.id || ''} ${el.getAttribute('placeholder') || ''} ${el.getAttribute('autocomplete') || ''} ${el.getAttribute('aria-label') || ''} ${el.type || ''}`.toLowerCase();
          let n = 0;
          if (/user|email|login|account|phone|mail/.test(s)) n += 5;
          if (String(el.type || '').toLowerCase() === 'email') n += 3;
          if (String(el.type || '').toLowerCase() === 'text') n += 1;
          return n;
        };
        const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
        const user = inputs.filter((el) => el !== pass && !skip.has(String(el.type || '').toLowerCase()) && visible(el)).sort((a, b) => score(b) - score(a))[0];
        if (!user) return { error: 'no username input near password field' };
        pass.setAttribute('data-webaegis-login-pass', '1');
        user.setAttribute('data-webaegis-login-user', '1');
        const buttons = [...scope.querySelectorAll('button, input[type="submit"], input[type="image"]')].filter(visible);
        const btn = buttons.find((el) => /log.?in|sign.?in|continue|submit/i.test(`${el.innerText || ''} ${el.value || ''} ${el.getAttribute('aria-label') || ''}`)) || buttons[0];
        if (btn) btn.setAttribute('data-webaegis-login-submit', '1');
        return { ok: true, userHint: user.name || user.id || user.type || 'auto', passHint: pass.name || pass.id || 'password', submit: Boolean(btn) };
      });
      if (detected.error) throw new Error(detected.error);
      await loginPage.locator('[data-webaegis-login-user]').first().fill(username, { timeout: 5000 });
      await loginPage.locator('[data-webaegis-login-pass]').first().fill(password, { timeout: 5000 });
      if (detected.submit) await loginPage.locator('[data-webaegis-login-submit]').first().click({ timeout: 5000 }).catch(async () => { await loginPage.locator('[data-webaegis-login-pass]').first().press('Enter'); });
      else await loginPage.locator('[data-webaegis-login-pass]').first().press('Enter');
    }
    try { await loginPage.waitForLoadState('networkidle', { timeout: 5000 }); } catch { }
    await loginPage.waitForTimeout(1200);
    const finalUrl = loginPage.url();
    const cookiesAfter = await context.cookies();
    const storageNow = await loginPage.evaluate(() => {
      const keys = [];
      for (const area of ['localStorage', 'sessionStorage']) {
        try { for (let i = 0; i < window[area].length; i++) keys.push(area + ':' + window[area].key(i)); } catch { }
      }
      return keys;
    }).catch(() => []);
    const navigatedAway = (() => { try { return new URL(finalUrl).href !== detectedUrl; } catch { return false; } })();
    const urlOk = auth.successUrlIncludes ? finalUrl.includes(auth.successUrlIncludes) : navigatedAway;
    const cookieOk = cookiesAfter.length > cookiesBefore;
    const tokenOk = storageNow.some((k) => /token|auth|session|jwt|bearer/i.test(k));
    const passGone = await loginPage.locator('input[type="password"]').count().catch(() => 1) === 0;
    const ok = Boolean(urlOk || cookieOk || tokenOk || (passGone && detectedUrl && finalUrl !== detectedUrl));
    return { ok, loginUrl: detectedUrl, note: `Auto-detected login page ${detectedUrl}; final URL ${finalUrl}; ${cookiesAfter.length} cookie(s); storage keys: ${storageNow.slice(0, 6).join(', ') || 'none'}.${ok ? '' : ' Login could not be confirmed - check credentials or provide loginUrl.'}` };
  } finally {
    await loginPage.close().catch(() => { });
  }
}

const SEED_DOC_PATHS = ['/swagger/index.html', '/swagger/swagger.json', '/swagger/v1/swagger.json', '/swagger.json', '/openapi.json', '/api-docs', '/v2/api-docs', '/swagger/properties.json', '/api/swagger.json', '/swagger-ui.html'];

async function discoverSeedUrls(origin, options, extraHeaders = {}) {
  const found = [];
  const seen = new Set();
  const add = (raw, bucket) => {
    try {
      const abs = normalizeUrl(raw, origin);
      if (!abs || seen.has(abs)) return;
      const u = new URL(abs);
      if (u.origin !== origin && !inScope(abs, origin, options)) return;
      if (NON_NAV_RE.test(abs) || ASSERT_EXT.test(u.pathname)) return;
      seen.add(abs);
      found.push({ url: abs, bucket });
    } catch { }
  };
  for (const t of (Array.isArray(options.extraTargets) ? options.extraTargets : [])) add(t, 'target');
  const get = async (url) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4000);
    try {
      const res = await fetch(url, { headers: mergeHeaders(stealthHeaders({ accept: '*/*' }), extraHeaders), redirect: 'follow', signal: ctrl.signal });
      const text = await res.text();
      return { ok: res.ok, status: res.status, text: text.slice(0, 300000), ct: res.headers.get('content-type') || '' };
    } catch { return null; } finally { clearTimeout(timer); }
  };
  const robots = await get(`${origin}/robots.txt`);
  const sitemaps = new Set([`${origin}/sitemap.xml`, `${origin}/sitemap_index.xml`]);
  if (robots?.ok) {
    for (const m of robots.text.matchAll(/^\s*Sitemap:\s*(\S+)/gim)) sitemaps.add(m[1].trim());
  }
  let sitemapCount = 0;
  const nestedSitemaps = [];
  for (const sm of [...sitemaps].slice(0, 5)) {
    const res = await get(sm);
    if (!res?.ok) continue;
    for (const m of res.text.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gim)) {
      const loc = m[1].trim();
      if (/sitemap/i.test(loc)) { nestedSitemaps.push(loc); continue; }
      if (sitemapCount >= 12) break;
      add(loc, 'sitemap');
      sitemapCount++;
    }
  }
  for (const loc of nestedSitemaps.slice(0, 2)) {
    const res = await get(loc);
    if (!res?.ok) continue;
    for (const m of res.text.matchAll(/<loc>\s*([^<]+?)\s*<\/loc>/gim)) {
      if (sitemapCount >= 16) break;
      add(m[1].trim(), 'sitemap');
      sitemapCount++;
    }
  }
  const docs = await Promise.all(SEED_DOC_PATHS.map(async (p) => ({ p, res: await get(`${origin}${p}`) })));
  for (const { p, res } of docs) {
    if (!res || !res.ok) continue;
    const snippet = String(res.text || '').slice(0, 30000);
    const isJsonDoc = /json|yaml/i.test(res.ct) && /"paths"\s*:|"openapi"|"swagger"|swagger/i.test(snippet);
    const isHtmlDoc = /html/i.test(res.ct) && /swagger-ui|swagger ui|redoc|openapi/i.test(snippet);
    if (isJsonDoc || isHtmlDoc) add(`${origin}${p}`, 'api-docs');
  }
  const wildcardBases = [...new Set((options.scopeInclude || []).map((p) => {
    const raw = String(p || '').trim().replace(/^https?:\/\//i, '').split('/')[0].replace(/:\d+$/, '').toLowerCase();
    return raw.startsWith('*.') ? raw.slice(2) : '';
  }).filter(Boolean))].slice(0, 3);
  let subdomainCount = 0;
  for (const base of wildcardBases) {
    if (subdomainCount >= 8) break;
    const res = await get(`https://crt.sh/?q=${encodeURIComponent(`%.${base}`)}&output=json`);
    if (!res?.ok) continue;
    let rows = [];
    try { rows = JSON.parse(res.text); } catch { continue; }
    if (!Array.isArray(rows)) continue;
    for (const row of rows) {
      if (subdomainCount >= 8) break;
      const names = String(row.name_value || row.common_name || '').split(/\s+/);
      for (const rawName of names) {
        if (subdomainCount >= 8) break;
        const host = rawName.replace(/^\*\./, '').trim().toLowerCase();
        if (!host || !host.includes('.') || host.includes(' ')) continue;
        if (!hostMatchesPattern(`*.${base}`, host) && host !== base) continue;
        try {
          const before = found.length;
          add(`${origin.startsWith('https:') ? 'https' : 'http'}://${host}/`, 'subdomain');
          if (found.length > before) subdomainCount++;
        } catch { }
      }
    }
  }
  return [...found.filter((x) => x.bucket === 'target'), ...found.filter((x) => x.bucket === 'api-docs'), ...found.filter((x) => x.bucket === 'subdomain'), ...found.filter((x) => x.bucket === 'sitemap')].map((x) => x.url).slice(0, 20);
}

function enqueueLinks(queue, links, depth, maxDepth, origin, options, visited) {
  if (depth >= maxDepth) return;
  for (const href of links) {
    const norm = normalizeUrl(href);
    if (!norm) continue;
    if (visited.has(norm)) continue;
    if (NON_NAV_RE.test(norm)) continue;
    try { if (ASSERT_EXT.test(new URL(norm).pathname)) continue; } catch { continue; }
    if (!inScope(norm, origin, options)) continue;
    if (queue.length > 200) break;
    queue.push({ url: norm, depth: depth + 1 });
  }
}

async function processSourceMaps(collector, fetchText, fetchStatus) {
  let added = 0;
  for (const ref of collector.mapRefs.slice(0, 30)) {
    let status = 0;
    let body = '';
    try {
      const res = await fetchText(ref.mapUrl);
      status = res.status;
      body = res.body;
    } catch (e) {
      status = 0;
      collector.warnings.push(`Source map fetch failed for ${ref.mapUrl}: ${String(e.message || e)}`);
    }
    if (!body || status >= 400) {
      collector.sourceMaps.push({ url: ref.mapUrl, scriptUrl: ref.scriptUrl, status: status || 0, exposed: false, sourcesCount: 0 });
      continue;
    }
    let json = null;
    try { json = JSON.parse(body); } catch { json = null; }
    if (!json || !Array.isArray(json.sources)) {
      collector.sourceMaps.push({ url: ref.mapUrl, scriptUrl: ref.scriptUrl, status, exposed: false, sourcesCount: 0 });
      continue;
    }
    const contents = Array.isArray(json.sourcesContent) ? json.sourcesContent : [];
    collector.sourceMaps.push({ url: ref.mapUrl, scriptUrl: ref.scriptUrl, status, size: body.length, exposed: true, sourcesCount: json.sources.length });
    collector.log('info', `Source map exposed: ${ref.mapUrl} (${json.sources.length} sources)`);
    for (let i = 0; i < json.sources.length && i < 60 && added < 120; i++) {
      const src = contents[i];
      if (typeof src !== 'string' || !src.trim()) continue;
      const sourceName = String(json.sources[i] || `source-${i}`).replace(/^webpack:\/\//, '');
      const syntheticUrl = `sourcemap://${ref.mapUrl}!/${sourceName}`;
      const before = collector.scripts.length;
      collector.addScript({ url: syntheticUrl, content: src, kind: 'sourcemap-source', pageUrl: ref.scriptUrl, inline: false });
      if (collector.scripts.length > before) added++;
    }
  }
}

// ---------------------------------------------------------------------------
// Browser crawler
// ---------------------------------------------------------------------------

async function crawlBrowser(target, options, ctx, collector, origin) {
  let chromium;
  try {
    ({ chromium } = await import('playwright-core'));
  } catch {
    throw new Error('playwright-core is not installed');
  }
  const executablePath = findBrowser();
  if (!executablePath) throw new Error('No Chrome/Chromium/Edge executable found (set CHROME_PATH)');
  collector.log('info', `Launching headless browser: ${path.basename(executablePath)}`);
  const browser = await chromium.launch({
    headless: options.headless !== false,
    executablePath,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-blink-features=AutomationControlled', '--ignore-certificate-errors'],
  });

  const maxPages = Math.min(Math.max(1, Number(options.maxPages) || 20), 50);
  const maxDepth = Math.min(Math.max(0, Number(options.maxDepth) || 3), 6);
  const timeout = Math.min(Math.max(5000, Number(options.timeoutMs) || 25000), 90000);
  const pending = new Set();
  let currentPageUrl = target;

  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      serviceWorkers: 'block',
      viewport: { width: 1366, height: 850 },
      userAgent: randomUserAgent(),
      locale: 'en-US',
      extraHTTPHeaders: { 'accept-language': randomAcceptLanguage() },
    });
    if (options.blockAssets !== false) {
      await context.route('**/*', (route) => {
        const type = route.request().resourceType();
        if (type === 'image' || type === 'media' || type === 'font') return route.abort();
        return route.continue();
      });
    }

    // ---------------- Optional authentication ----------------
    const auth = options.auth && typeof options.auth === 'object' ? options.auth : { mode: 'none' };
    const authMode = ['none', 'api-json', 'api-form', 'browser-form'].includes(auth.mode) ? auth.mode : 'none';
    const authHeaders = auth.headers && typeof auth.headers === 'object' ? { ...auth.headers } : {};
    const targetHostName = new URL(target).hostname;
    let currentHeaders = { ...authHeaders };
    let sessionCookieHeader = String(auth.cookies || '');
    const authStatus = {
      configured: authMode !== 'none' || Boolean(auth.cookies) || Object.keys(authHeaders).length > 0,
      ok: false, mode: authMode, loginUrl: '', note: '',
      headerNames: Object.keys(authHeaders), cookieProvided: Boolean(auth.cookies),
    };
    if (Object.keys(currentHeaders).length) await context.setExtraHTTPHeaders(currentHeaders);
    if (auth.cookies) {
      const pairs = parseCookiePairs(auth.cookies);
      if (pairs.length) {
        await context.addCookies(pairs.map(([name, value]) => ({ name, value, domain: targetHostName, path: '/' }))).catch(() => {});
      }
    }
    if (authStatus.configured && authMode === 'none') {
      authStatus.ok = true;
      authStatus.note = 'Headers/cookies supplied manually — session not independently verified.';
    }
    if (authMode !== 'none') {
      let loginUrl = new URL(auth.loginUrl || '/login', target).href;
      authStatus.loginUrl = loginUrl;
      const username = String(auth.username || '');
      const password = String(auth.password || '');
      collector.log('info', `Authenticating (${authMode}) as ${username || '(no username)'}.`);
      try {
        if (authMode === 'browser-form') {
          const res = await browserFormLogin(context, target, auth, timeout, collector);
          authStatus.ok = res.ok;
          authStatus.loginUrl = res.loginUrl;
          authStatus.note = res.note;
        } else {
          const body = { [auth.usernameField || 'username']: username, [auth.passwordField || 'password']: password };
          const candidates = auth.loginUrl ? [loginUrl] : apiLoginCandidates(target, auth);
          let res = null;
          for (const candidateUrl of candidates) {
            loginUrl = candidateUrl;
            res = await context.request.post(candidateUrl, authMode === 'api-form'
              ? { form: body, headers: authHeaders, timeout: Math.min(timeout, 15000) }
              : { data: body, headers: authHeaders, timeout: Math.min(timeout, 15000) });
            if (res.status() < 400) break;
          }
          authStatus.loginUrl = loginUrl;
          const status = res.status();
          let text = '';
          try { text = await res.text(); } catch { text = ''; }
          let json = null;
          try { json = JSON.parse(text); } catch { json = null; }
          let token = '';
          if (auth.tokenField && json) {
            token = String(auth.tokenField.split('.').reduce((acc, k) => (acc && typeof acc === 'object' ? acc[k] : undefined), json) ?? '');
          }
          const bodyOk = !json || !json.error;
          authStatus.ok = res.ok() && bodyOk && (!auth.tokenField || Boolean(token));
          authStatus.note = `Login request to ${loginUrl} returned HTTP ${status}${auth.tokenField ? (token ? '; token extracted from response and attached as Authorization: Bearer' : '; token field not found in response') : ''}.`;
          if (token) {
            currentHeaders = { ...currentHeaders, Authorization: `Bearer ${token}` };
            await context.setExtraHTTPHeaders(currentHeaders);
          }
        }
      } catch (e) {
        authStatus.ok = false;
        authStatus.note = `Login failed: ${String(e.message || e).split('\n')[0].slice(0, 240)}`;
      }
      collector.log(authStatus.ok ? 'info' : 'warn', `Authentication ${authStatus.ok ? 'succeeded' : 'not confirmed'}: ${authStatus.note}`);
    }

    const visited = new Set();
  const queue = [{ url: normalizeUrl(target) || target, depth: 0 }];
  if (maxDepth > 0) {
    const seeds = await discoverSeedUrls(origin, options, {}).catch(() => []);
    for (const s of seeds) if (!queue.some((q) => q.url === s)) queue.push({ url: s, depth: 1 });
  }
    if (maxDepth > 0) {
      const seeds = await discoverSeedUrls(origin, options, currentHeaders).catch(() => []);
      for (const s of seeds) if (!queue.some((q) => q.url === s)) queue.push({ url: s, depth: 1 });
    }
    const deepScan = options.deepScan !== false;
    const maxInteractions = Math.min(Math.max(0, Number(options.maxInteractions ?? 12)), 30);
    let interactionBudget = deepScan ? Math.min(maxInteractions * 3, 60) : 0;
    let routeBudget = deepScan ? 50 : 0;

    while (queue.length > 0 && visited.size < maxPages) {
      if (ctx.signal?.aborted) throw new Error('Scan cancelled');
      const { url, depth } = queue.shift();
      const norm = normalizeUrl(url);
      if (!norm || visited.has(norm)) continue;
      visited.add(norm);
      currentPageUrl = norm;
      const page = await context.newPage();
      const pageBase = norm;

      const onResponse = (response) => {
        const task = (async () => {
          try {
            const req = response.request();
            const rtype = req.resourceType();
            const rurl = response.url();
            if (!/^https?:/i.test(rurl)) return;
            if (TYPE_IGNORE.has(rtype)) return;
            const headers = {};
            try {
              const all = await response.allHeaders();
              for (const [k, v] of Object.entries(all)) headers[k.toLowerCase()] = v;
            } catch { }
            const reqHeaders = {};
            try {
              const rh = req.headers();
              for (const k of ['origin', 'referer', 'content-type', 'authorization']) if (rh[k]) reqHeaders[k] = rh[k];
            } catch { }
            if (collector.network.length < 2500) {
              collector.network.push({
                url: rurl,
                method: req.method(),
                resourceType: rtype,
                status: response.status(),
                contentType: headers['content-type'] || '',
                pageUrl: pageBase,
                requestHeaders: reqHeaders,
                responseHeaders: selectHeaders(headers),
              });
            }
            if (rtype === 'document' && !collector.mainDocument) {
              collector.mainDocument = { url: rurl, status: response.status(), headers: selectHeaders(headers) };
              collector.headers = selectHeaders(headers);
            }
            // Observed API requests/responses (used for authz/logic analysis and agent tools).
            if ((rtype === 'xhr' || rtype === 'fetch') && collector.apiSamples.length < 80) {
              try {
                const sameOrigin = (() => { try { return new URL(rurl).origin === origin; } catch { return false; } })();
                let requestBody = '';
                try { requestBody = redactBodyForPreview(req.postData() || '').slice(0, 1200); } catch { }
                let respPreview = '';
                let respSize = 0;
                const ct = headers['content-type'] || '';
                if (sameOrigin && (/json|text|xml|javascript/i.test(ct) || !ct)) {
                  try { const t = await response.text(); respSize = t.length; respPreview = t.slice(0, 6000); } catch { }
                }
                collector.apiSamples.push({
                  id: `api${collector.apiSamples.length + 1}`,
                  url: rurl, method: req.method(), status: response.status(), contentType: ct,
                  requestBodyPreview: requestBody, responsePreview: respPreview, responseSize: respSize,
                  pageUrl: pageBase, sameOrigin, at: new Date().toISOString(),
                });
              } catch { }
            }
            if (collector.scripts.length >= collector.maxScripts) return;
            const isJs = rtype === 'script' || /javascript|ecmascript/i.test(headers['content-type'] || '') || /\.m?js(?:$|\?)/i.test(rurl);
            if (isJs && !collector.scriptUrls.has(rurl) && !/^(?:blob|data):/i.test(rurl)) {
              let body = '';
              try { body = await response.text(); } catch { body = ''; }
              if (body) collector.addScript({ url: rurl, content: body, kind: 'external', pageUrl: pageBase });
            }
          } catch { }
        })();
        pending.add(task);
        task.finally(() => pending.delete(task));
      };

      page.on('response', onResponse);
      try {
        let resp = null;
        try {
          resp = await page.goto(norm, { waitUntil: 'domcontentloaded', timeout });
        } catch (e) {
          collector.warnings.push(`Navigation issue for ${norm}: ${String(e.message || e).split('\n')[0]}`);
        }
        try { await page.waitForLoadState('networkidle', { timeout: Math.min(3000, timeout) }); } catch { }
        await page.waitForTimeout(200);
        try { await page.evaluate(() => { try { window.scrollTo(0, document.body ? document.body.scrollHeight : 0); } catch { } }); } catch { }
        await page.waitForTimeout(350);
        try { await page.waitForLoadState('networkidle', { timeout: 1500 }); } catch { }

        const data = await page.evaluate(() => {
          const inlineScripts = [];
          document.querySelectorAll('script').forEach((s, i) => {
            if (!s.src && s.textContent && s.textContent.trim()) inlineScripts.push({ index: i, content: s.textContent });
          });
          const links = [];
          document.querySelectorAll('a[href]').forEach((a) => {
            try { links.push({ href: a.href, text: (a.textContent || '').trim().slice(0, 80) }); } catch { }
          });
          const forms = [];
          document.querySelectorAll('form').forEach((f) => {
            const inputs = [];
            f.querySelectorAll('input, select, textarea').forEach((el) => {
              inputs.push({
                name: el.name || '', type: (el.getAttribute('type') || el.tagName.toLowerCase()).toLowerCase(),
                id: el.id || '', placeholder: el.getAttribute('placeholder') || '',
                autocomplete: el.getAttribute('autocomplete') || '', hidden: el.type === 'hidden',
              });
            });
            forms.push({
              action: f.action || '', method: (f.method || 'get').toUpperCase(), id: f.id || '',
              hasPassword: inputs.some((i) => i.type === 'password'), inputs: inputs.slice(0, 30),
            });
          });
          const storage = { localStorage: [], sessionStorage: [] };
          for (const area of ['localStorage', 'sessionStorage']) {
            try {
              for (let i = 0; i < window[area].length; i++) {
                const k = window[area].key(i);
                const v = window[area].getItem(k);
                storage[area].push({ key: String(k), value: String(v ?? '').slice(0, 4000), origin: location.origin });
              }
            } catch { }
          }
          let docCookie = '';
          try { docCookie = document.cookie || ''; } catch { }
          const resources = [];
          try { for (const e of performance.getEntriesByType('resource')) resources.push(e.name); } catch { }
          let html = '';
          try { html = document.documentElement ? document.documentElement.outerHTML : ''; } catch { }
          return {
            url: location.href, title: document.title || '', html: html.slice(0, 800000),
            inlineScripts, links: links.slice(0, 400), forms, storage, docCookie, resources: resources.slice(0, 500),
          };
        });

        await Promise.allSettled([...pending]);

        // Inline scripts + inline handlers
        for (const s of data.inlineScripts) {
          collector.addScript({ url: `${norm}#inline-${s.index}`, content: s.content, kind: 'inline', pageUrl: norm, inline: true });
        }
        const handlers = extractInlineHandlers(data.html || '');
        handlers.forEach((code, i) => collector.addScript({ url: `${norm}#handler-${i}`, content: code, kind: 'inline', pageUrl: norm, inline: true }));

        // Forms (fields, password detection, hidden inputs)
        for (const f of data.forms || []) collector.addForm({ ...f, pageUrl: norm });

        // Storage
        for (const area of ['localStorage', 'sessionStorage']) {
          const seen = new Set(collector.storage[area].map((x) => x.origin + '|' + x.key));
          for (const item of data.storage[area] || []) {
            if (seen.has(item.origin + '|' + item.key)) continue;
            seen.add(item.origin + '|' + item.key);
            collector.storage[area].push(item);
          }
        }

        // Fetch scripts referenced in HTML that we did not observe via responses
        const referenced = new Set([...extractScriptSrcs(data.html || '', norm), ...data.resources.filter((u) => /\.m?js(?:$|\?)/i.test(u))]);
        for (const src of referenced) {
          if (collector.scripts.length >= collector.maxScripts) break;
          if (collector.scriptUrls.has(src) || !/^https?:/i.test(src)) continue;
          try {
            const res = await context.request.get(src, { timeout: Math.min(timeout, 15000) });
            if (res.ok()) {
              const body = await res.text();
              if (body) collector.addScript({ url: src, content: body, kind: 'external', pageUrl: norm });
            }
          } catch { }
        }

        // Also record document/XHR requests from performance entries into network if missing
        for (const resUrl of data.resources.slice(0, 300)) {
          if (!/^https?:/i.test(resUrl)) continue;
          if (!collector.network.some((n) => n.url === resUrl)) {
            collector.network.push({ url: resUrl, method: 'GET', resourceType: 'resource', status: 0, contentType: '', pageUrl: norm, requestHeaders: {}, responseHeaders: {} });
          }
        }

        collector.addPage({
          url: norm,
          finalUrl: data.url,
          title: data.title,
          status: resp ? resp.status() : 0,
          depth,
          links: (data.links || []).length,
          html: data.html || '',
        });

        const linkHrefs = (data.links || []).map((l) => l.href).concat((data.forms || []).filter((f) => f.method === 'GET' && f.action).map((f) => f.action));
        enqueueLinks(queue, linkHrefs, depth, maxDepth, origin, options, visited);

        // ---------------- Deep scan: safe UI interactions (tabs, menus, toggles) ----------------
        if (deepScan && maxInteractions > 0 && interactionBudget > 0) {
          const BAD_UI = /(?:delete|remove|log\s*out|sign\s*out|signout|pay\b|buy\b|purchase|upgrade|subscribe|checkout|cancel|refund|submit|save|confirm|transfer|withdraw|reset|revoke|disable|deactivate|invite|send\b|drop\b|destroy|archive)/i;
          const candidates = await page.evaluate((max) => {
            const BAD = /(?:delete|remove|log\s*out|sign\s*out|signout|pay\b|buy\b|purchase|upgrade|subscribe|checkout|cancel|refund|submit|save|confirm|transfer|withdraw|reset|revoke|disable|deactivate|invite|send\b|drop\b|destroy|archive)/i;
            const els = [...document.querySelectorAll('[role="tab"], [aria-expanded="false"], [aria-haspopup], [data-toggle], [data-bs-toggle], [data-tab], summary, [aria-controls]')];
            const out = [];
            let i = 0;
            for (const el of els) {
              if (out.length >= max) break;
              if (el.closest('form')) continue;
              const text = (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 70);
              if (BAD.test(text)) continue;
              const rect = el.getBoundingClientRect();
              if (rect.width === 0 && rect.height === 0) continue;
              const ref = 'jsc' + (++i);
              el.setAttribute('data-webaegis-click', ref);
              out.push({ ref, tag: el.tagName, text });
            }
            return out;
          }, Math.min(maxInteractions, interactionBudget)).catch(() => []);
          let usedHere = 0;
          for (const c of candidates) {
            if (ctx.signal?.aborted) break;
            if (usedHere >= maxInteractions || interactionBudget <= 0) break;
            if (BAD_UI.test(c.text || '')) continue;
            const beforeScripts = collector.scripts.length;
            const beforeSamples = collector.apiSamples.length;
            const beforeNetwork = collector.network.length;
            const urlBefore = page.url();
            let clicked = false;
            try {
              await page.locator(`[data-webaegis-click="${c.ref}"]`).first().click({ timeout: 2500 });
              clicked = true;
            } catch { /* element may have detached; ignore */ }
            if (!clicked) continue;
            usedHere++;
            interactionBudget--;
            await page.waitForTimeout(450);
            try { await page.waitForLoadState('networkidle', { timeout: 1200 }); } catch { }
            await page.waitForTimeout(200);
            await Promise.allSettled([...pending]);
            const interaction = {
              pageUrl: norm, ref: c.ref, tag: c.tag, text: c.text,
              urlChanged: page.url() !== urlBefore,
              newScripts: Math.max(0, collector.scripts.length - beforeScripts),
              newApiCalls: Math.max(0, collector.apiSamples.length - beforeSamples),
              newNetwork: Math.max(0, collector.network.length - beforeNetwork),
              at: new Date().toISOString(),
            };
            collector.interactions.push(interaction);
            collector.ctx.emit?.('interaction', interaction);
          }
          if (usedHere > 0) {
            // Capture content revealed by interactions (new inline scripts, handlers, links, forms, DOM state).
            try {
              const post = await page.evaluate(() => {
                const inlineScripts = [];
                document.querySelectorAll('script').forEach((s, i) => { if (!s.src && s.textContent && s.textContent.trim()) inlineScripts.push({ index: i, content: s.textContent }); });
                const links = [];
                document.querySelectorAll('a[href]').forEach((a) => { try { links.push(a.href); } catch { } });
                const forms = [];
                document.querySelectorAll('form').forEach((f) => {
                  const inputs = [];
                  f.querySelectorAll('input, select, textarea').forEach((el) => {
                    inputs.push({ name: el.name || '', type: (el.getAttribute('type') || el.tagName.toLowerCase()).toLowerCase(), id: el.id || '', hidden: el.type === 'hidden' });
                  });
                  forms.push({ action: f.action || '', method: (f.method || 'get').toUpperCase(), id: f.id || '', hasPassword: inputs.some((i) => i.type === 'password'), inputs: inputs.slice(0, 30) });
                });
                let html = '';
                try { html = document.documentElement ? document.documentElement.outerHTML : ''; } catch { }
                return { inlineScripts, links: links.slice(0, 300), forms, html: html.slice(0, 500000), url: location.href };
              }).catch(() => null);
              if (post) {
                for (const s of post.inlineScripts) collector.addScript({ url: `${norm}#inline-${s.index}`, content: s.content, kind: 'inline', pageUrl: norm, inline: true });
                extractInlineHandlers(post.html || '').forEach((code, i) => collector.addScript({ url: `${norm}#handler-${i}`, content: code, kind: 'inline', pageUrl: norm, inline: true }));
                for (const f of post.forms || []) collector.addForm({ ...f, pageUrl: norm });
                enqueueLinks(queue, post.links || [], depth, maxDepth, origin, options, visited);
                const pageRec = collector.pages[collector.pages.length - 1];
                if (pageRec && pageRec.url === norm) { pageRec.html = post.html || pageRec.html; pageRec.finalUrl = post.url || pageRec.finalUrl; pageRec.interacted = usedHere; }
              }
            } catch { }
          }
        }
      } finally {
        page.removeListener('response', onResponse);
        await page.close().catch(() => {});
      }
      if (deepScan && routeBudget > 0 && maxDepth > 0) {
        const routes = collector.routeQueue.splice(0);
        for (const r of routes) {
          if (routeBudget <= 0) break;
          const abs = normalizeUrl(r, origin);
          if (!abs || visited.has(abs) || !inScope(abs, origin, options)) continue;
          if (queue.length > 200 || queue.some((q) => q.url === abs)) continue;
          queue.push({ url: abs, depth: Math.min(maxDepth, 1) });
          routeBudget--;
        }
      }
      if (options.pageDelayMs) await new Promise((r) => setTimeout(r, Math.min(2000, Number(options.pageDelayMs) || 0)));
    }

    await Promise.allSettled([...pending]);

    // Cookies: public flags only; values are kept only in the private auth session used for probes.
    try {
      const cookies = await context.cookies();
      collector.cookies = cookies.map((c) => ({
        name: c.name, domain: c.domain, path: c.path, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite, expires: c.expires,
      }));
      sessionCookieHeader = cookieHeaderFromCookies(cookies, targetHostName) || sessionCookieHeader;
    } catch { }
    collector.authStatus = authStatus;
    collector.authSession = { headers: { ...currentHeaders }, cookie: sessionCookieHeader };

    // Source maps
    if (options.sourceMaps !== false) {
      await processSourceMaps(collector, async (mapUrl) => {
        const res = await context.request.get(mapUrl, { timeout: Math.min(timeout, 15000) });
        return { status: res.status(), body: res.ok() ? await res.text() : '' };
      });
    }
    collector.crawlerMode = 'browser';
  } finally {
    await browser.close().catch(() => {});
  }
}

const TYPE_IGNORE = new Set(['image', 'media', 'font', 'stylesheet']);

// ---------------------------------------------------------------------------
// Static HTTP fallback crawler
// ---------------------------------------------------------------------------

async function fetchWithTimeout(url, options = {}, timeoutMs = 20000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { redirect: 'follow', ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function crawlStatic(target, options, ctx, collector, origin) {
  collector.log('info', 'Using static HTTP crawler (no browser execution). Dynamic-only findings such as CORS, storage tokens and cookie flags will be limited.');
  const maxPages = Math.min(Math.max(1, Number(options.maxPages) || 20), 50);
  const maxDepth = Math.min(Math.max(0, Number(options.maxDepth) || 3), 6);
  const timeout = Math.min(Math.max(5000, Number(options.timeoutMs) || 20000), 60000);
  const visited = new Set();
  const queue = [{ url: normalizeUrl(target) || target, depth: 0 }];
  const fetchedScripts = new Set();
  const hardTimeout = Math.min(timeout, 15000);

  // Optional authentication for the static crawler (API login only; browser-form needs a browser).
  const auth = options.auth && typeof options.auth === 'object' ? options.auth : { mode: 'none' };
  const authMode = ['none', 'api-json', 'api-form', 'browser-form'].includes(auth.mode) ? auth.mode : 'none';
  let authHeaders = auth.headers && typeof auth.headers === 'object' ? { ...auth.headers } : {};
  const targetHostName = new URL(target).hostname;
  let sessionCookie = String(auth.cookies || '');
  const authStatus = {
    configured: authMode !== 'none' || Boolean(auth.cookies) || Object.keys(authHeaders).length > 0,
    ok: false, mode: authMode, loginUrl: '', note: '',
    headerNames: Object.keys(authHeaders), cookieProvided: Boolean(auth.cookies),
  };
  if (authStatus.configured && authMode === 'none') {
    authStatus.ok = true;
    authStatus.note = 'Headers/cookies supplied manually — session not independently verified.';
  }
  if (authMode !== 'none') {
    let loginUrl = new URL(auth.loginUrl || '/login', target).href;
    authStatus.loginUrl = loginUrl;
    collector.log('info', `Authenticating (${authMode}) at ${loginUrl}.`);
    try {
      if (authMode === 'browser-form') {
        authStatus.ok = false;
        authStatus.note = 'Browser-form login requires the headless browser; enable browser crawling for auto-detected browser form login.';
      } else {
        const fields = { [auth.usernameField || 'username']: String(auth.username || ''), [auth.passwordField || 'password']: String(auth.password || '') };
        const form = new URLSearchParams(fields).toString();
        const candidates = auth.loginUrl ? [loginUrl] : apiLoginCandidates(target, auth);
        let res = null;
        let lastText = '';
        for (const candidateUrl of candidates) {
          loginUrl = candidateUrl;
          res = await fetchWithTimeout(candidateUrl, {
            method: 'POST', redirect: 'manual',
            headers: mergeHeaders(stealthHeaders({ accept: 'application/json, text/plain, */*' }), { 'content-type': authMode === 'api-form' ? 'application/x-www-form-urlencoded' : 'application/json', ...authHeaders }),
            body: authMode === 'api-form' ? form : JSON.stringify(fields),
          }, hardTimeout);
          lastText = await res.text().catch(() => '');
          if (res.status < 400) break;
        }
        authStatus.loginUrl = loginUrl;
        const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
        const parsedFlags = parseSetCookies(setCookies, targetHostName);
        if (parsedFlags.length) collector.cookies.push(...parsedFlags);
        const pairs = parseSetCookiePairs(setCookies);
        if (pairs.length) {
          const existing = new Map(parseCookiePairs(sessionCookie));
          for (const [n, v] of pairs) existing.set(n, v);
          sessionCookie = [...existing.entries()].map(([n, v]) => `${n}=${v}`).join('; ');
        }
        let json = null;
        try { json = JSON.parse(lastText); } catch { json = null; }
        let token = '';
        if (auth.tokenField && json) {
          token = String(auth.tokenField.split('.').reduce((acc, k) => (acc && typeof acc === 'object' ? acc[k] : undefined), json) ?? '');
        }
        if (token) authHeaders = { ...authHeaders, Authorization: `Bearer ${token}` };
        authStatus.ok = Boolean(res.ok && !(json && json.error) && (!auth.tokenField || token));
        authStatus.note = `Login request to ${loginUrl} returned HTTP ${res.status}${token ? '; Bearer token attached' : ''}${pairs.length ? `; ${pairs.length} cookie(s) captured` : ''}.`;
      }
    } catch (e) {
      authStatus.ok = false;
      authStatus.note = `Login failed: ${String(e.message || e).split('\n')[0].slice(0, 240)}`;
    }
    collector.log(authStatus.ok ? 'info' : 'warn', `Authentication ${authStatus.ok ? 'succeeded' : 'not confirmed'}: ${authStatus.note}`);
  }
  const requestHeaders = (extra = {}) => mergeHeaders({ ...stealthHeaders(), ...authHeaders, ...(sessionCookie ? { cookie: sessionCookie } : {}) }, extra);

  const fetchScript = async (src, pageUrl) => {
    if (!src || fetchedScripts.has(src) || collector.scripts.length >= collector.maxScripts) return;
    if (!/^https?:/i.test(src)) return;
    fetchedScripts.add(src);
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetchWithTimeout(src, { headers: requestHeaders({ accept: '*/*' }) }, hardTimeout);
        if (!res.ok) return;
        const ct = res.headers.get('content-type') || '';
        if (ct && !/javascript|ecmascript|text\/plain|octet-stream/i.test(ct) && !/\.m?js(?:$|\?)/i.test(src)) return;
        const body = await res.text();
        if (body) collector.addScript({ url: src, content: body, kind: 'external', pageUrl });
        return;
      } catch {
        if (attempt === 1) return;
        await new Promise((r) => setTimeout(r, 120));
      }
    }
  };

  const deepScanStatic = options.deepScan !== false;
  let routeBudget = deepScanStatic ? 40 : 0;

  while (queue.length > 0 && visited.size < maxPages) {
    if (ctx.signal?.aborted) throw new Error('Scan cancelled');
    const { url, depth } = queue.shift();
    const norm = normalizeUrl(url);
    if (!norm || visited.has(norm)) continue;
    visited.add(norm);
    let res;
    try {
      res = await fetchWithTimeout(norm, { headers: requestHeaders({ accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' }) }, timeout);
    } catch (e) {
      // One quick retry for transient connection errors before recording the page as failed.
      try {
        await new Promise((r) => setTimeout(r, 150));
        res = await fetchWithTimeout(norm, { headers: requestHeaders({ accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' }) }, timeout);
      } catch (e2) {
        collector.warnings.push(`Fetch failed for ${norm}: ${String(e2.message || e2).split('\n')[0]}`);
        continue;
      }
    }
    const headersRaw = {};
    res.headers.forEach((v, k) => { headersRaw[k.toLowerCase()] = v; });
    const html = await res.text();
    if (!collector.mainDocument || norm === normalizeUrl(target)) {
      collector.mainDocument = { url: res.url || norm, status: res.status, headers: selectHeaders(headersRaw) };
      collector.headers = selectHeaders(headersRaw);
    }
    try {
      const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      collector.cookies.push(...parseSetCookies(setCookies, new URL(norm).hostname));
    } catch { }

    const title = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '';
    collector.addPage({ url: norm, finalUrl: res.url || norm, title: title.trim().slice(0, 120), status: res.status, depth, links: 0, static: true, html: html.slice(0, 800000) });
    for (const f of parseFormsFromHtml(html, res.url || norm)) collector.addForm(f);

    for (const s of parseInlineScriptsFromHtml(html)) {
      collector.addScript({ url: `${norm}#inline-${s.index}`, content: s.content, kind: 'inline', pageUrl: norm, inline: true });
    }
    extractInlineHandlers(html).forEach((code, i) => collector.addScript({ url: `${norm}#handler-${i}`, content: code, kind: 'inline', pageUrl: norm, inline: true }));

    const srcs = extractScriptSrcs(html, res.url || norm);
    for (const src of srcs) await fetchScript(src, norm);

    const links = parseLinksFromHtml(html, res.url || norm);
    enqueueLinks(queue, links, depth, maxDepth, origin, options, visited);
    if (deepScanStatic && routeBudget > 0 && maxDepth > 0) {
      const routes = collector.routeQueue.splice(0);
      for (const r of routes) {
        if (routeBudget <= 0) break;
        const abs = normalizeUrl(r, origin);
        if (!abs || visited.has(abs) || !inScope(abs, origin, options)) continue;
        if (queue.length > 200 || queue.some((q) => q.url === abs)) continue;
        queue.push({ url: abs, depth: Math.min(maxDepth, 1) });
        routeBudget--;
      }
    }
  }

  collector.cookies = dedupeCookies(collector.cookies);
  collector.authStatus = authStatus;
  collector.authSession = { headers: { ...authHeaders }, cookie: sessionCookie };
  if (options.sourceMaps !== false) {
    await processSourceMaps(collector, async (mapUrl) => {
      const res = await fetchWithTimeout(mapUrl, { headers: requestHeaders() }, hardTimeout);
      return { status: res.status, body: res.ok ? await res.text() : '' };
    });
  }
  collector.crawlerMode = 'static';
}

function dedupeCookies(cookies) {
  const seen = new Set();
  const out = [];
  for (const c of cookies) {
    const key = `${c.name}|${c.domain}|${c.path || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(c);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Public entry
// ---------------------------------------------------------------------------

export async function crawl(target, options = {}, ctx = {}) {
  const startUrl = normalizeUrl(target);
  if (!startUrl) throw new Error('Invalid target URL');
  const origin = new URL(startUrl).origin;
  const collector = new Collector(options, ctx);
  const emit = ctx.emit || (() => {});

  emit('log', { level: 'info', message: `Starting recon of ${startUrl}`, t: Date.now() });

  let mode = 'static';
  if (options.useBrowser !== false || options.auth?.mode === 'browser-form') {
    try {
      await crawlBrowser(startUrl, options, ctx, collector, origin);
      mode = 'browser';
    } catch (e) {
      if (ctx.signal?.aborted) throw e;
      const msg = String(e.message || e).split('\n')[0];
      collector.warnings.push(`Browser crawl failed: ${msg}. Falling back to static HTTP crawl.`);
      emit('log', { level: 'warn', message: `Browser crawl failed (${msg}) — falling back to static HTTP crawler`, t: Date.now() });
      collector.scripts = [];
      collector.scriptUrls.clear();
      collector.scriptHashes.clear();
      collector.mapRefs = [];
      collector.mapUrls.clear();
      collector.network = [];
      collector.sourceMaps = [];
      collector.storage = { localStorage: [], sessionStorage: [] };
      collector.cookies = [];
      collector.pages = [];
      collector.mainDocument = null;
      collector.headers = {};
      collector.apiSamples = [];
      collector.forms = [];
      collector.authStatus = emptyAuthStatus();
      collector.authSession = { headers: {}, cookie: '' };
      await crawlStatic(startUrl, options, ctx, collector, origin);
    }
  } else {
    await crawlStatic(startUrl, options, ctx, collector, origin);
  }

  const result = {
    target: startUrl,
    origin,
    targetHost: new URL(startUrl).host,
    crawlerMode: collector.crawlerMode || mode,
    pages: collector.pages,
    scripts: collector.scripts,
    network: collector.network,
    sourceMaps: collector.sourceMaps,
    storage: collector.storage,
    cookies: collector.cookies,
    headers: collector.headers,
    mainDocument: collector.mainDocument,
    warnings: collector.warnings,
    forms: collector.forms,
    apiSamples: collector.apiSamples,
    interactions: collector.interactions,
    authStatus: collector.authStatus,
    authSession: collector.authSession,
  };

  emit('log', {
    level: 'info',
    message: `Recon complete: ${result.pages.length} page(s), ${result.scripts.length} script(s), ${result.network.length} request(s), ${result.sourceMaps.filter((m) => m.exposed).length} exposed source map(s) [${result.crawlerMode}]`,
    t: Date.now(),
  });
  return result;
}

export { extractSourceMapRef, parseLinksFromHtml, extractScriptSrcs };
