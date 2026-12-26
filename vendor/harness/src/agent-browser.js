import { findBrowser } from './crawl.js';
import { parseCookiePairs } from './probe.js';
import { randomUserAgent, randomAcceptLanguage } from './stealth.js';
import { hostMatchesPattern, hostInScope } from './scope.js';

function redactBody(raw) {
  const text = String(raw || '');
  if (!text) return '';
  try {
    const walk = (v, d = 0) => {
      if (d > 5) return v;
      if (Array.isArray(v)) return v.slice(0, 20).map((x) => walk(x, d + 1));
      if (v && typeof v === 'object') {
        const out = {};
        for (const [k, val] of Object.entries(v)) out[k] = /pass(word|wd)?$|secret|token|otp|pin$|cvv|cardNumber|authorization/i.test(k) ? '[redacted]' : walk(val, d + 1);
        return out;
      }
      return v;
    };
    return JSON.stringify(walk(JSON.parse(text))).slice(0, 500);
  } catch {
    return text.replace(/(password|passwd|pwd|token|secret)=([^&\s]+)/gi, '$1=[redacted]').slice(0, 500);
  }
}

function maskTypedText(selector, text) {
  if (/pass(word)?|pwd|secret|token/i.test(String(selector || ''))) return '[masked]';
  const s = String(text ?? '');
  return s.length > 60 ? `${s.slice(0, 57)}…` : s;
}

// Agent-controlled headless browser session (unrestricted in-scope interaction):
//  - same-origin (plus optional scopeInclude hosts) navigation, any path
//  - click any visible element, fill/type into any field, submit forms, evaluate JS
//  - bounded interactive action budget (default 80); every action is logged/audited
//  - all operations are serialized through a queue (safe with parallel agents)
export class AgentBrowserSession {
  constructor({ target, scopeInclude = [], scopeExclude = [], session = {}, accounts = [], headless = true, timeoutMs = 18000, maxActions = 80, signal, onAction } = {}) {
    this.target = target;
    this.origin = new URL(target).origin;
    this.hostname = new URL(target).hostname;
    this.scopeInclude = Array.isArray(scopeInclude) ? scopeInclude : [];
    this.scopeExclude = Array.isArray(scopeExclude) ? scopeExclude : [];
    this.session = session || {};
    this.headless = headless !== false;
    this.timeoutMs = Math.min(Math.max(5000, Number(timeoutMs) || 18000), 45000);
    const ma = Number(maxActions);
    this.maxActions = Number.isFinite(ma) && ma >= 1 ? Math.min(Math.trunc(ma), 400) : 80;
    this.signal = signal;
    this.onAction = onAction || (() => {});
    this.browser = null;
    this.context = null;
    this.page = null;
    this.queue = Promise.resolve();
    this.networkLog = [];
    this.savedStates = new Map();
    this.pending = new Set();
    this.actionsUsed = 0;
    this.actions = [];
    this.started = false;
    this.contexts = new Map();
    this.accountDefs = new Map();
    this.activeAccount = 'default';
    for (const acc of (Array.isArray(accounts) ? accounts : [])) {
      const label = String(acc?.label || acc?.name || '').trim().slice(0, 60);
      if (label) this.accountDefs.set(label, { label, headers: acc.headers || {}, cookies: acc.cookies || acc.cookie || '', role: String(acc.role || '').slice(0, 80) });
    }
    this.netSeq = 0;
  }

  _enqueue(fn) {
    const run = this.queue.then(fn, fn);
    this.queue = run.then(() => undefined, () => undefined);
    return run;
  }

  _record(tool, input, reason, ok, summary) {
    const action = {
      id: `ba_${this.actions.length + 1}`, tool, input: String(input || '').slice(0, 240), reason: String(reason || '').slice(0, 220),
      ok: Boolean(ok), summary: String(summary || '').replace(/\s+/g, ' ').slice(0, 280), at: new Date().toISOString(),
    };
    this.actions.push(action);
    try { this.onAction(action); } catch { }
    return action;
  }

  async _ensure() {
    if (this.started) return;
    const executablePath = findBrowser();
    if (!executablePath) throw new Error('No Chrome/Chromium/Edge executable found for agent browser control.');
    const { chromium } = await import('playwright-core');
    this.browser = await chromium.launch({ headless: this.headless, executablePath, args: ['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors'] });
    this.context = await this.browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block', viewport: { width: 1366, height: 850 }, userAgent: randomUserAgent(), locale: 'en-US', extraHTTPHeaders: { 'accept-language': randomAcceptLanguage() } });
    const headers = this.session.headers || {};
    if (Object.keys(headers).length) await this.context.setExtraHTTPHeaders(headers).catch(() => {});
    if (this.session.cookie) {
      const pairs = parseCookiePairs(this.session.cookie);
      if (pairs.length) await this.context.addCookies(pairs.map(([name, value]) => ({ name, value, domain: this.hostname, path: '/' }))).catch(() => {});
    }
    await this.context.route('**/*', (route) => {
      const type = route.request().resourceType();
      if (type === 'image' || type === 'media' || type === 'font') return route.abort();
      return route.continue();
    });
    this.page = await this.context.newPage();
    this._wirePage(this.page);
    this.contexts.set('default', { name: 'default', context: this.context, page: this.page, identity: this.session });
    this.activeAccount = 'default';
    this.started = true;
  }

  _wirePage(page) {
    page.on('dialog', (d) => d.dismiss().catch(() => {}));
    page.on('response', (response) => {
      const task = (async () => {
        try {
          const req = response.request();
          const rtype = req.resourceType();
          const url = response.url();
          if (!/^https?:/i.test(url)) return;
          if (this.networkLog.length >= 300) return;
          const headersAll = await response.allHeaders().catch(() => ({}));
          const sameOrigin = (() => { try { return new URL(url).origin === this.origin; } catch { return false; } })();
          const ct = headersAll['content-type'] || '';
          let respPreview = '';
          if (sameOrigin && ['xhr', 'fetch', 'document'].includes(rtype) && (/json|text|xml/i.test(ct) || !ct)) {
            try { respPreview = (await response.text()).slice(0, 1800); } catch { }
          }
          let reqBody = '';
          try { reqBody = redactBody(req.postData() || ''); } catch { }
          this.networkLog.push({
            seq: ++this.netSeq, method: req.method(), url, status: response.status(), resourceType: rtype, contentType: ct,
            requestBodyPreview: reqBody, responsePreview: respPreview, sameOrigin, at: new Date().toISOString(),
          });
        } catch { }
      })();
      this.pending.add(task);
      task.finally(() => this.pending.delete(task));
    });
  }

  _accountInfo() {
    const names = new Set(['default', ...this.accountDefs.keys(), ...this.contexts.keys()]);
    return { activeAccount: this.activeAccount, accounts: [...names].map((name) => ({ name, active: name === this.activeAccount, defined: this.accountDefs.has(name) || name === 'default', contextOpen: this.contexts.has(name), role: this.accountDefs.get(name)?.role || (name === 'default' ? 'primary' : '') })) };
  }
  accountList() { return this._accountInfo(); }

  async _createAccountContext(name, identity = {}) {
    const ctx = await this.browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block', viewport: { width: 1366, height: 850 }, userAgent: randomUserAgent(), locale: 'en-US', extraHTTPHeaders: { 'accept-language': randomAcceptLanguage() } });
    const headers = identity.headers && typeof identity.headers === 'object' ? identity.headers : {};
    if (Object.keys(headers).length) await ctx.setExtraHTTPHeaders(headers).catch(() => {});
    const cookieRaw = identity.cookies || identity.cookie || '';
    const pairs = typeof cookieRaw === 'string' && cookieRaw ? parseCookiePairs(cookieRaw) : [];
    if (pairs.length) await ctx.addCookies(pairs.map(([cn, cv]) => ({ name: cn, value: cv, domain: this.hostname, path: '/' }))).catch(() => {});
    await ctx.route('**/*', (route) => {
      const type = route.request().resourceType();
      if (type === 'image' || type === 'media' || type === 'font') return route.abort();
      return route.continue();
    });
    const page = await ctx.newPage();
    this._wirePage(page);
    const entry = { name, context: ctx, page, identity };
    this.contexts.set(name, entry);
    return entry;
  }

  async _switchAccountNow(name = 'default') {
    const label = String(name || 'default').trim() || 'default';
    await this._ensure();
    if (label === 'default') {
      const entry = this.contexts.get('default');
      this.context = entry.context; this.page = entry.page; this.activeAccount = 'default';
      this._record('browser_account', 'default', 'switch identity', true, 'switched to primary/default browser context');
      return this._accountInfo();
    }
    if (!this.contexts.has(label)) {
      if (!this.accountDefs.has(label)) throw new Error(`Unknown account '${label}'. Define it first with browser_account action=define or use default.`);
      await this._createAccountContext(label, this.accountDefs.get(label));
    }
    const entry = this.contexts.get(label);
    this.context = entry.context; this.page = entry.page; this.activeAccount = label;
    this._record('browser_account', label, 'switch identity', true, `switched to isolated browser context '${label}'`);
    return this._accountInfo();
  }

  async useAccount(name = 'default') {
    const label = String(name || 'default').trim() || 'default';
    return this._enqueue(() => this._switchAccountNow(label));
  }

  async defineAccount({ label = '', headers = {}, cookies = '', role = '' } = {}) {
    const name = String(label || '').trim().slice(0, 60);
    if (!name || !/^[A-Za-z0-9_.-]+$/.test(name)) throw new Error('label is required (letters, numbers, _, ., -)');
    const def = { label: name, headers: headers && typeof headers === 'object' ? headers : {}, cookies: String(cookies || ''), role: String(role || '').slice(0, 80) };
    this.accountDefs.set(name, def);
    if (this.started && !this.contexts.has(name)) await this._createAccountContext(name, def);
    return { ...this._accountInfo(), defined: name, note: 'Isolated browser context ready. Optionally call browser_account action=login or use this identity for browser_* / http_request with account.' };
  }

  async accountLogin({ account = 'default', username = '', password = '', loginUrl = '', successUrlIncludes = '' } = {}) {
    const name = String(account || 'default').trim() || 'default';
    const user = String(username || '');
    const pass = String(password || '');
    if (name !== 'default' && !this.accountDefs.has(name)) this.accountDefs.set(name, { label: name, headers: {}, cookies: '', role: 'test-account' });
    return this._enqueue(async () => {
      try {
        await this._ensure();
        if (name !== 'default') await this._switchAccountNow(name);
        const page = this.page;
        const origin = (() => { try { return new URL(this.target).origin; } catch { return ''; } })();
        const candidates = [];
        const add = (u) => { try { const abs = new URL(u, this.target).href; if (/^https?:/i.test(abs) && !candidates.includes(abs)) candidates.push(abs); } catch { } };
        if (loginUrl) add(loginUrl);
        add(this.target);
        if (!loginUrl) {
          await page.goto(this.target, { waitUntil: 'domcontentloaded', timeout: Math.min(this.timeoutMs, 12000) }).catch(() => {});
          const links = await page.evaluate(() => [...document.querySelectorAll('a[href]')].map((a) => ({ href: a.href, text: (a.innerText || a.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim() })).filter((x) => /log.?in|sign.?in|auth|account/i.test(`${x.href} ${x.text}`))).catch(() => []);
          for (const l of links.slice(0, 5)) add(l.href);
        }
        for (const p of ['login', 'signin', 'sign-in', 'auth/login', '/login', '/signin', '/auth/login', '/account/login']) add(new URL(p, this.target).href);
        let found = null;
        for (const url of candidates) {
          try {
            await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(this.timeoutMs, 12000) });
            if (await page.locator('input[type="password"]').count().catch(() => 0) > 0) { found = page.url(); break; }
          } catch { }
        }
        if (!found) throw new Error('No login form with a password field was auto-detected. Navigate manually with browser_open and fill with browser_fill_form.');
        const detected = await page.evaluate(() => {
          const passEl = document.querySelector('input[type="password"]');
          if (!passEl) return { error: 'no password input' };
          const scope = passEl.form || passEl.closest('form') || document;
          const visible = (el) => { const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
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
          const userEl = inputs.filter((el) => el !== passEl && !skip.has(String(el.type || '').toLowerCase()) && visible(el)).sort((a, b) => score(b) - score(a))[0];
          if (!userEl) return { error: 'no username input near password field' };
          passEl.setAttribute('data-webaegis-login-pass', '1');
          userEl.setAttribute('data-webaegis-login-user', '1');
          const buttons = [...scope.querySelectorAll('button, input[type="submit"], input[type="image"]')].filter(visible);
          const btn = buttons.find((el) => /log.?in|sign.?in|continue|submit/i.test(`${el.innerText || ''} ${el.value || ''}`)) || buttons[0];
          if (btn) btn.setAttribute('data-webaegis-login-submit', '1');
          return { ok: true, submit: Boolean(btn) };
        });
        if (detected.error) throw new Error(detected.error);
        await page.locator('[data-webaegis-login-user]').first().fill(user, { timeout: 5000 });
        await page.locator('[data-webaegis-login-pass]').first().fill(pass, { timeout: 5000 });
        if (detected.submit) await page.locator('[data-webaegis-login-submit]').first().click({ timeout: 5000 }).catch(async () => { await page.locator('[data-webaegis-login-pass]').first().press('Enter'); });
        else await page.locator('[data-webaegis-login-pass]').first().press('Enter');
        try { await page.waitForLoadState('networkidle', { timeout: 5000 }); } catch { }
        await page.waitForTimeout(1000);
        const finalUrl = page.url();
        const cookies = await this.context.cookies();
        const passGone = await page.locator('input[type="password"]').count().catch(() => 1) === 0;
        const urlOk = successUrlIncludes ? finalUrl.includes(successUrlIncludes) : finalUrl !== found;
        const ok = Boolean(urlOk || cookies.length > 0 || passGone);
        this._record('browser_account', name, 'auto login', ok, `account ${name} login ${ok ? 'confirmed' : 'not confirmed'} at ${finalUrl}`);
        return { ok, account: name, loginUrl: found, finalUrl, cookieCount: cookies.length, note: ok ? 'Login confirmed in isolated context. Use this account for authenticated requests/browser actions.' : 'Login could not be confirmed; check credentials or login URL.' };
      } catch (e) {
        this._record('browser_account', name, 'auto login', false, e.message);
        throw e;
      }
    });
  }

  async requestSessionForAccount(name = 'default') {
    const label = String(name || 'default').trim() || 'default';
    if (label === 'default') return { headers: { ...(this.session.headers || {}) }, cookie: String(this.session.cookie || '') };
    const def = this.accountDefs.get(label);
    if (!def && !this.contexts.has(label)) throw new Error(`Unknown account '${label}'. Define it with browser_account action=define first.`);
    let cookie = String(def?.cookies || '');
    if (this.contexts.has(label)) {
      try {
        const cookies = await this.contexts.get(label).context.cookies();
        if (cookies.length) cookie = cookies.map((c) => `${c.name}=${c.value}`).join('; ');
      } catch { }
    }
    return { headers: { ...(def?.headers || {}) }, cookie };
  }

  _originAllowed(u) {
    if (!u) return false;
    if (hostInScope(this.scopeExclude, u.hostname)) return false;
    if (u.origin === this.origin) return true;
    return this.scopeInclude.some((p) => hostMatchesPattern(p, u.hostname));
  }

  _validateUrl(rawUrl) {
    let u;
    try { u = new URL(rawUrl, this.origin); } catch { throw new Error('Invalid URL'); }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http/https URLs are allowed.');
    if (!this._originAllowed(u)) throw new Error('Agent browser control can only reach in-scope hosts (same-origin or scopeInclude).');
    u.hash = '';
    return u.href;
  }

  async _snapshotData() {
    await this._ensure();
    if ((await this.pending.size) > 0) await Promise.allSettled([...this.pending]);
    const data = await this.page.evaluate(() => {
      document.querySelectorAll('[data-webaegis-ref]').forEach((el) => el.removeAttribute('data-webaegis-ref'));
      const clickable = [];
      let idx = 0;
      const els = [...document.querySelectorAll('a[href], button, input, select, textarea, [role="tab"], [role="button"], [role="link"], [role="menuitem"], [aria-expanded], [data-toggle], [data-bs-toggle], [aria-controls], summary, [onclick]')];
      for (const el of els) {
        const tag = el.tagName;
        const isField = tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA';
        const type = isField ? String(el.getAttribute('type') || tag).toLowerCase() : '';
        if (type === 'hidden') continue;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 && rect.height === 0) continue;
        let text;
        if (isField) {
          const label = el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('name') || el.id || '';
          if (type === 'submit' || type === 'button' || type === 'reset') text = (el.value || label || type).replace(/\s+/g, ' ').trim().slice(0, 80);
          else if (type === 'password') text = `[password] ${label}`.trim().slice(0, 80);
          else text = `[${type || tag.toLowerCase()}] ${label}`.trim().slice(0, 80);
        } else {
          text = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim().slice(0, 80);
        }
        const ref = 'jsr' + (++idx);
        el.setAttribute('data-webaegis-ref', ref);
        clickable.push({
          ref, tag, type, text: text || '(no text)', href: tag === 'A' ? el.href : '', role: el.getAttribute('role') || '',
          ariaExpanded: el.getAttribute('aria-expanded') || '', disabled: Boolean(el.disabled),
        });
        if (clickable.length >= 60) break;
      }
      const links = [];
      document.querySelectorAll('a[href]').forEach((a) => {
        try {
          if (a.href.startsWith(location.origin) && links.length < 40) links.push({ text: (a.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 60), href: a.href });
        } catch { }
      });
      const forms = [];
      document.querySelectorAll('form').forEach((f) => {
        const fields = [];
        f.querySelectorAll('input, select, textarea').forEach((el) => fields.push(`${el.name || el.id || '(unnamed)'}:${(el.getAttribute('type') || el.tagName).toLowerCase()}`));
        forms.push({ action: f.action || '', method: (f.method || 'get').toUpperCase(), hasPassword: fields.some((x) => x.endsWith(':password')), fields: fields.slice(0, 20) });
      });
      const text = (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').trim().slice(0, 2400);
      const storageKeys = [];
      for (const area of ['localStorage', 'sessionStorage']) {
        try { for (let i = 0; i < window[area].length; i++) storageKeys.push(`${area}.${window[area].key(i)}`); } catch { }
      }
      return { url: location.href, title: document.title || '', text, links, forms, clickable, storageKeys: storageKeys.slice(0, 25) };
    });
    return data;
  }

  _formatSnapshot(snap, newNetwork = []) {
    const out = [];
    out.push(`URL: ${snap.url}`);
    out.push(`TITLE: ${snap.title || '(none)'}`);
    out.push(`TEXT: ${snap.text || '(empty)'}`);
    if (snap.clickable.length) {
      out.push('\nINTERACTIVE ELEMENTS (browser_click with ref, or browser_type for fields):');
      for (const c of snap.clickable.slice(0, 45)) out.push(`- ${c.ref} | <${c.tag.toLowerCase()}> ${c.text}${c.role ? ` [role=${c.role}]` : ''}${c.ariaExpanded ? ` [aria-expanded=${c.ariaExpanded}]` : ''}${c.disabled ? ' [disabled]' : ''}${c.href ? ` -> ${c.href}` : ''}`);
    }
    if (snap.forms.length) {
      out.push('\nFORMS:');
      for (const f of snap.forms.slice(0, 10)) out.push(`- ${f.method} ${f.action}${f.hasPassword ? ' (password)' : ''} fields: ${f.fields.join(', ')}`);
    }
    if (snap.links.length) out.push(`\nLINKS (${snap.links.length}): ` + snap.links.slice(0, 24).map((l) => `${l.text || 'link'} -> ${l.href}`).join(' | '));
    if (snap.storageKeys.length) out.push(`\nSTORAGE KEYS: ${snap.storageKeys.join(', ')}`);
    if (newNetwork.length) {
      out.push(`\nNEW NETWORK CALLS (${newNetwork.length}):`);
      for (const n of newNetwork.slice(0, 25)) out.push(`- ${n.method} ${n.url} -> ${n.status} ${String(n.contentType || '').split(';')[0]}${n.requestBodyPreview ? ` | req: ${n.requestBodyPreview.slice(0, 160)}` : ''}${n.responsePreview ? ` | resp: ${n.responsePreview.replace(/\s+/g, ' ').slice(0, 200)}` : ''}`);
    }
    return out.join('\n');
  }

  _lastSeq() { return this.networkLog.length ? this.networkLog[this.networkLog.length - 1].seq : 0; }
  _newNetworkSince(seq) { return this.networkLog.filter((n) => n.seq > seq && n.sameOrigin); }

  _checkBudget() {
    if (this.actionsUsed >= this.maxActions) throw new Error(`Agent browser action budget exhausted (${this.maxActions} actions per scan).`);
  }

  extendActions(n) {
    this.maxActions = Math.min(this.maxActions + Math.max(0, Math.trunc(Number(n) || 0)), 1200);
    return Math.max(0, this.maxActions - this.actionsUsed);
  }

  open(rawUrl, reason = '') {
    return this._enqueue(async () => {
      try {
        if (this.signal?.aborted) throw new Error('Scan cancelled');
        const url = this._validateUrl(rawUrl);
        this._checkBudget();
        this.actionsUsed++;
        await this._ensure();
        const seqBefore = this._lastSeq();
        let navNote = '';
        let statusCode = 0;
        try {
          const resp = await this.page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(this.timeoutMs, 15000) });
          statusCode = resp ? resp.status() : 0;
          await this.page.waitForLoadState('networkidle', { timeout: 1800 }).catch(() => {});
        } catch (e) { navNote = ` Navigation note: ${String(e.message || e).split('\n')[0].slice(0, 120)}`; }
        await this.page.waitForTimeout(350);
        await Promise.allSettled([...this.pending]);
        const snap = await this._snapshotData();
        const fresh = this._newNetworkSince(seqBefore);
        const summary = `opened ${new URL(snap.url).pathname} (HTTP ${statusCode || '?'}) — "${snap.title}"${fresh.length ? ` (+${fresh.length} network)` : ''}${navNote}`;
        this._record('browser_open', url, reason, statusCode ? statusCode < 400 : true, summary);
        return `STATUS: ${statusCode}\n${this._formatSnapshot(snap, fresh)}${navNote}`;
      } catch (e) {
        this._record('browser_open', rawUrl, reason, false, e.message);
        throw e;
      }
    });
  }

  snapshot() {
    return this._enqueue(async () => {
      try {
        if (!this.started) throw new Error('No page is open yet — call browser_open first.');
        const snap = await this._snapshotData();
        this._record('browser_snapshot', snap.url, 'inspect current page', true, `snapshot of ${new URL(snap.url).pathname} (${snap.clickable.length} interactive, ${snap.forms.length} forms)`);
        return this._formatSnapshot(snap);
      } catch (e) {
        this._record('browser_snapshot', '', 'inspect current page', false, e.message);
        throw e;
      }
    });
  }

  click({ selector = '', ref = '', reason = '' } = {}) {
    return this._enqueue(async () => {
      const targetDesc = ref || selector;
      try {
        if (this.signal?.aborted) throw new Error('Scan cancelled');
        if (!this.started) throw new Error('No page is open yet — call browser_open first.');
        const sel = ref ? `[data-webaegis-ref="${String(ref).replace(/[^a-zA-Z0-9_-]/g, '')}"]` : String(selector);
        if (!sel || sel.length > 300) throw new Error('Provide a ref from browser_snapshot (or a short CSS selector).');
        this._checkBudget();
        const info = await this.page.evaluate((s) => {
          const el = document.querySelector(s);
          if (!el) return { error: 'Element not found' };
          const tag = el.tagName;
          const text = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim().slice(0, 140);
          const rect = el.getBoundingClientRect();
          return { tag, text, href: el.href || '', disabled: Boolean(el.disabled), visible: rect.width > 0 || rect.height > 0 };
        }, sel);
        if (info.error) throw new Error(info.error);
        if (info.disabled || !info.visible) throw new Error('Element is hidden or disabled.');
        if (info.tag === 'A') {
          let u;
          try { u = new URL(info.href); } catch { throw new Error('Link has no valid URL.'); }
          if (!this._originAllowed(u)) throw new Error('Refusing to click a link outside the in-scope hosts.');
        }
        this.actionsUsed++;
        const seqBefore = this._lastSeq();
        const urlBefore = this.page.url();
        let clickNote = '';
        try {
          await this.page.locator(sel).first().click({ timeout: 6000 });
        } catch (e) { clickNote = ` Click note: ${String(e.message || e).split('\n')[0].slice(0, 140)}`; }
        await this.page.waitForTimeout(600);
        await this.page.waitForLoadState('networkidle', { timeout: 1800 }).catch(() => {});
        await this.page.waitForTimeout(250);
        await Promise.allSettled([...this.pending]);
        const snap = await this._snapshotData();
        const fresh = this._newNetworkSince(seqBefore);
        const urlChanged = snap.url !== urlBefore;
        const summary = `clicked <${String(info.tag).toLowerCase()}> "${info.text}" (${ref || selector}) — ${urlChanged ? `navigated to ${new URL(snap.url).pathname}` : 'URL unchanged'}${fresh.length ? `, +${fresh.length} network` : ''}`;
        this._record('browser_click', targetDesc, reason, true, summary);
        return `Clicked <${String(info.tag).toLowerCase()}> "${info.text}" ${ref ? `(ref ${ref})` : `(${selector})`}.${clickNote}\n\n${this._formatSnapshot(snap, fresh)}`;
      } catch (e) {
        this._record('browser_click', targetDesc, reason, false, e.message);
        throw e;
      }
    });
  }

  type({ selector = '', ref = '', text = '', clear = true, pressEnter = false, reason = '' } = {}) {
    return this._enqueue(async () => {
      const targetDesc = ref || selector;
      try {
        if (this.signal?.aborted) throw new Error('Scan cancelled');
        if (!this.started) throw new Error('No page is open yet — call browser_open first.');
        const sel = ref ? `[data-webaegis-ref="${String(ref).replace(/[^a-zA-Z0-9_-]/g, '')}"]` : String(selector);
        if (!sel || sel.length > 300) throw new Error('Provide a ref from browser_snapshot (or a short CSS selector).');
        this._checkBudget();
        const val = String(text ?? '').slice(0, 4000);
        const info = await this.page.evaluate((s) => {
          const el = document.querySelector(s);
          if (!el) return { error: 'Element not found' };
          const rect = el.getBoundingClientRect();
          return { tag: el.tagName, type: String(el.getAttribute('type') || '').toLowerCase(), disabled: Boolean(el.disabled || el.readOnly), visible: rect.width > 0 || rect.height > 0 };
        }, sel);
        if (info.error) throw new Error(info.error);
        if (info.disabled) throw new Error('Element is disabled or read-only.');
        if (!info.visible) throw new Error('Element is hidden.');
        this.actionsUsed++;
        const seqBefore = this._lastSeq();
        const urlBefore = this.page.url();
        let typeNote = '';
        try {
          const loc = this.page.locator(sel).first();
          if (clear !== false && info.tag !== 'SELECT') {
            await loc.fill(val, { timeout: 5000 });
          } else {
            await loc.click({ timeout: 5000 });
            if (val) await this.page.keyboard.type(val);
          }
          if (pressEnter) await this.page.keyboard.press('Enter');
          else if (info.tag === 'SELECT') await loc.selectOption(val).catch(() => {});
        } catch (e) { typeNote = ` Type note: ${String(e.message || e).split('\n')[0].slice(0, 140)}`; }
        await this.page.waitForTimeout(450);
        await this.page.waitForLoadState('networkidle', { timeout: 1800 }).catch(() => {});
        await this.page.waitForTimeout(200);
        await Promise.allSettled([...this.pending]);
        const snap = await this._snapshotData();
        const fresh = this._newNetworkSince(seqBefore);
        const urlChanged = snap.url !== urlBefore;
        const shown = maskTypedText(sel, val);
        const summary = `typed into ${ref || selector} ("${shown}")${pressEnter ? ' + Enter' : ''} — ${urlChanged ? `navigated to ${new URL(snap.url).pathname}` : 'URL unchanged'}${fresh.length ? `, +${fresh.length} network` : ''}`;
        this._record('browser_type', `${targetDesc}=${shown}`, reason, true, summary);
        return `Typed into ${ref ? `ref ${ref}` : selector}.${typeNote}\n\n${this._formatSnapshot(snap, fresh)}`;
      } catch (e) {
        this._record('browser_type', targetDesc, reason, false, e.message);
        throw e;
      }
    });
  }

  fillForm({ fields = [], submitSelector = '', submitRef = '', pressEnter = false, reason = '' } = {}) {
    return this._enqueue(async () => {
      const desc = `${Array.isArray(fields) ? fields.length : 0} field(s)`;
      try {
        if (this.signal?.aborted) throw new Error('Scan cancelled');
        if (!this.started) throw new Error('No page is open yet — call browser_open first.');
        this._checkBudget();
        const list = Array.isArray(fields) ? fields.slice(0, 20) : [];
        if (!list.length) throw new Error('fields array is required');
        this.actionsUsed++;
        const seqBefore = this._lastSeq();
        const urlBefore = this.page.url();
        let note = '';
        let filled = 0;
        for (const f of list) {
          const sel = f.ref ? `[data-jspectre-ref="${String(f.ref).replace(/[^a-zA-Z0-9_-]/g, '')}"]` : String(f.selector || '');
          if (!sel) continue;
          const check = await this.page.evaluate((s) => {
            const el = document.querySelector(s);
            if (!el) return 'missing';
            return ['INPUT', 'TEXTAREA', 'SELECT'].includes(String(el.tagName)) ? 'ok' : 'notfield';
          }, sel).catch(() => 'error');
          if (check !== 'ok') { note += ` field ${f.ref || f.selector} ${check};`; continue; }
          const val = String(f.text ?? '');
          try {
            const loc = this.page.locator(sel).first();
            if (String(f.select || '') === 'select') await loc.selectOption(val).catch(() => loc.fill(val, { timeout: 4000 }));
            else if (f.clear === false) { await loc.click({ timeout: 4000 }); await loc.pressSequentially(val, { timeout: 4000 }); }
            else await loc.fill(val, { timeout: 4000 });
            filled++;
          } catch { note += ` field ${f.ref || f.selector} error;`; }
        }
        let submitted = false;
        const subSel = submitRef ? `[data-jspectre-ref="${String(submitRef).replace(/[^a-zA-Z0-9_-]/g, '')}"]` : String(submitSelector || '');
        try {
          if (subSel) { await this.page.locator(subSel).first().click({ timeout: 5000 }); submitted = true; }
          else if (pressEnter) { await this.page.keyboard.press('Enter'); submitted = true; }
        } catch (e) { note += ` submit error: ${String(e.message || e).split('\n')[0].slice(0, 100)};`; }
        await this.page.waitForTimeout(600);
        await this.page.waitForLoadState('networkidle', { timeout: 2000 }).catch(() => {});
        await this.page.waitForTimeout(250);
        await Promise.allSettled([...this.pending]);
        const snap = await this._snapshotData();
        const fresh = this._newNetworkSince(seqBefore);
        const urlChanged = snap.url !== urlBefore;
        const summary = `filled ${filled}/${list.length} field(s)${submitted ? (subSel ? ' + clicked submit' : ' + Enter') : ''} — ${urlChanged ? `navigated to ${new URL(snap.url).pathname}` : 'URL unchanged'}${fresh.length ? `, +${fresh.length} network` : ''}`;
        this._record('browser_fill_form', desc, reason, true, summary);
        return `Filled ${filled}/${list.length} field(s)${submitted ? ' and submitted' : ''}.${note ? ` ${note.trim()}` : ''}\n\n${this._formatSnapshot(snap, fresh)}`;
      } catch (e) {
        this._record('browser_fill_form', desc, reason, false, e.message);
        throw e;
      }
    });
  }

  eval({ expression = '', reason = '' } = {}) {
    return this._enqueue(async () => {
      try {
        if (this.signal?.aborted) throw new Error('Scan cancelled');
        if (!this.started) throw new Error('No page is open yet — call browser_open first.');
        const expr = String(expression ?? '').trim();
        if (!expr) throw new Error('expression is required');
        if (expr.length > 20000) throw new Error('expression is too long (max 20000 chars)');
        this._checkBudget();
        this.actionsUsed++;
        const seqBefore = this._lastSeq();
        let result;
        let evalError = '';
        try {
          result = await this.page.evaluate(expr);
        } catch (e) { evalError = String(e.message || e).split('\n')[0].slice(0, 300); }
        await this.page.waitForTimeout(250);
        await Promise.allSettled([...this.pending]);
        const fresh = this._newNetworkSince(seqBefore);
        let rendered;
        if (evalError) rendered = `ERROR: ${evalError}`;
        else {
          try { rendered = typeof result === 'string' ? result : JSON.stringify(result); } catch { rendered = String(result); }
          if (rendered === undefined) rendered = 'undefined';
          rendered = String(rendered).slice(0, 10000);
        }
        const urlNow = this.page.url();
        const summary = `evaluated JS (${expr.length} chars) — ${evalError ? `error: ${evalError.slice(0, 120)}` : `${rendered.length} chars result`}${fresh.length ? `, +${fresh.length} network` : ''}`;
        this._record('browser_eval', expr.slice(0, 160), reason, !evalError, summary);
        const out = [`URL: ${urlNow}`, `RESULT${evalError ? ' (error)' : ''}:`, rendered];
        if (fresh.length) out.push(`\nNEW NETWORK CALLS (${fresh.length}):\n${fresh.slice(0, 15).map((n) => `- ${n.method} ${n.url} -> ${n.status}${n.responsePreview ? ` | resp: ${n.responsePreview.replace(/\s+/g, ' ').slice(0, 180)}` : ''}`).join('\n')}`);
        return out.join('\n');
      } catch (e) {
        this._record('browser_eval', String(expression || '').slice(0, 120), reason, false, e.message);
        throw e;
      }
    });
  }

  screenshot({ fullPage = true, selector = '', reason = '' } = {}) {
    return this._enqueue(async () => {
      try {
        if (this.signal?.aborted) throw new Error('Scan cancelled');
        if (!this.started) throw new Error('No page is open yet - call browser_open first.');
        this._checkBudget();
        this.actionsUsed++;
        await Promise.allSettled([...this.pending]);
        let buffer;
        const sel = String(selector || '').trim().slice(0, 300);
        if (sel) buffer = await this.page.locator(sel).first().screenshot({ type: 'png', timeout: 8000 });
        else buffer = await this.page.screenshot({ type: 'png', fullPage: fullPage !== false, timeout: 12000 });
        const url = this.page.url();
        const title = await this.page.title().catch(() => '');
        const summary = `captured ${fullPage !== false && !sel ? 'full-page' : (sel || 'viewport')} screenshot of ${(() => { try { return new URL(url).pathname; } catch { return url; } })()} (${buffer.length} bytes)`;
        this._record('browser_screenshot', sel || (fullPage !== false ? 'full page' : 'viewport'), reason, true, summary);
        return { buffer, bytes: buffer.length, url, title: String(title || '').slice(0, 200), fullPage: fullPage !== false, selector: sel };
      } catch (e) {
        this._record('browser_screenshot', String(selector || '').slice(0, 120), reason, false, e.message);
        throw e;
      }
    });
  }

  network({ limit = 25 } = {}) {
    return this._enqueue(async () => {
      try {
        if (!this.started) throw new Error('No page is open yet — call browser_open first.');
        await Promise.allSettled([...this.pending]);
        const lim = Math.min(Math.max(1, Number(limit) || 25), 100);
        const list = this.networkLog.filter((n) => n.sameOrigin).slice(-lim);
        const body = list.map((n) => `${n.method} ${n.url} -> ${n.status} ${String(n.contentType || '').split(';')[0]} [${n.resourceType}]${n.requestBodyPreview ? `\n  req: ${n.requestBodyPreview.slice(0, 200)}` : ''}${n.responsePreview ? `\n  resp(${n.responsePreview.length}B): ${n.responsePreview.replace(/\s+/g, ' ').slice(0, 420)}` : ''}`).join('\n');
        this._record('browser_network', `${lim} recent`, 'inspect network traffic', true, `${list.length} same-origin request(s) shown`);
        return `Recent same-origin network requests (${list.length} of ${this.networkLog.length}):\n${body || 'none captured yet'}`;
      } catch (e) {
        this._record('browser_network', '', 'inspect network traffic', false, e.message);
        throw e;
      }
    });
  }

  listStates() {
    return [...this.savedStates.keys()].map((name) => ({ name, savedAt: this.savedStates.get(name)?.savedAt || '' }));
  }

  async saveState(name = 'default') {
    return this._enqueue(async () => {
      try {
        await this._ensure();
        const label = String(name || 'default').trim().slice(0, 60) || 'default';
        const state = await this.context.storageState();
        this.savedStates.set(label, { name: label, savedAt: new Date().toISOString(), state });
        this._record('browser_session', `save:${label}`, 'save browser session state', true, `saved session state '${label}' (${state.cookies?.length || 0} cookie(s), ${state.origins?.length || 0} origin(s))`);
        return { ok: true, name: label, cookies: state.cookies?.length || 0, origins: state.origins?.length || 0, savedAt: this.savedStates.get(label).savedAt };
      } catch (e) { this._record('browser_session', `save:${name}`, 'save browser session state', false, e.message); throw e; }
    });
  }

  async restoreState(name = 'default') {
    return this._enqueue(async () => {
      try {
        await this._ensure();
        const label = String(name || 'default').trim().slice(0, 60) || 'default';
        const rec = this.savedStates.get(label);
        if (!rec?.state) throw new Error(`No saved browser session state named '${label}'.`);
        const state = rec.state;
        await this.context.addCookies(state.cookies || []).catch(() => {});
        for (const origin of state.origins || []) {
          try {
            await this.page.goto(origin.origin, { waitUntil: 'domcontentloaded', timeout: Math.min(this.timeoutMs, 10000) }).catch(() => {});
            await this.page.evaluate((items) => {
              for (const it of items || []) { try { window.localStorage.setItem(it.name, it.value); } catch { } }
            }, origin.localStorage || []).catch(() => {});
          } catch { }
        }
        this._record('browser_session', `restore:${label}`, 'restore browser session state', true, `restored session state '${label}' (${state.cookies?.length || 0} cookie(s), ${state.origins?.length || 0} origin(s))`);
        return { ok: true, name: label, cookies: state.cookies?.length || 0, origins: state.origins?.length || 0, savedAt: rec.savedAt };
      } catch (e) { this._record('browser_session', `restore:${name}`, 'restore browser session state', false, e.message); throw e; }
    });
  }

  async exportHar(limit = 100) {
    return this._enqueue(async () => {
      const max = Math.min(Math.max(1, Number(limit) || 100), 400);
      const entries = this.networkLog.slice(-max).map((n) => ({
        startedDateTime: n.at,
        time: 0,
        request: { method: n.method, url: n.url, headers: [], bodySize: 0, postData: n.requestBodyPreview ? { mimeType: n.contentType || '', text: n.requestBodyPreview } : undefined },
        response: { status: n.status, headers: [], content: { size: 0, mimeType: n.contentType || '', text: n.responsePreview || '' }, redirectURL: '' },
        cache: {}, timings: { send: 0, wait: 0, receive: 0 },
      }));
      this._record('browser_session', 'har', 'export network HAR', true, `exported ${entries.length} network exchange(s)`);
      return { log: { version: '1.2', creator: { name: 'WebAegis', version: '1.4.0' }, entries } };
    });
  }

  async close() {
    try { await this.queue; } catch { }
    try { if (this.browser) await this.browser.close(); } catch { }
    this.browser = null; this.context = null; this.page = null; this.started = false; this.contexts.clear();
  }
}
