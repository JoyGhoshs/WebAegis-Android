import crypto from 'node:crypto';

function randomId(len = 24) {
  const alphabet = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const DEMO_JWT = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'user_1042', role: 'admin', iss: 'acme-demo', exp: 1999999999 })}.ZGVtb3NpZ25hdHVyZQ`;

// Demo credentials below are random, fake values created only for this local test target.
const FAKE = {
  awsKey: 'AKIA' + randomId(16).replace(/[^A-Z0-9]/g, 'X').toUpperCase().slice(0, 16),
  awsSecret: randomId(40).replace(/[^A-Za-z0-9]/g, 'a').slice(0, 40),
  stripe: 'sk_live_' + randomId(32),
  github: 'ghp_' + randomId(36),
  sendgrid: `SG.${randomId(22)}.${randomId(43)}`,
  analytics: 'ana_live_' + randomId(28),
  googleApi: 'AIza' + randomId(35),
};

const APP_JS = `/* Acme Customer Portal bundle — intentionally vulnerable WebAegis demo target */
(function () {
  'use strict';

  const CONFIG = {
    apiBase: '/demo/api/v1',
    graphqlUrl: '/demo/api/graphql',
    wsUrl: 'wss://ws.demo.local/socket',
    storageBucket: 'https://acme-internal.s3.amazonaws.com/uploads/',
    firebaseUrl: 'https://acme-demo.firebaseio.com',
    awsAccessKeyId: '${FAKE.awsKey}',
    awsSecretAccessKey: '${FAKE.awsSecret}',
    stripeSecretKey: '${FAKE.stripe}',
    githubToken: '${FAKE.github}',
    sendgridKey: '${FAKE.sendgrid}',
    firebaseConfig: {
      apiKey: '${FAKE.googleApi}',
      databaseURL: 'https://acme-demo.firebaseio.com',
      projectId: 'acme-demo'
    }
  };

  const DEMO_JWT = '${DEMO_JWT}';

  window.__DEMO_CONFIG__ = CONFIG;

  function deepMerge(target, source) {
    for (const key in source) {
      if (source[key] && typeof source[key] === 'object') {
        target[key] = deepMerge(target[key] || {}, source[key]);
      } else {
        target[key] = source[key];
      }
    }
    return target;
  }

  function boot() {
    const params = new URLSearchParams(location.search);

    // 1) Reflected DOM XSS via search parameter
    const q = params.get('q');
    const results = document.getElementById('results');
    if (q && results) results.innerHTML = '<p>' + q + '</p>';

    // 2) Hash-based DOM XSS through a tainted variable
    const tab = decodeURIComponent(location.hash.slice(1));
    const tabEl = document.getElementById('tab');
    if (tab && tabEl) tabEl.innerHTML = tab;

    // 3) Prototype-pollution-prone prefs hydration
    try {
      const prefs = JSON.parse(decodeURIComponent(location.hash.slice(1)) || '{}');
      window.__DEMO_PREFS__ = deepMerge(window.__DEMO_PREFS__ || {}, prefs);
    } catch (err) { /* ignore invalid hash */ }

    // 4) Open redirect
    const redirect = params.get('redirect');
    if (redirect) window.location.href = redirect;

    // 5) eval of a URL-controlled expression
    const code = params.get('code');
    if (code) { try { eval(code); } catch (err) { } }

    // 6) postMessage listener without origin validation
    window.addEventListener('message', function (event) {
      const inbox = document.getElementById('inbox');
      if (inbox && typeof event.data === 'string') {
        inbox.innerHTML = event.data;
      }
    });

    // 7) Auth token persisted in readable browser storage
    try { localStorage.setItem('auth_token', DEMO_JWT); } catch (err) { }

    // 8) API surface referenced by the SPA
    fetch('/demo/api/profile').then(function (r) { return r.json(); }).then(function (profile) {
      const el = document.getElementById('who');
      if (el) el.textContent = profile.name + ' (' + profile.role + ')';
    }).catch(function () {});

    const links = {
      users: CONFIG.apiBase + '/users',
      adminExport: CONFIG.apiBase + '/admin/export',
      invoice: CONFIG.apiBase + '/invoices/' + (params.get('invoice') || '1042'),
      graphql: CONFIG.graphqlUrl,
      ws: CONFIG.wsUrl,
      bucket: CONFIG.storageBucket,
      firebase: CONFIG.firebaseUrl
    };
    window.__DEMO_ENDPOINTS__ = links;

    // Introspection query kept for the developer console
    const introspection = '{ __schema { queryType { name } mutationType { name } types { name fields { name } } } }';
    window.__demoGraphqlIntrospection = introspection;
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
//# sourceMappingURL=app.js.map
`;

const SOURCE_APP = `/* Acme Customer Portal — original source (leaked through the public source map) */
const ANALYTICS_TOKEN = '${FAKE.analytics}';

export function boot(config) {
  const params = new URLSearchParams(location.search);
  const q = params.get('q');
  document.getElementById('results').innerHTML = q;
  window.addEventListener('message', function (event) {
    document.getElementById('inbox').innerHTML = event.data; // no origin check
  });
}
`;

const SOURCE_MAP = JSON.stringify({
  version: 3,
  file: 'app.js',
  sources: ['src/app.js', 'src/config.js'],
  sourcesContent: [SOURCE_APP, `export const config = {\n  apiBase: '/demo/api/v1',\n  awsAccessKeyId: '${FAKE.awsKey}'\n};\n`],
  names: [],
  mappings: '',
});

const STYLE_CSS = `
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0}
header{display:flex;gap:16px;align-items:center;padding:16px 24px;border-bottom:1px solid #1e293b;background:#0f172a}
header strong{color:#7dd3fc}header a{color:#cbd5e1;text-decoration:none;font-size:14px}header a:hover{color:#fff}
main{max-width:760px;margin:40px auto;padding:0 24px}
.card{background:#111c33;border:1px solid #1e293b;border-radius:14px;padding:20px;margin:16px 0}
h1{margin:0 0 8px;font-size:26px}p{line-height:1.6;color:#94a3b8}code{background:#0b1120;padding:2px 6px;border-radius:6px;color:#7dd3fc}
button{background:#2563eb;border:0;color:white;padding:10px 16px;border-radius:10px;cursor:pointer}
body{background:radial-gradient(600px 300px at 20% 0%,#1d4ed833,transparent),#0b1120}
`;

function pageShell(title, body, scripts = '') {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <link rel="stylesheet" href="/demo/style.css">
</head>
<body>
  <header>
    <strong>ACME Portal</strong>
    <a href="/demo/">Home</a>
    <a href="/demo/profile">Profile</a>
    <a href="/demo/admin">Admin</a>
    <a href="/demo/login">Sign in</a>
    <a href="/demo/account">Account</a>
  </header>
  <main>
    ${body}
  </main>
  ${scripts}
</body>
</html>`;
}

const HOME_HTML = pageShell(
  'Acme Customer Portal',
  `<h1>Welcome back</h1>
  <p>Signed in as <span id="who">guest</span>.</p>
  <div id="banner" class="card"></div>
  <div id="results" class="card"></div>
  <div id="tab" class="card"></div>
  <div id="inbox" class="card"></div>
  <div class="card">
    <p>Try the demo routes: <code>?q=hello</code>, <code>?banner=hello</code>, <code>#section</code>.</p>
    <a id="next" href="/demo/profile">Continue to profile</a>
  </div>
  <div class="card">
    <button id="insights-tab" role="tab" aria-expanded="false" aria-controls="insights-panel" type="button">Show insights</button>
    <div id="insights-panel" hidden><p>Loading…</p></div>
  </div>`,
  `<script src="/demo/app.js"></script>
  <script>
    (function () {
      var p = new URLSearchParams(location.search);
      var banner = p.get('banner');
      if (banner) document.getElementById('banner').innerHTML = '<strong>' + banner + '</strong>';
    })();
    (function () {
      var tab = document.getElementById('insights-tab');
      var panel = document.getElementById('insights-panel');
      if (!tab || !panel) return;
      tab.addEventListener('click', function () {
        var open = tab.getAttribute('aria-expanded') === 'true';
        tab.setAttribute('aria-expanded', open ? 'false' : 'true');
        panel.hidden = open;
        if (!open && !window.__jspDeepLoaded) {
          window.__jspDeepLoaded = true;
          var s = document.createElement('script');
          s.src = '/demo/deep.js';
          document.body.appendChild(s);
          fetch('/demo/api/insights')
            .then(function (r) { return r.json(); })
            .then(function (d) {
              panel.innerHTML = '';
              (d.insights || []).forEach(function (it) {
                var el = document.createElement('p');
                el.textContent = it.label + ': ' + it.value;
                panel.appendChild(el);
              });
            })
            .catch(function () {});
        }
      });
    })();
  </script>`,
);

const PROFILE_HTML = pageShell(
  'Profile — Acme Portal',
  `<h1>Your profile</h1>
  <div class="card"><p>Name: <strong>Ada Lovelace</strong></p><p>Email: ada@acme-demo.local</p><p>Role: admin</p></div>
  <div class="card"><p>Invoice export: <code>/demo/api/v1/invoices/1042</code></p></div>`,
  `<script src="/demo/app.js"></script>`,
);

const ADMIN_HTML = pageShell(
  'Admin — Acme Portal',
  `<h1>Admin console</h1>
  <div class="card"><p>Internal export console. Legacy jQuery bundle retained for compatibility.</p>
  <p>Referenced API: <code>/demo/api/v1/admin/export</code></p></div>`,
  `<script src="/demo/legacy.js"></script>`,
);

const DEEP_JS = `/* Acme insights panel (lazy-loaded after opening the insights tab) */
(function () {
  'use strict';
  var INTERNAL_ENDPOINT = '/demo/api/internal/insights';
  window.__INSIGHTS_INTERNAL__ = INTERNAL_ENDPOINT + '?range=30d';
  var routeConfig = { path: '/demo/reports/overview', title: 'Reports overview' };
  window.__INSIGHTS_ROUTE__ = routeConfig;
})();
`;

const LEGACY_JS = `/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */
(function () {
  'use strict';
  // Minimal stand-in for the legacy demo bundle.
  window.jQuery = window.$ = function (selector) {
    var nodes = typeof selector === 'string' ? document.querySelectorAll(selector) : [];
    return {
      length: nodes.length,
      html: function (value) { if (typeof value === 'string') nodes.forEach(function (n) { n.innerHTML = value; }); return this; },
      attr: function (name, value) { if (value !== undefined) nodes.forEach(function (n) { n.setAttribute(name, value); }); return this; }
    };
  };
})();
`;

const LOGIN_HTML = pageShell(
  'Sign in — Acme Portal',
  `<h1>Sign in</h1>
  <div class="card">
    <form id="login-form" method="post" action="/demo/api/login" style="display:flex;flex-direction:column;gap:12px;max-width:340px">
      <label>Username or email <input id="username" name="username" type="text" autocomplete="username" placeholder="analyst or ada@acme-demo.local" value=""></label>
      <label>Password <input id="password" name="password" type="password" autocomplete="current-password" placeholder="••••••••"></label>
      <button id="login-submit" type="submit">Sign in</button>
      <div id="login-msg" style="color:#fda4af;font-size:13px"></div>
    </form>
  </div>
  <div class="card"><p style="font-size:12px;color:#64748b">Demo account: <code>analyst</code> / <code>analyst123</code></p></div>`,
  `<script>
    (function () {
      var form = document.getElementById('login-form');
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var body = { username: document.getElementById('username').value, password: document.getElementById('password').value };
        fetch('/demo/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
          .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
          .then(function (res) {
            if (res.ok) {
              try { localStorage.setItem('demo_token', res.j.token); } catch (e) {}
              location.href = '/demo/account';
            } else {
              document.getElementById('login-msg').textContent = 'Invalid credentials';
            }
          })
          .catch(function () {});
      });
    })();
  </script>`,
);

const ACCOUNT_UNAUTH_HTML = pageShell(
  'Sign in required — Acme Portal',
  `<h1>Sign in required</h1>
  <div class="card"><p>You must be signed in to view your account.</p><a href="/demo/login">Go to sign in</a></div>`,
);

const ACCOUNT_HTML = pageShell(
  'Account — Acme Portal',
  `<h1>Your account</h1>
  <div class="card"><p>Signed in as <strong id="account">…</strong></p><p style="color:#7dd3fc" id="plan-line"></p></div>
  <div id="premium" class="card" hidden><p>Premium insight: <span id="premium-insight"></span></p></div>
  <div class="card">
    <h2 style="font-size:16px;margin-top:0">Upgrade plan</h2>
    <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end">
      <label>Price you pay <input id="price" type="number" value="49" min="0" style="width:110px"></label>
      <label>Coupon <input id="coupon" type="text" placeholder="SAVE20"></label>
      <button id="upgrade-btn" type="button">Upgrade</button>
    </div>
  </div>
  <div id="admin-panel" class="card" hidden>
    <p>Admin tools are enabled for this account.</p>
  </div>`,
  `<script src="/demo/account.js"></script>`,
);

const ACCOUNT_JS = `/* Acme account dashboard */
(function () {
  'use strict';

  async function loadPremium() {
    const res = await fetch('/demo/api/premium/insight');
    const data = await res.json();
    const el = document.getElementById('premium-insight');
    if (el) el.textContent = data.insight;
  }

  async function boot() {
    const me = await (await fetch('/demo/api/account/me')).json();
    window.__ACCOUNT__ = me;
    const planLine = document.getElementById('plan-line');
    if (planLine) planLine.textContent = 'Plan: ' + me.plan;

    const detail = await (await fetch('/demo/api/account/' + me.id)).json();
    const acct = document.getElementById('account');
    if (acct) acct.textContent = detail.name + ' (' + detail.email + ')';

    // Role-gated admin panel
    if (me.role === 'admin') {
      const admin = document.getElementById('admin-panel');
      if (admin) admin.hidden = false;
    }

    // Plan-gated premium feature
    if (me.plan === 'enterprise') {
      const premium = document.getElementById('premium');
      if (premium) premium.hidden = false;
      loadPremium().catch(function () {});
    }

    const upgradeBtn = document.getElementById('upgrade-btn');
    if (upgradeBtn) {
      upgradeBtn.addEventListener('click', function () {
        const price = Number(document.getElementById('price').value);
        const coupon = document.getElementById('coupon').value || new URLSearchParams(location.search).get('coupon');
        fetch('/demo/api/account/' + me.id + '/upgrade', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ plan: 'enterprise', price: price, coupon: coupon })
        });
      });
    }
  }

  boot().catch(function () {});
})();
`;

const DEMO_USER = { id: 1042, name: 'Ada Lovelace', email: 'ada@acme-demo.local', role: 'admin', plan: 'enterprise' };
const DEMO_ACCOUNTS = {
  1042: { ...DEMO_USER, billingEmail: 'billing@acme-demo.local', internalNotes: 'VIP account — annual contract', lastLogin: '2026-12-18T09:12:00Z' },
  1043: { id: 1043, name: 'Grace Hopper', email: 'grace@acme-demo.local', role: 'user', plan: 'free', billingEmail: 'grace.billing@acme-demo.local', internalNotes: 'Trial account — upsell pending', lastLogin: '2026-12-17T16:40:00Z' },
  1044: { id: 1044, name: 'Alan Turing', email: 'alan@acme-demo.local', role: 'user', plan: 'pro', billingEmail: 'alan.billing@acme-demo.local', internalNotes: 'Security reviewer — internal test account', lastLogin: '2026-12-16T11:05:00Z' },
};

function demoAuthed(headers = {}) {
  const auth = String(headers.authorization || headers.Authorization || '');
  if (/^Bearer\s+demo-session-token$/i.test(auth)) return true;
  const cookie = String(headers.cookie || headers.Cookie || '');
  return /(?:^|;\s*)demo_session=demo-session-token(?:;|$)/.test(cookie);
}

function demoJson(status, obj, extra = {}) {
  return {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*', ...extra },
    body: JSON.stringify(obj),
  };
}

const API_JSON = {
  '/demo/api/insights': { insights: [{ id: 1, label: 'Weekly active users', value: 1280 }, { id: 2, label: 'Open invoices', value: 42 }], demo: true },
  '/demo/api/internal/insights': { insights: [{ id: 1, label: 'Internal MRR', value: 48200 }], internal: true, demo: true },
  '/demo/api/profile': { id: 1042, name: 'Ada Lovelace', email: 'ada@acme-demo.local', role: 'admin', tokenHint: 'demo' },
  '/demo/api/v1/users': { users: [{ id: 1042, name: 'Ada Lovelace', role: 'admin' }, { id: 1043, name: 'Grace Hopper', role: 'user' }] },
  '/demo/api/v1/invoices/1042': { id: 1042, total: 4200, currency: 'USD', status: 'paid' },
  '/demo/api/v1/admin/export': { export: 'accepted', dataset: 'customers', demo: true },
  '/demo/api/graphql': { data: { __typename: 'Query' }, demo: true },
};

export function serveDemo(pathname, method = 'GET', ctx = {}) {
  const p = pathname;
  const headers = ctx.headers || {};
  if (p === '/demo') return { status: 301, headers: { location: '/demo/' }, body: '' };
  const baseHeaders = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' };

  if (p === '/demo/' || p === '/demo/index.html') return { status: 200, headers: baseHeaders, body: HOME_HTML };
  if (p === '/demo/profile') return { status: 200, headers: baseHeaders, body: PROFILE_HTML };
  if (p === '/demo/admin') return { status: 200, headers: baseHeaders, body: ADMIN_HTML };
  if (p === '/demo/login') return { status: 200, headers: baseHeaders, body: LOGIN_HTML };
  if (p === '/demo/account') return { status: 200, headers: baseHeaders, body: demoAuthed(headers) ? ACCOUNT_HTML : ACCOUNT_UNAUTH_HTML };
  if (p === '/demo/app.js') return { status: 200, headers: { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' }, body: APP_JS };
  if (p === '/demo/app.js.map') return { status: 200, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, body: SOURCE_MAP };
  if (p === '/demo/account.js') return { status: 200, headers: { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' }, body: ACCOUNT_JS };
  if (p === '/demo/deep.js') return { status: 200, headers: { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' }, body: DEEP_JS };
  if (p === '/demo/legacy.js') return { status: 200, headers: { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' }, body: LEGACY_JS };
  if (p === '/demo/style.css') return { status: 200, headers: { 'content-type': 'text/css; charset=utf-8' }, body: STYLE_CSS };

  // ---- Demo auth API (intentionally simple local demo) ----
  if (p === '/demo/api/login') {
    if (method !== 'POST') return demoJson(405, { error: 'method_not_allowed' });
    let body = {};
    try {
      const raw = String(ctx.bodyText || '');
      if (/application\/x-www-form-urlencoded/i.test(String(headers['content-type'] || ''))) body = Object.fromEntries(new URLSearchParams(raw));
      else body = raw ? JSON.parse(raw) : {};
    } catch { body = {}; }
    const username = String(body.username || body.email || '').toLowerCase();
    const password = String(body.password || '');
    const validUser = ['analyst', 'ada', 'ada@acme-demo.local'].includes(username);
    const validPass = password === 'analyst123' || password === 'demo-password';
    if (!validUser || !validPass) return demoJson(401, { error: 'invalid_credentials' });
    return demoJson(200, { token: 'demo-session-token', user: DEMO_USER }, {
      'set-cookie': 'demo_session=demo-session-token; Path=/demo; HttpOnly; SameSite=Lax',
    });
  }
  if (p === '/demo/api/account/me' || p.startsWith('/demo/api/account/') || p === '/demo/api/premium/insight' || p === '/demo/api/admin/users/export') {
    if (!demoAuthed(headers)) return demoJson(401, { error: 'authentication_required' });
    if (p === '/demo/api/account/me') return demoJson(200, DEMO_USER);
    if (p === '/demo/api/premium/insight') return demoJson(200, { insight: 'Enterprise churn risk: 4.2%', demo: true });
    if (p === '/demo/api/admin/users/export') {
      return demoJson(200, { export: 'accepted', users: Object.values(DEMO_ACCOUNTS).map((u) => ({ id: u.id, email: u.email, role: u.role })), demo: true });
    }
    const upgrade = p.match(/^\/demo\/api\/account\/(\d+)\/upgrade$/);
    if (upgrade) return demoJson(200, { ok: true, accountId: Number(upgrade[1]), plan: 'enterprise', demo: true });
    const m = p.match(/^\/demo\/api\/account\/(\d+)$/);
    if (m) {
      const acct = DEMO_ACCOUNTS[Number(m[1])];
      if (!acct) return demoJson(404, { error: 'not_found' });
      return demoJson(200, acct);
    }
    return demoJson(404, { error: 'not_found' });
  }

  if (API_JSON[p]) {
    return {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
      },
      body: JSON.stringify(API_JSON[p]),
    };
  }
  if (p.startsWith('/demo/api/')) {
    return { status: 404, headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' }, body: JSON.stringify({ error: 'not_found' }) };
  }
  return null;
}
