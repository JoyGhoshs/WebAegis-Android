# Client-Side JavaScript Vulnerability Taxonomy (Bug Bounty Focus)

Use this checklist to classify harness findings, judge impact, and brainstorm what the
automated pass may have missed. For every item ask: **is the source attacker-controlled,
does it reach a dangerous sink/behavior, and what does an attacker actually gain?**

---

## 1. Secrets & credentials (CWE-798, CWE-522)

**Look in:** external scripts, inline scripts, source-map `sourcesContent`, webpack
chunks, comments, config objects, HTML data attributes, inline event handlers.

| Class | Signals | Notes |
|---|---|---|
| Cloud keys | `AKIA/ASIA…` + secret, GCP `service_account` + `BEGIN PRIVATE KEY`, Azure connection strings | Highest payout; verify with read-only `GetCallerIdentity`-style call only |
| Payment / comms | Stripe `sk_live_`/`rk_live_`/`whsec_`, SendGrid `SG.…`, Mailgun `key-…`, Twilio `SK…` | `pk_live_` is publishable — not a secret by itself |
| VCS / CI tokens | GitHub `ghp_`/`github_pat_`, GitLab `glpat-`, npm `npm_`, PyPI `pypi-` | Often live; check scopes/expiry |
| SaaS tokens | Slack `xoxb-`/`xapp-`, Shopify `shpat_`, Linear, Notion, Hugging Face, Discord bot, Telegram bot | Rotation check via provider docs |
| Crypto | PEM private keys, hardcoded JWTs, signing secrets | Decode JWT header/payload; `alg:none` or weak HS256 secret matters |
| Generic | `api_key: "…"`, `client_secret: "…"`, high-entropy literals | Requires entropy + keyword + context; expect false positives |
| Publishable-by-design | Stripe `pk_`, Firebase web config, Google API key, Supabase anon key | Only a finding if unrestricted / leaks privileged API / weak backend rules |
| URLs | `https://user:pass@host`, `postgres://user:pass@host` | Leaks via logs/referrers; may give direct infra access |

**Severity guide:** secret cloud/stripe/vcs token → critical (P1) *if live*; Google API
key → medium unless unrestricted/billable abuse proven; publishable keys → info.

**Safe validation:** only read-only identity/permission calls, if the program allows.
Otherwise describe the validation step and label confidence.

---

## 2. DOM-based XSS & client-side injection

### 2.1 Sources (attacker-controllable)
`location.search`, `location.hash`, `location.href`, `location.pathname`, `document.URL`,
`document.documentURI`, `document.referrer`, `document.cookie`, `window.name`,
`localStorage`/`sessionStorage` (if attacker can set), `postMessage` `event.data`,
server-reflected values (query/path/header echoed into HTML/JS), `URLSearchParams`,
framework route params, third-party script data.

### 2.2 Sinks
- **HTML:** `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`/`writeln`,
  `element.onevent`, `dangerouslySetInnerHTML`, Vue `v-html`, `bypassSecurityTrustHtml`,
  jQuery `html/append/prepend/before/after/replaceWith/wrap/parseHTML/$()`.
- **JS execution:** `eval`, `new Function`, string args to `setTimeout`/`setInterval`,
  `script.src` from attacker data, `javascript:` URLs in href/iframe src.
- **Navigation:** `location =`, `location.href/assign/replace`, `window.open`,
  `meta refresh`, `jQuery.attr('href', …)` → open redirect / `javascript:` execution.
- **postMessage:** `addEventListener('message', fn)` + `event.data` reaching sink without
  `event.origin` allowlist check (CWE-346). Also `window.onmessage`.
- **Prototype pollution:** deep `merge/extend/set/defaultsDeep` with
  `location`/`JSON.parse`/postMessage data; `__proto__`/`constructor.prototype` keys
  (CWE-1321). Impact: logic bypass, XSS gadgets, DoS.
- **DOM clobbering:** attacker HTML with `id`/`name` overriding globals (needs HTML
  injection first).
- **Client-side template injection:** AngularJS expressions (`ng-app`, `{{…}}`),
  Handlebars/Vue runtime compilation of untrusted templates.
- **Open redirect / client-side path traversal:** URL param → navigation, `history.pushState`,
  router paths, `fetch(userPath)`.

### 2.3 Third-party gadgets
Old jQuery (`$()` selector / `.html()`), AngularJS sandbox escapes, jQuery
`$(location.hash)`, Bootstrap data-attribute XSS, Handlebars template compilation.

**Verification:** use a harmless payload (`<img src=x onerror=alert(document.domain)>`,
`alert(1)`); confirm execution in the browser debugger/DOM. For postMessage, open the
page in an iframe from a different origin and `postMessage` into it. Check whether a
token in storage/cookie makes it account takeover (CVSS scope change → high).

---

## 3. Hidden endpoints & API surface

Extract from: string literals, template literals, `fetch`/`axios`/XHR/fetch wrappers,
`WebSocket`/`EventSource`, GraphQL documents, `routes`/`paths` config, source maps.

Signals of high-value targets:
- `/admin`, `/internal`, `/debug`, `/actuator`, `/swagger`, `/openapi`, `/metrics`,
  `/export`, `/import`, `/backup`, `/.env`, `/.git`, `/config`, `/token`, `/graphql`
- Parameterized / numeric IDs: `/api/v1/users/{id}`, `/invoices/1042` → test IDOR/BOLA
  with two accounts.
- Unusual methods (`PUT/PATCH/DELETE`), hidden parameters, `role/admin/isAdmin` checks in
  JS that imply server-side authorization must be verified.
- GraphQL: query/mutation names from bundles, `__schema`/`__type` introspection, field
  suggestions; test whether introspection and mutations work unauthenticated.
- WebSockets: unauthenticated subscriptions, client-controlled channel/room names,
  message schemas leading to stored injection/XSS.
- Cloud references: S3 buckets, Firebase Realtime DB/Storage, GCS, Azure blobs; check
  public listing/read permissions (do not brute force names).

**Why it matters:** new endpoints + parameters = new testing ground. Route discovery is
often the highest-leverage part of JS review even without an immediate vulnerability.

---

## 4. Authentication, session & access control clues

- JWT in `localStorage`/`sessionStorage` → sticky XSS impact; decode claims (`role`,
  `exp`, `iss`, `aud`) and note whether token is long-lived.
- Tokens in URLs/query/hash → leak via Referer/logs/history; OAuth implicit flow tokens
  in fragment.
- Cookies: missing `Secure` on HTTPS (low), missing `HttpOnly` on session cookies
  (medium, high with XSS), `SameSite=None` without `Secure`, overly broad `Domain`.
- Hardcoded Bearer tokens / basic auth in client code.
- Client-only authorization checks (`if (user.role === 'admin')`) → test API directly
  as lower-privileged user.
- OAuth/OIDC: weak `state`/PKCE, open `redirect_uri`, token leakage in fragment.
- CSRF: tokens stored in cookies readable from JS, state-changing GETs, missing
  SameSite.

---

## 5. Configuration observable from the browser

- **CORS:** `Access-Control-Allow-Origin: *` + `Allow-Credentials: true` → misconfig /
  usually browser-blocked; reflected origin + credentials → high (cross-origin data
  theft); wildcard without credentials → informational.
- **Source maps** publicly served → original code disclosure (medium; secrets inside
  originals escalate).
- **Security headers:** missing CSP (info; low/medium chained with XSS), HSTS on HTTPS,
  `X-Content-Type-Options`, `frame-ancestors`/`X-Frame-Options` (clickjacking),
  Referrer-Policy. Do not report header-only issues as standalone bounties.
- **Storage:** auth tokens in localStorage/sessionStorage; sensitive PII/config cached.
- **Debug / feature flags:** `DEBUG=true`, internal hostnames, staging URLs, dev
  backdoors, verbose console logging of tokens.
- **Dependency versions:** jQuery < 3.5.0 (CVE-2020-11022/11023), lodash < 4.17.21,
  Bootstrap < 3.4.1 / 4.3.1, Handlebars < 4.7.7, Moment < 2.29.4, AngularJS 1.x EOL,
  Vue 2 EOL. Verify reachability before calling it a vulnerability.

---

## 6. Server-side opportunities hinted by client code

Client JS often reveals server-side attack surface — note these as leads for manual
testing (the harness does not exploit them):

- API parameters passed to search/filter/sort → SQLi/NoSQLi/command injection hints.
- File paths/URLs fetched from parameters → SSRF / path traversal.
- Template identifiers or rendering params → SSTI.
- Upload endpoints, signed-URL flows, webhook URLs → access control and signature checks.
- Object shapes and mass-assignment candidates (fields the UI never sends but API may
  accept).
- Third-party API tokens/proxies → SSRF or token-leak chains.

---

## 6b. Harness mapping for web/logic classes

The harness now analyzes the wider web application surface in addition to JS. See
`web-app-vulns.md` for the full playbook. Mapping to report fields:

| Web class | Harness category | Harness type / lead kinds |
|---|---|---|
| IDOR/BOLA (verified read-only probe) | `access-control` | finding `bola-idor` (`verified: true`) |
| IDOR/BOLA candidates | lead | `idor-candidate` |
| BFLA / privileged routes / client role gates | lead / finding | `privileged-route`, `authz-client-gate` |
| Feature / paywall / plan bypass | lead | `feature-gate-bypass` |
| Price / amount / discount / plan / role tampering | lead | `price-tampering`, `mass-assignment`, `hidden-field-tampering` |
| Excessive API data exposure | `api` | finding `excessive-data-exposure` |
| Login / reset / OAuth / JWT / debug surfaces | lead | `login-form`, `account-recovery-flow`, `oauth-flow`, `client-jwt-trust`, `debug-surface` |
| Hardcoded credential pairs | `auth` | finding `hardcoded-credentials` |
| Confirmed credential exposure | `secrets` | provider-specific types (`aws-key`, `stripe-secret`, …) |

Client-side-only enforcement evidence is deliberately reported as a **lead**, not a
finding, until the server-side boundary is verified.

## 7. Quick impact → bounty priority cheat sheet

| Finding | Typical severity | Est. priority | Notes |
|---|---|---|---|
| Live cloud/VCS/payment secret with broad scope | Critical | P1 | Payout varies heavily by program |
| DOM XSS (reflected via link) | Medium–High | P2–P3 | High when chained to token theft/ATO |
| Credentialed CORS reflecting arbitrary origin | High | P2 | Verify readable response with own account |
| Open redirect | Low–Medium | P4–P3 | Higher when OAuth token theft is possible |
| postMessage without origin check | Medium | P3 | High if data reaches HTML/JS sink |
| Source map exposed | Medium | P3–P4 | Higher if secrets/internal code exposed |
| Auth token in localStorage | Medium | P3 | Informational unless XSS exists |
| Outdated library with reachable gadget | Low–Medium | P4–P3 | Must show reachability |
| Missing security headers | Info–Low | P5 | Rarely paid alone |
| Hidden admin/internal endpoints | Lead | — | Value comes from what they expose |

Ranges and priorities are estimates — always defer to the program's policy and the
demonstrated impact.
