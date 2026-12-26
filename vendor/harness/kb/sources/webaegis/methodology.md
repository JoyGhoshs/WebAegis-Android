# Methodology & Verification Playbook

## 1. End-to-end flow

```
authorize → crawl (headless browser) → capture JS/source maps/network/storage
         → static analyzers → optional LLM swarm → manual verification → report
```

The harness automates capture, breadth and first-pass triage. Your value as a reviewer
is **verification, context and impact** — turning candidates into confirmed, well-written
findings (or discarding false positives).

## 2. What the harness captures (browser mode)

For each visited in-scope page (BFS up to max pages/depth):
- All network responses: scripts, XHR/fetch, documents, source maps; selected headers
  (CORS, CSP, HSTS, frame options, server, content-type).
- External JS bodies (response text, capped), inline `<script>` blocks, inline event
  handlers (`onclick=…` etc.).
- Source maps referenced via `//# sourceMappingURL=`; original `sourcesContent` is added
  back as analyzable scripts (often far richer than minified bundles).
- `localStorage`/`sessionStorage` keys/values, non-HttpOnly `document.cookie`, context
  cookie attributes (Secure/HttpOnly/SameSite), page links/forms/title.
- Performance resource URLs to catch scripts missed by response events.

Service workers are blocked so requests stay visible; images/media/fonts are aborted to
keep scans fast. If Chrome cannot launch, the static HTTP crawler fetches HTML and
referenced scripts — still finds secrets, endpoints, AST sinks, source maps and
dependencies, but **cannot** see CORS headers, storage tokens, cookie flags or runtime
network responses.

Useful flags: `--max-pages`, `--max-depth`, `--include`, `--exclude`, `--no-browser`,
`--no-source-maps`, `--max-steps`, `--concurrency`.

### 2b. Authenticated capture, web structure & read-only probes

**Login (optional, recommended).** The harness can authenticate before crawling:

| Mode | Behaviour |
|---|---|
| `api-json` | POST JSON `{<usernameField>: u, <passwordField>: p}` to the login URL. Cookies from `Set-Cookie` and an optional Bearer token from JSON (`--token-field token` / `data.access_token`) are attached to the browser/static session. |
| `api-form` | POST `application/x-www-form-urlencoded`. |
| `browser-form` | Opens the login page in headless Chrome, fills the selectors (`--username-selector`, `--password-selector`, `--submit-selector`), clicks submit and waits. Required for SPA logins, CSRF tokens, redirects and localStorage tokens. |
| manual | `--auth-header "Authorization: Bearer …"`, `--auth-header "X-API-Key: …"`, `--cookie "sid=…"` (UI: Auth headers / Cookies). |

`authStatus.ok` is set only when login is confirmed (HTTP ok / token extracted / URL or
storage evidence for browser-form). When configured but unconfirmed the scan continues
unauthenticated and reports `authStatus.ok = false`.

**What an authenticated crawl adds:**
- Protected pages, scripts and inline state (e.g. `/demo/account` + `account.js`).
- Observed XHR/fetch traffic: method, URL, status, content type, **redacted** request body
  (passwords/tokens/otp/pin/cvv/card redacted) and same-origin response preview (local
  only; truncated in public API/persistence; never included in reports).
- Detailed forms (fields, types, password flag, hidden inputs).
- Web/logic leads (see below) and excessive-data-exposure findings from response field
  names only.

**Read-only probes (`--allow-probes` / UI toggle) — hard constraints:**
- Requires a verified authenticated session; if not, probes are skipped with a warning.
- GET only, same-origin only; paths matching logout/delete/remove/revoke/refund/pay/
  checkout/transfer/reset/cancel/etc. are refused.
- Max 12 probes per scan; rate-limited by design (sequential); each probe logged in
  `scan.probes` with metadata (URL, status, bytes, reason) — **response bodies are never
  persisted, exposed to agents' findings, or written to reports**.
- Deterministic authorization check (`runAuthzProbes`): for up to 3 numeric object-id GET
  JSON requests observed in your own authenticated session, request **one neighbouring id**
  (own±1) and confirm a different object is returned whose id matches the neighbour. This
  emits a `bola-idor` finding with `verified: true`, `confidence: "confirmed"`, severity
  high — evidence lists field names only. If the id doesn't match or the response is the
  same object, nothing is reported.
- Swarm `http_get` tool shares the same budget and restrictions; agents are instructed to
  use it only for safe boundary checks (e.g. own vs neighbour id), never enumeration,
  never state changes, never copying other users' data into findings.

**Leads (not findings).** The web/logic pass (`analyzers/logic.js`) emits structured
`leads` with `kind`, `priority`, `title`, `description`, `why`, `suggestedTest` and
evidence:
`authz-client-gate` (role/admin checks in JS), `feature-gate-bypass` (plan/paywall/feature
flags), `price-tampering` (client-sent price/amount/discount/quantity/coupon in requests),
`mass-assignment` (role/plan/credits/ownerId fields in payloads), `hidden-field-tampering`
(sensitive hidden inputs), `privileged-route` (admin/export/internal/debug routes in JS or
HTML), `idor-candidate` (parameterized/numeric object endpoints, endpoints or observed API
calls), `login-form`, `account-recovery-flow`, `oauth-flow`, `client-jwt-trust`,
`debug-surface`. Leads are shown in the report/UI separately and must be verified before
being reported as findings.

## 3. Analyzers (what they do and their limits)

| Analyzer | Approach | Limits / false-positive notes |
|---|---|---|
| Secrets | ~30 provider regexes, Shannon entropy, placeholder filter, keyword generic rule, JWT decode, DB/basic-auth URLs, Firebase config | Generic rule needs manual review; publishable keys are flagged info; private key bodies never appear in reports |
| Endpoints | URL/path/template-literal extraction, method from call-site context, classification, "interesting" lexicon | Static strings only; dynamically built URLs at runtime may be missed (check network tab/tools) |
| AST sinks | acorn AST; direct source→sink and simple variable taint; postMessage origin checks; prototype-pollution calls; open redirects | Not full interprocedural dataflow; may miss values passed through functions/objects; confirm with debugger |
| Config | CORS from observed responses, source maps, storage tokens, cookie flags, missing headers, dependency versions | Only what the browser observed; header-only items usually informational; dependency reachability unverified |
| Agents (optional) | Tool-using LLMs inspect captured code, submit/merge findings, share blackboard; synthesis | Grounded by tools but still can be wrong — verify evidence before reporting |

Escalation logic: DOM XSS + token in browser storage ⇒ both findings raised to high with
a chain tag (`escalation:xss` / `chain:token-storage`).

## 4. Manual verification techniques

### 4.1 DOM XSS
1. Reproduce with a harmless payload: e.g. `?q=<img src=x onerror=alert(document.domain)>`
   or `#<img src=x onerror=alert(document.domain)>` (check encoding: Chrome encodes
   `location.search/hash` in some contexts).
2. Use DevTools debugger on the sink line; inspect the actual value reaching it.
3. For `document.write`, close surrounding tags as needed; `innerHTML` doesn't execute
   `<script>` in modern browsers — use `<img onerror>`/`<svg onload>`.
4. jQuery: `$()` selector gadget, `.attr('href', url)` with `javascript:`.
5. postMessage: from a different-origin page or iframe:
   `iframe.contentWindow.postMessage('<img src=x onerror=alert(1)>', '*')`.
6. Check CSP (report-only? nonce? `unsafe-inline`?) and whether you can exfiltrate
   cookies/tokens (localStorage JWT, readable cookie) → escalate impact.

### 4.2 Secrets
1. Identify the provider and what the key can do (publishable vs secret).
2. Check whether the value is a placeholder/example/committed test key.
3. If the program allows, perform a **read-only** validation (identity lookup / token
   info endpoint). Never create resources, send messages, or read other users' data.
4. Record: file URL, line, masked value, what scope appears exposed, and the safe
   validation instruction.

### 4.3 CORS
1. Take the endpoint that returned `ACAO` + `ACAC: true`.
2. From a different origin (console on another site or curl with `Origin:` header),
   send `fetch(url, {credentials:'include'})` using your own authenticated session.
3. Confirm whether the response is readable (not just headers); report only what you
   proved. Wildcard + credentials alone is typically browser-blocked.

### 4.4 Hidden endpoints / access control
- Replay client-observed requests in Burp/curl with two accounts (low-priv vs admin).
- Look for IDOR: change IDs, try missing auth headers, method swapping, parameter
  pollution, hidden JSON fields (mass assignment).
- For GraphQL: introspect schema (if allowed), inspect mutations for missing auth.

### 4.5 Source maps
- Fetch the `.map`; inspect `sources`, `sourcesContent`, `names`.
- Search originals for secrets, internal hostnames, feature flags, admin routes and
  comments. Each leaked secret is its own finding; the exposure itself is a disclosure
  finding.

## 5. Manual fallback (no harness available)

1. Open the site in Chrome with DevTools → Sources / Network filtered to JS; save all
   JS files (including lazy chunks triggered by interacting with the UI).
2. `Ctrl+Shift+F` for sources/sinks: `location.hash`, `location.search`, `innerHTML`,
   `document.write`, `eval(`, `postMessage`, `localStorage`, `fetch(`, `axios`, `api`,
   `window.open`, `__schema`.
3. Check `//# sourceMappingURL=` comments; download maps.
4. Search bundles for key patterns (`AKIA`, `sk_live`, `ghp_`, `AIza`, `Bearer `,
   `apiKey`, `secret`, `password`) and decode JWTs (jwt.io / base64url).
5. Extract endpoints with regex/AST tools (LinkFinder, jsluice, Burp JS Miner, or the
   harness). Filter to interesting routes and test them manually.
6. Inspect Application tab → Local Storage/Session Storage/Cookies; Network →
   response headers (CORS/CSP).
7. Check `document.cookie`, console errors, and feature flags.

Optional external tools that complement the harness: TruffleHog (deep secret scanning +
validation), jsluice/LinkFinder (AST/regex endpoint extraction), retire.js/OSV (CVE DB),
Semgrep/CodeQL (custom source rules), ProjectDiscovery katana/nuclei (broader recon).
Do not install or execute untrusted target content locally.

## 6. Authenticated scans — practical notes

- Use **test accounts you control**. Never use real customers' credentials or ask users for
  third-party credentials. The harness stores credentials only for the running scan and
  scrubs them before persisting/exporting.
- Demo target credentials (bundled, safe to use): API login `POST /demo/api/login` JSON
  `{username:"analyst", password:"analyst123"}`; browser-form page `/demo/login` with
  `#username`, `#password`, `#login-submit`. The demo account page loads `account.js`,
  calls `/demo/api/account/me` then `/demo/api/account/1042`, and exposes a deliberately
  broken object-level authorization endpoint (`/demo/api/account/1043` returns another
  account's record) plus excessive fields (`billingEmail`, `internalNotes`). With
  `--allow-probes`, the harness confirms the BOLA automatically with one read-only GET.
- If the target needs MFA/captcha/complex SSO, browser-form login may not complete; fall
  back to a manually supplied session cookie/Authorization header from a test account you
  control (never share production session tokens in chat), or note the coverage gap.
- Authenticated coverage is bounded by `maxPages`/`maxDepth` and the probe budget. State
  clearly which protected areas were and were not reached.
- **Two-account IDOR/BOLA verification (manual):** capture own object request → replay the
  same endpoint with the other test account's object id → confirm a different object is
  returned. Record field names and status codes only; do not download or publish other
  users' data. Stop after one confirmation. For BFLA/feature bypass compare the lowest
  role/plan account against the privileged/premium endpoint.
- Never perform state-changing verification (purchases, refunds, role changes, deletes)
  automatically. Describe the manual test for the user instead.

## 7. Reporting discipline

Before submitting to a program, for each finding confirm:
- [ ] Asset is in scope (exact host/path).
- [ ] Evidence is reproducible and line/file references are accurate.
- [ ] Impact is demonstrated or clearly reasoned (not "could be dangerous").
- [ ] Secret validity checked safely (or clearly marked unvalidated).
- [ ] No other user's data accessed; no destructive actions.
- [ ] Duplicate check (search existing reports / prior scans).
- [ ] Remediation is specific and concise.
