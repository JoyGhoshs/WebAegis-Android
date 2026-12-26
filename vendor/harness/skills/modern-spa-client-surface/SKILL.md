---
name: modern-spa-client-surface
description: Modern SPA and client-side attack-surface assessment - JavaScript bundle/source-map analysis, hidden API discovery, DOM XSS source-to-sink proofs, postMessage/origin trust, prototype pollution, DOM clobbering, CORS/CSP, service workers, third-party scripts, postMessage/OAuth/token flows and client request-signing/anti-bot token analysis.
version: 1.0.0
roles: [observer, assessor, validator, exploiter, static-analyst]
targets: [web, api]
tags: [spa, javascript, dom-xss, postmessage, prototype-pollution, cors, csp, source-maps, client-side, bug-bounty]
---

# Modern SPA & Client-Side Attack Surface

Modern web apps hide most of their API and client-side trust decisions in JavaScript. Treat bundles, source maps,
workers, third-party scripts and token/signing logic as first-class attack surface, but remember: **client-side
observations are leads until a browser proof or server-side impact is demonstrated.**

## 1. Surface extraction

- Crawl pages with browser interaction, capture all script URLs, inline scripts, source maps and dynamic chunks.
- Download/source-resolve bundles; search for API hosts/paths, GraphQL endpoints, WebSocket URLs, feature flags,
  hidden routes, admin/export/debug endpoints, object id shapes and request-signing code.
- Extract configuration objects: Firebase/Supabase/Auth0/Stripe-style public keys, API base URLs, tenant ids,
  environment flags, internal hostnames, `debug`/`test` toggles. Public client keys are informational until
  shown to grant privileged access; do not report placeholders/dead keys as secrets.
- Map DOM sources and sinks:
  - Sources: `location.hash/search/pathname`, `document.referrer`, `window.name`, `postMessage`,
    `localStorage/sessionStorage`, cookies, API responses, URL params, server-rendered HTML data.
  - Sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`,
    `setTimeout(str)`, `setInterval(str)`, `jQuery.html/append`, template/JSX raw HTML, `iframe srcdoc`,
    `location`/`window.open` targets, dynamic `<script>`/`<link>` tags, DOM clobbering via named elements.
- Inspect service workers, manifest, dynamic imports and postMessage listeners (message handlers, origin checks,
  wildcard `postMessage(..., '*')`, message action handlers performing state changes).

## 2. DOM XSS and client-side injection proofs

1. Identify reflection/context: HTML, attribute, JS string, URL, CSS, JSON-in-script.
2. Use a harmless marker payload appropriate to the context and verify browser execution (title/DOM marker,
   console entry, benign alert substitute) via `browser_eval`/`browser_snapshot`.
3. For DOM XSS, trace the source to sink and prove execution by navigating with the payload in hash/query or via
   postMessage/API response, then inspect the mutated DOM/title or a benign side effect.
4. Try context breakouts only as hypotheses: quote breakout, `<img onerror>` substitute with harmless marker,
   `javascript:` target, template/JS string escape. Prefer benign markers; avoid destructive payloads.
5. Stored/client-side chains: API field -> rendered unsafely in another view -> prove with two contexts or own
   account views, not another user's data.
6. Reject self-XSS, non-executing HTML reflection, missing CSP/security headers without exploit, and
   scanner-only payload echoes that were not confirmed in the browser.

## 3. postMessage and cross-window trust

- Enumerate listeners (`addEventListener('message'` / `onmessage`) and messages sent (`postMessage`).
- Check sender/receiver origin verification: missing `event.origin` check, suffix/prefix/regex mistakes,
  `'*'` target, `null` origin iframes, sandboxed iframes, opener relationships, cross-origin popups.
- Check message schema/action handlers: does a message invoke privileged API calls, navigation, token/session
  mutations, DOM injection, or payment/profile actions?
- Proof: controlled page in a lab/own origin (or browser_eval simulation with an allowed origin) sends the crafted
  message; show resulting DOM/action/API request. Do not target third-party sites.
- Distinguish harmless message echo from actual impact (XSS, action execution, data leak, origin bypass).

## 4. Prototype pollution and DOM clobbering

- JS stack indicators: deep merge/assign, query-string parsers, JSON.parse-to-merge, lodash/underscore/jQuery
  extend, `__proto__`/`constructor.prototype` handling, client-side object graphs and template helpers.
- Test harmless pollution markers in JSON bodies/query (`__proto__`, `constructor.prototype`, nested keys) and
  look for subsequent behavior change (feature flag, role check, DOM sink). Keep effects local and reversible;
  prove impact such as client-side authz bypass, XSS gadget or server-side DoS only with a harmless marker.
- DOM clobbering: named elements/ids overriding global variables (`id="config"`, `name="fetch"`), HTMLCollection
  behavior, overriding `window.config`/`document.*`; test in a controlled page/source route and prove a script
  reads attacker-controlled element values/properties.
- Reject: pollution that never affects behavior; property writes on plain objects that are not consumed.

## 5. CORS, CSRF and token/session client flows

- CORS: send requests with controlled `Origin` values (evil domain, subdomain, `null`, target origin variations);
  check `Access-Control-Allow-Origin`, `-Credentials`, `-Methods`, `-Headers` and actual sensitive data return.
  A wildcard with credentials or origin reflection with credentialed sensitive data is a real lead; confirm the
  response is not public.
- CSRF: state-changing routes lacking CSRF protection when cookie auth is used; check `SameSite`, token presence
  and validation, JSON vs form content-type behavior, CORS preflight requirements.
- OAuth/OIDC/SPA token flows: redirect_uri validation, `state`/`nonce`/PKCE, fragment leakage, token storage in
  localStorage vs cookies, refresh token scopes, postMessage token handoff, open redirect chains. Keep tests in
  authorized test tenants/accounts.
- Client request signing / anti-bot tokens: identify signing scheme (HMAC, hash, headers/cookies, timestamp/nonce,
  challenge/TLS fingerprint) in bundles. Reversing for authorized testing is in scope, but prefer replaying/observing
  valid client requests over breaking production anti-abuse; do not brute-force or abuse production tokens.
  Prove impact where a signature can be forged/omitted to perform an unauthorized action or bypass a security gate.

## 6. CSP, service workers and third-party scripts

- CSP: inspect header/meta, report-only vs enforced, unsafe-inline/eval, wildcard sources, JSONP/data: allowlists,
  nonce reuse, base-uri/object-src/form-action missing. Missing CSP alone is not a finding unless a concrete XSS
  payload is blocked/unblocked or a chain is demonstrated.
- Service workers: registered scope, `fetch` interception, cache poisoning/persistence, auth bypass via cached
  private responses, push notification handlers, message events. Use browser devtools/eval and own account data.
- Third-party scripts/tags: if an authorized supply-chain path exists, demonstrate a canary change in a test
  property rather than injecting malicious content into production. Treat third-party domain compromise as
  hypothesis unless backed by evidence.

## 7. Browser evidence and rejection rules

Prefer browser proofs (`browser_open`, `browser_eval`, `browser_network`, screenshot/snapshot text) for client-side
issues and HTTP proofs for server-side behavior. Record exact URL/hash/message/payload, marker observed (title/DOM
change, network call, state), and why it crosses a security boundary.

Reject: HTML reflection without execution, UI-only controls, API keys that are public by design with no privilege,
scanner output without browser confirmation, prototype pollution without observable effect, source maps with no
secrets/exploitable paths, and postMessage issues with no privileged action/DOM/XSS/data impact.

## 8. Workflow

1. Capture scripts/source maps/network with browser tools; use static extraction tools and `search_code`.
2. Build a source/sink/API/trust matrix; map hidden routes/params and token/client flows.
3. Hypothesize top 3-5 client-side issues; run bounded beacon/marker tests.
4. Validate with browser execution or live server response; attach artifact and submit with skill tag.
5. Replan around minified/obfuscated code, strict CSP, WAF blocking payloads, or missing source maps using
   behavioral/traffic observations and browser devtools evaluation.
