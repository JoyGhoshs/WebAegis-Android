---
name: web-cache-desync-cdn
description: Cache poisoning, web cache deception, host-header/cache-key normalization and HTTP desynchronization assessment for CDN/proxy-fronted apps - cache-key discovery, unkeyed input tests, safe canary validation, path confusion, CL.TE/TE.CL/H2 desync hypotheses and strict safety limits to avoid affecting other users.
version: 1.0.0
roles: [observer, assessor, validator, exploiter, static-analyst]
targets: [web, api]
tags: [cache, poisoning, deception, cdn, desync, smuggling, host-header, proxy, bug-bounty]
---

# Web Cache Poisoning, Deception and Desync

Cache and proxy bugs live in the gap between two HTTP processors: what the front end uses as a cache key or
parses as a request boundary, versus what the origin/backend uses. These classes can affect other users, so
testing must use inert canary values, unique cache-busting keys and small controlled request sequences.

## 1. Map the cache/proxy topology

Identify from headers, DNS, cookies, error pages, timing and requests:

- CDN/proxy provider and hints: `CF-Ray`, `CF-Cache-Status`, `X-Cache`, `X-Served-By`, `Via`, `Server-Timing`,
  `Age`, `Fastly-Debug-*`, Akamai/Akamai-Reference, CloudFront `X-Amz-Cf-*`, Varnish, Nginx, Envoy, HAProxy.
- Cacheable routes/static extensions vs dynamic API/HTML routes; cache TTL, cache status transitions
  (`MISS` -> `HIT`, `DYNAMIC`, `BYPASS`, `STALE`).
- Response variance: `Vary`, cookies set on response, compression, redirects, absolute/relative URLs,
  `X-Forwarded-*` behavior, host/scheme normalization.
- Authorization boundary: whether cached content is public/anonymous or session-specific (never attempt to poison
  shared logged-in cache responses).

## 2. Cache key discovery

Determine which inputs are keyed and which are unkeyed. Test one input at a time on a harmless route:

- Path & query: extra path segments, trailing slash/dot/semicolon, encoded separators (`%2F`, `%2e`, `%3F`),
  duplicate params, parameter order, unknown params, cache-busters (`?cb=random`).
- Headers commonly unkeyed: `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Forwarded-Port`,
  `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded`,
  `X-HTTP-Method-Override`, custom routing/tenant headers, `Accept-Language`, `User-Agent`, `Referer`, `Origin`.
- Cookies: whether cookie names/values change the response and whether they are part of the key.
- Method/host/scheme/port variations, HTTP/2 `:authority` vs `Host`, absolute-form request target.

Use a unique harmless canary string per test (e.g. a lab marker) and check whether a second request with the same
cache key receives the canary from cache.

## 3. Cache poisoning validation (safe)

1. Choose a benign target response and a **unique cache-buster** that prevents affecting normal traffic.
2. Send the unkeyed input with an inert marker so the response body/header/location includes the marker in a
   harmless field (never JavaScript, never defacement, never redirects to third-party sites). If the app reflects
   arbitrary values, use a benign text marker.
3. Request the same cache key without the input (or from a second clean client) and verify the marker appears
   with cache HIT (`X-Cache: HIT`/Age increasing) — that is the proof of cache key confusion.
4. Minimize: one canary, one cache key, stop immediately. Avoid testing values that could be cached for real
   users: use a cache-buster path/query/cookie and purge/expire if the platform provides a safe way.
5. Prove impact by explaining what an attacker could cache (redirect, script, CSP, host routing) WITHOUT actually
   injecting harmful content into a shared production cache. Where possible demonstrate with a canary and a
   harmless alternate value, or coordinate with the program's safe-harbor rules.

High-value signals: unkeyed `X-Forwarded-Host`/Host affecting absolute URLs/links, unkeyed method override,
unkeyed cookie/session causing authenticated response to be cached, cacheable redirects, error pages with input,
static asset transforms using unkeyed query/header.

## 4. Web cache deception (WCD)

WCD tricks the cache into storing a private authenticated response under a public/static-looking URL:

- Path confusion: append static-looking suffixes (`/account.css`, `/profile.js`, `/avatar.png`, `/foo;.css`,
  `%2f`, `%23`, `?x=.css`) to authenticated pages; check whether origin returns private data while CDN caches it
  and a second unauthenticated client receives it.
- Delimiter/normalization differences: encoded `?`, `#`, `;`, trailing dots/slashes, double slashes, path
  parameters, case or backslash handling between CDN and origin.
- Test only with your own controlled account and a unique canary object, never another user's private page; clear
  the cached entry/purge if possible and record whether the cached response is indexed/served to a second clean
  session.
- Distinguish true WCD (private content cached and retrievable without auth) from simple unauthenticated
  redirect/cache of a login page.

## 5. Request smuggling / HTTP desynchronization

Only test when authorized, on a controlled path, with minimal requests; desync can affect shared connections and
other users. Do not use destructive payloads or high-rate floods.

- Identify proxy chain and HTTP versions (HTTP/1.1 front/back, HTTP/2 to front, downgrade to HTTP/1.1 backend).
- Classic hypotheses: `CL.TE`, `TE.CL`, `TE.TE` via obfuscated Transfer-Encoding headers, `H2.CL`, `H2.TE`,
  CRLF/header injection, request-target normalization differences.
- Safer detection: use a unique harmless request path/canary and check for anomalous status/response of a second
  request on the same connection (connection reuse) or backend error/timeout differential; avoid sending a
  weaponized smuggled request to other users' sessions.
- Use timeout-bounded, low-count probes with a unique canary; if a response indicates backend desync, stop and
  record the minimal reproducer rather than escalating to cache poisoning or connection hijacking.
- In labs or dedicated benchmark targets, follow the challenge's intended protocol; in production programs,
  follow their desync testing rules and coordinate if unsure.

## 6. Host header and routing interactions

Host-header injection may become a cache issue when the poisoned output is cached, or a standalone finding when
it reaches password-reset links/routing/OAuth issuer:

- Test `Host`, `X-Forwarded-Host`, `X-Forwarded-Server`, `Forwarded: host=...`, absolute request URLs and
  alternate ports/schemes on routes that build URLs (reset links, canonical links, redirects, JS config, CSP).
- Verify the reflection in a harmless field and whether it is cached or used in a security-sensitive flow.
- For reset poisoning, only use a controlled test account and a benign callback/domain you control; never send
  unsolicited emails to real users.

## 7. Evidence and rejection rules

Include exact request(s), headers, cache-key/buster, response headers (`X-Cache`, `Age`, `CF-Cache-Status`,
`Vary`), canary marker and second-client retrieval result. For WCD include authenticated vs unauthenticated
results with your own controlled data (mask PII). For desync include raw request sequence/connection behavior and
why response is anomalous.

Reject: missing cache HIT confirmation, reflected marker that was never cached, harmless cache of public content
without a security boundary, speculative desync with no observed differential, tests that could harm other users
or required destructive requests. Record the finding with `skill:web-cache-desync-cdn` and validate before submit.
