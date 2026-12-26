---
name: h1-web-cache
description: Disclosed-report playbook for web cache poisoning/deception: cache-key discovery, unkeyed inputs and unique-canary stored-response proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: web-cache, cache-poisoning, cache-deception, cdn, unkeyed-input, host-header
---
# HackerOne Web Cache Playbook — Web cache poisoning and cache deception

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 40 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-web-cache and evidence references.

## When to use
- When the target surface or candidate matches web cache poisoning and cache deception (web-cache, cache-poisoning, cache-deception, cdn, unkeyed-input, host-header); read similar case studies and apply the workflow.

## Workflow
1. Identify caching layers/CDN and cacheable endpoints (static assets, landing pages, API GETs); inspect cache headers (X-Cache, Age, Cf-Cache-Status, Vary) and cache keys.
2. Probe with a unique harmless cache-buster marker and compare cached vs uncached responses to understand keying and TTL.
3. Test unkeyed inputs that influence responses: X-Forwarded-Host/Scheme, Host, arbitrary X- headers, query params, cookies, path normalization, encoded chars and response splitting.
4. Use a unique path/cache-buster and harmless canary payload (e.g., marker in header/body); confirm a subsequent clean request receives the poisoned response.
5. Test web cache deception: sensitive authenticated pages served/cached under static extensions, path traversal or normalization confusion; verify cache storage of private content.
6. Do not poison shared production cache for real users; use unique keys and minimal TTL, restore/avoid collateral if possible, and stop once proven.
7. Submit with skillId h1-web-cache with request sequence, cache headers, unkeyed input and canary served proof.

## High-value patterns from disclosed reports
- Unkeyed headers (X-Forwarded-Host, X-Forwarded-Scheme, X-Host, X-Forwarded-Server) reflected into cached HTML/redirects.
- Host header poisoning on cached password-reset/redirect pages; parameter cloaking and cache key normalization.
- Cache deception via /account.css, /profile/nonexistent.js, path traversal and origin normalization.
- CDN-specific quirks (Vary handling, cookie stripping, encoded delimiters, method override).
- Cache poisoning chained with XSS (cached script/redirect/Location header) or open redirect.
- Error/404 pages cached with reflected input; private API responses cached publicly (missing Cache-Control/Vary).

## Required evidence
- Exact endpoint, request sequence and cache headers/responses.
- Unkeyed input or cache-key weakness identified and canary marker observed on a clean follow-up request.
- Unique cache-buster used; no collateral poisoning of real users.
- Impact (theft of private data or cached script/redirect/XSS) with masked values.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-web-cache and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Poisoning claimed without a subsequent clean request receiving the canary.
- Shared-cache poisoning that harms real users or requires destructive cache floods.
- Client-only caching/reflection without shared cache evidence.
- Speculative unkeyed header not reflected in a cached response.

## Top disclosed HackerOne reports (24 of 40)
- [851 upvotes, $9,700] [DoS on PayPal via web cache poisoning](https://hackerone.com/reports/622122) — PayPal · Uncontrolled Resource Consumption
- [343 upvotes, $500] [Web cache poisoning attack leads to user information and more](https://hackerone.com/reports/492841) — Postmates · Violation of Secure Design Principles
- [266 upvotes, $3,800] [DoS Vulnerability via Cache Poisoning on cdn.shopify.com and shopify-assets.shopifycdn.com](https://hackerone.com/reports/1695604) — Shopify · Cache Poisoning
- [133 upvotes, $0] [Web Cache Poisoning leads to Stored XSS](https://hackerone.com/reports/1424094) — Glassdoor · Cross-site Scripting (XSS) - Stored
- [93 upvotes, $750] [Defacement of catalog.data.gov via web cache poisoning to stored DOMXSS](https://hackerone.com/reports/303730) — GSA Bounty · Cross-site Scripting (XSS) - Stored
- [88 upvotes, $500] [URL Path Manipulation Enables Cache Poisoning of Amazon Affiliate Products in Shopify Linkpop](https://hackerone.com/reports/1848940) — Shopify · Cache Poisoning
- [82 upvotes, $2,900] [https://themes.shopify.com::: Host header web cache poisoning lead to DoS](https://hackerone.com/reports/1096609) — Shopify · Uncontrolled Resource Consumption
- [71 upvotes, $0] [Web Cache Poisoning leads to XSS and DoS](https://hackerone.com/reports/1621540) — Glassdoor · Cross-site Scripting (XSS) - Stored
- [63 upvotes, $0] [web cache deception in https://tradus.com lead to name/user_id enumeration and other info](https://hackerone.com/reports/537564) — OLX · Violation of Secure Design Principles
- [62 upvotes, $0] [Web Cache Deception](https://hackerone.com/reports/2265400) — Glassdoor · Information Disclosure
- [60 upvotes, $0] [\[https://www.glassdoor.com\] - Web Cache Deception Leads to gdtoken Disclosure](https://hackerone.com/reports/1343086) — Glassdoor · Information Disclosure
- [58 upvotes, $0] [CSRF-tokens on pages without no-cache headers, resulting in ATO when using CloudFlare proxy (Web Cache Deception)](https://hackerone.com/reports/260697) — Discourse · Cross-Site Request Forgery (CSRF)
- [55 upvotes, $0] [DOS via cache poisoning on \[developer.mozilla.org\]](https://hackerone.com/reports/1976449) — Mozilla · Cache Poisoning
- [51 upvotes, $256] [Web Cache Deception Attack (XSS)](https://hackerone.com/reports/394016) — Discourse · Cross-site Scripting (XSS) - Stored
- [48 upvotes, $800] [Shopify.com Web Cache Deception vulnerability leads to personal information and CSRF tokens leakage](https://hackerone.com/reports/1271944) — Shopify · Violation of Secure Design Principles
- [47 upvotes, $400] [Web Cache Deception vulnerability on algolia.com leads to personal information leakage](https://hackerone.com/reports/1530066) — Algolia · Violation of Secure Design Principles
- [47 upvotes, $150] [Web cache deception attack on https://open.vanillaforums.com/messages/all](https://hackerone.com/reports/593712) — Vanilla · Information Disclosure
- [45 upvotes, $0] [Web Cache poisoning attack leads to User information Disclosure and more](https://hackerone.com/reports/631589) — Lyst · Violation of Secure Design Principles
- [41 upvotes, $100] [DNS Cache Poisoning](https://hackerone.com/reports/487) — HackerOne
- [39 upvotes, $0] [Web cache poisoning leads to disclosure of CSRF token and sensitive information](https://hackerone.com/reports/504514) — Smule · Violation of Secure Design Principles
- [36 upvotes, $0] [Web Cache Poisoning on █████](https://hackerone.com/reports/1183263) — U.S. Dept Of Defense · Violation of Secure Design Principles
- [32 upvotes, $0] [Cache poisoning using NULL bytes and long URLs](https://hackerone.com/reports/334709) — Greenhouse.io · Improper Null Termination
- [29 upvotes, $0] [Web cache poisoning at www.acronis.com](https://hackerone.com/reports/1010858) — Acronis · Violation of Secure Design Principles
- [28 upvotes, $0] [HTTP request smuggling on Basecamp 2 allows web cache poisoning](https://hackerone.com/reports/919175) — Basecamp · HTTP Request Smuggling
- ... 16 more in reports.md (use skill_read {id:"h1-web-cache", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 40 report(s) mapped to this class
- Related WebAegis skill: web-cache-desync-cdn
- Related WebAegis skill: hunt-cache-poison
- Related WebAegis skill: h1-open-redirect
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
