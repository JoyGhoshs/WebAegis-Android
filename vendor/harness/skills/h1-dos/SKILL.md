---
name: h1-dos
description: Disclosed-report playbook for DoS/resource exhaustion: minimal bounded proofs (complexity, large objects, loops) instead of destructive floods.
roles: coordinator, observer, assessor, validator, static-analyst
targets: web, api
tags: dos, denial-of-service, resource-exhaustion, algorithmic-complexity, regex-dos, zip-bomb, rate-limit
---
# HackerOne DoS Playbook — Denial of Service, resource exhaustion and algorithmic complexity

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 692 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-dos and evidence references.

## When to use
- When the target surface or candidate matches denial of service, resource exhaustion and algorithmic complexity (dos, denial-of-service, resource-exhaustion, algorithmic-complexity, regex-dos, zip-bomb); read similar case studies and apply the workflow.

## Workflow
1. Find expensive operations: search/sort/filter, PDF/thumbnail/export rendering, regex validation, XML/JSON parsing, zip/archive extraction, GraphQL query complexity, image resizing, large pagination, password hashing, SMS/email sending.
2. Measure baseline latency, response size and resource signals for normal input.
3. Use the smallest bounded proof that shows disproportionate resource use: a single crafted complex input, one oversized object, a minimal loop/slow query, a tiny concurrency burst (2-5), or a measured payload size threshold.
4. Compare before/after timing/status/size and confirm reproducibility; stop immediately on service degradation or if the program prohibits DoS testing.
5. Avoid DDoS, sustained floods, destructive crashes and third-party impact; prefer single-request or minimal-call proofs.
6. Record exact endpoint, payload, baseline vs stress measurements and affected resource.
7. Submit with skillId h1-dos with bounded proof and measured impact.

## High-value patterns from disclosed reports
- Algorithmic complexity in regex/backtracking, sorting, query parsing and recursive JSON/XML/GraphQL.
- Large file/archive processing: zip bomb, decompression size, image dimension/PDF page expansion.
- Patch/diff/export/import jobs with quadratic behavior; unbounded pagination/range requests.
- Rate-limit/resource abuse via single expensive action, SMS/email flooding with minimal sends.
- GraphQL deeply nested/aliased queries and expensive field resolution.
- Unbounded memory leak via repeated small requests bounded to proof threshold only.

## Required evidence
- Exact endpoint and minimal payload/request sequence.
- Baseline vs stress measurement (latency, status, size, resource observations) with repeatability.
- Confirmation the effect is bounded and non-destructive.
- No DDoS/load flooding or sustained service degradation.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-dos and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Mass flooding, sustained load or crashing production service.
- Theoretical complexity without measured baseline/effect.
- Normal expected slowness or single slow endpoint without comparative proof.
- Resource exhaustion that impacts other users/destructive side effects.

## Top disclosed HackerOne reports (24 of 692)
- [851 upvotes, $9,700] [DoS on PayPal via web cache poisoning](https://hackerone.com/reports/622122) — PayPal · Uncontrolled Resource Consumption
- [475 upvotes, $0] [profile-picture name parameter with large value lead to DoS for other users and programs on the platform](https://hackerone.com/reports/764434) — HackerOne · Uncontrolled Resource Consumption
- [405 upvotes, $0] [Denial of service to WP-JSON API by cache poisoning the CORS allow origin header](https://hackerone.com/reports/591302) — Automattic · Uncontrolled Resource Consumption
- [323 upvotes, $0] [\[Urgent\] Invalidating OAuth2 Bearer token makes TweetDeck unavailable](https://hackerone.com/reports/210779) — X / xAI · Uncontrolled Resource Consumption
- [266 upvotes, $3,800] [DoS Vulnerability via Cache Poisoning on cdn.shopify.com and shopify-assets.shopifycdn.com](https://hackerone.com/reports/1695604) — Shopify · Cache Poisoning
- [264 upvotes, $18,000] [Oracle Webcenter Sites administrative and hi-privilege access available directly from the internet (/cs/Satellite)](https://hackerone.com/reports/170532) — LocalTapiola · Uncontrolled Resource Consumption
- [260 upvotes, $10,500] [Ability to DOS any organization's SSO and open up the door to account takeovers](https://hackerone.com/reports/976603) — Superhuman (formerly Grammarly) · Improper Authentication - Generic
- [254 upvotes, $10,000] [Unauthenticated remote process termination of Arc RPC nodes via custom JS tracer (Boa engine) leads to sustained node DoS](https://hackerone.com/reports/3966160) — Arc · Uncontrolled Resource Consumption
- [253 upvotes, $2,500] [Denial of service via cache poisoning](https://hackerone.com/reports/409370) — HackerOne · Uncontrolled Resource Consumption
- [228 upvotes, $0] [Static files on HackerOne.com can be made inaccessible through Cache Poisoning attack](https://hackerone.com/reports/1181946) — HackerOne · Uncontrolled Resource Consumption
- [210 upvotes, $2,500] [Uploading large payload on domain instructions causes server-side DoS](https://hackerone.com/reports/887321) — HackerOne · Uncontrolled Resource Consumption
- [185 upvotes, $0] [DOS via Mutation Aliasing in GraphQL Account Recovery Phone Number Verification API](https://hackerone.com/reports/3287208) — HackerOne
- [164 upvotes, $0] [Bypass password reset rate limit protection at moneybird.com/passwords](https://hackerone.com/reports/723974) — Moneybird · Uncontrolled Resource Consumption
- [162 upvotes, $0] [xmlrpc.php FILE IS enable it will used for Bruteforce attack and Denial of Service(DoS)](https://hackerone.com/reports/752073) — Nord Security · Uncontrolled Resource Consumption
- [161 upvotes, $1,000] [Node disk DOS by writing to container /etc/hosts](https://hackerone.com/reports/867699) — Kubernetes · Uncontrolled Resource Consumption
- [149 upvotes, $0] [Enable 2FA without verifying the email](https://hackerone.com/reports/649533) — Moneybird · Uncontrolled Resource Consumption
- [145 upvotes, $3,000] [DoS on the Issue page by exploiting Mermaid.](https://hackerone.com/reports/470067) — GitLab · Uncontrolled Resource Consumption
- [142 upvotes, $1,120] [url that twitter mobile site can not load](https://hackerone.com/reports/500686) — X / xAI · Uncontrolled Resource Consumption
- [141 upvotes, $0] [character limitation bypass can lead to DoS on Twitter App and 500 Internal Server Error](https://hackerone.com/reports/819088) — X / xAI · Uncontrolled Resource Consumption
- [138 upvotes, $2,500] [Multiple endpoints are vulnerable to XML External Entity injection (XXE)](https://hackerone.com/reports/72272) — Pornhub · Denial of Service
- [132 upvotes, $1,000] [a very long name in hey.com can prevent anyone from accessing their contacts and probably can cause denial of service](https://hackerone.com/reports/1018037) — Basecamp · Uncontrolled Resource Consumption
- [127 upvotes, $0] [Permanent DoS with one click.](https://hackerone.com/reports/975827) — Automattic · Uncontrolled Resource Consumption
- [121 upvotes, $5,000] [DOS of RSKJ server](https://hackerone.com/reports/2105808) — Rootstock Labs · Uncontrolled Resource Consumption
- [117 upvotes, $1,000] [HTML Injection in Swing can disclose netNTLM hash or cause DoS](https://hackerone.com/reports/1054382) — PortSwigger Web Security · Information Disclosure
- ... 668 more in reports.md (use skill_read {id:"h1-dos", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 692 report(s) mapped to this class
- Related WebAegis skill: bb-logic
- Related WebAegis skill: h1-business-logic
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
