---
name: h1-crlf-injection
description: Disclosed-report playbook for CRLF/header injection: response splitting, cookie/redirect injection and email header injection with canary proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: crlf-injection, crlf, header-injection, response-splitting, email-injection, log-injection
---
# HackerOne CRLF Playbook — CRLF injection, header injection and response splitting

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 138 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-crlf-injection and evidence references.

## When to use
- When the target surface or candidate matches crlf injection, header injection and response splitting (crlf-injection, crlf, header-injection, response-splitting, email-injection, log-injection); read similar case studies and apply the workflow.

## Workflow
1. Find injection points that reach headers, redirects, cookies, log lines or email headers: URL/path/query params, domain/host fields, language/locale, filename, user profile data, Referer/User-Agent logged.
2. Send encoded CRLF sequences (%0d%0a, %0a, %0d, double encoding) and check response splitting/injected headers or email behavior.
3. Confirm with a harmless unique marker header/value or controlled callback; capture raw response headers (curl/http_request) rather than parsed body only.
4. Test contexts: Location header injection + open redirect, Set-Cookie injection, header injection into caching/auth decisions, email header injection (to/cc/body) with controlled address.
5. Use benign markers and minimal requests; do not inject into shared caches or spam real recipients.
6. Document exact payload, raw response/headers or email effect and impact chain.
7. Submit with skillId h1-crlf-injection with endpoint, payload and canary/header proof.

## High-value patterns from disclosed reports
- Location header CRLF -> header injection/open redirect/cookie injection/response splitting.
- Encoded CRLF (%0d%0a, unicode/overlong, double encoding) bypassing naive sanitizers.
- Set-Cookie injection / session fixation via CRLF in redirect or cookie parameters.
- Email header injection (to/cc/bcc/subject/body) into invite/contact/reset flows with controlled recipient.
- Log injection into admin log viewers (paired with XSS).
- CRLF in filename/download/Content-Disposition; header injection into cacheable responses; HTTP response splitting causing XSS via injected body.

## Required evidence
- Exact endpoint/parameter and CRLF payload.
- Raw response headers/body or email traffic showing the injected header/line/marker proof.
- Context/impact (redirect/cookie/email/cache) with controlled canary.
- No spam/real recipients or shared-cache poisoning.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-crlf-injection and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Decoded/sanitized input that produces no injected header/line.
- Reflected text without header/email separation impact.
- Speculative payload without raw response proof.
- Spam or real-recipient email abuse.

## Top disclosed HackerOne reports (24 of 138)
- [439 upvotes, $0] [CRLF injection](https://hackerone.com/reports/446271) — X / xAI
- [341 upvotes, $1,000] [CRLF Injection in urllib](https://hackerone.com/reports/590020) — Internet Bug Bounty · CRLF Injection
- [136 upvotes, $800] [HTTP Response Header Injection in shopify/pitchfork + Rack 3](https://hackerone.com/reports/2279572) — Shopify · HTTP Response Splitting
- [97 upvotes, $0] [CRLF injection leads to internal XSS on PangleGlobal](https://hackerone.com/reports/2189960) — TikTok · CRLF Injection
- [96 upvotes, $0] [Creating malformed URLs via new line character in-between two URLs leads to misrepresented hyperlinks in Tweets/DMs](https://hackerone.com/reports/712979) — X / xAI · CRLF Injection
- [74 upvotes, $0] [HTTP Smuggling multiple issues in Squid 3.x & squid 4.x](https://hackerone.com/reports/758445) — Internet Bug Bounty · HTTP Response Splitting
- [72 upvotes, $5,000] [Grafana RCE via SMTP server parameter injection](https://hackerone.com/reports/1200647) — Aiven Ltd · CRLF Injection
- [67 upvotes, $1,000] [Cache poisoning via X-Forwarded-Host in www.shopify.com/partners/blog](https://hackerone.com/reports/977851) — Shopify · Improper Neutralization of HTTP Headers for Scripting Syntax
- [66 upvotes, $0] [Host Header Injection - internal.qa.delivery.indrive.com](https://hackerone.com/reports/2076786) — inDrive
- [61 upvotes, $200] [Security bug https://bugzilla.mozilla.org/oauth/authorize - CRLF Header injection via "redirect_uri" parameter](https://hackerone.com/reports/2147132) — Mozilla · CRLF Injection
- [60 upvotes, $500] [\[synthetics.newrelic.com\] SMTP header injection leads to (mass) arbitrary email sending](https://hackerone.com/reports/347439) — New Relic · CRLF Injection
- [59 upvotes, $0] [HTTP Response Splitting (CRLF injection) in report_story](https://hackerone.com/reports/52042) — X / xAI
- [47 upvotes, $0] [Host header injection leads to account takeover](https://hackerone.com/reports/1623672) — Enjin · Improper Neutralization of HTTP Headers for Scripting Syntax
- [45 upvotes, $0] [Http request splitting](https://hackerone.com/reports/409943) — Node.js · HTTP Response Splitting
- [42 upvotes, $0] [CRLF Injection in `--proxy-header` allows extra HTTP headers (CWE-93)](https://hackerone.com/reports/3133379) — curl · CRLF Injection
- [40 upvotes, $0] [x-request-id header reflected in server response without sanitization](https://hackerone.com/reports/798686) — Radancy · CRLF Injection
- [37 upvotes, $2,500] [\[m.airbnb.com\] CRLF Injection](https://hackerone.com/reports/197279) — Airbnb · HTTP Response Splitting
- [34 upvotes, $0] [CRLF injection on www.starbucks.com](https://hackerone.com/reports/858650) — Starbucks · CRLF Injection
- [32 upvotes, $0] [CRLF INJECTION](https://hackerone.com/reports/1038594) — U.S. General Services Administration
- [30 upvotes, $0] [HTTP Response Splitting (CRLF injection) due to headers overflow](https://hackerone.com/reports/53843) — X / xAI
- [30 upvotes, $0] [\[screenshot.mail.ru\] CRLF Injection](https://hackerone.com/reports/426238) — Mail.ru · CRLF Injection
- [30 upvotes, $0] [ZMQ RPC Log Injection and Untrusted Payload Persistence](https://hackerone.com/reports/3621606) — Monero · CRLF Injection
- [28 upvotes, $0] [\[play.skillbox.ru\] CRLF Injection](https://hackerone.com/reports/1271276) — Mail.ru · CRLF Injection
- [27 upvotes, $0] [SMTP Command Injection in Appointment Emails via Newlines](https://hackerone.com/reports/1509216) — Nextcloud · CRLF Injection
- ... 114 more in reports.md (use skill_read {id:"h1-crlf-injection", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 138 report(s) mapped to this class
- Related WebAegis skill: hunt-host-header
- Related WebAegis skill: h1-open-redirect
- Related WebAegis skill: h1-web-cache
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
