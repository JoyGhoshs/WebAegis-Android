---
name: h1-open-redirect
description: Disclosed-report playbook for open redirect: redirect parameter discovery, allowlist/parser bypasses and Location/navigation proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: open-redirect, redirect, url-validation, location-header, oauth-redirect
---
# HackerOne Open Redirect Playbook — Open redirect and URL validation bypasses

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 398 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-open-redirect and evidence references.

## When to use
- When the target surface or candidate matches open redirect and url validation bypasses (open-redirect, redirect, url-validation, location-header, oauth-redirect); read similar case studies and apply the workflow.

## Workflow
1. Find redirect sinks: next/url/redirect/return/continue/target/dest/callback/redirect_uri parameters, login/logout/SSO flows, checkout/payment returns, link shorteners and file-download redirects.
2. Send a benign external canary URL and confirm a 3xx Location header or client-side navigation to the controlled host; maintain baseline responses.
3. If blocked, test allowlist/parser bypasses: protocol-relative //, backslashes, userinfo (@), subdomain suffix confusion, case/encoding/double-encoding, unicode/punycode, path traversal in path, javascript:/data: and newline.
4. Confirm the redirect is controllable without open redirect reflection-only false positives; check whether Location is followed by a browser.
5. Assess chained impact: OAuth redirect_uri token theft, SSRF, XSS via javascript:, mail/email link trust or login CSRF.
6. Record exact endpoint, parameter, payload and Location/response header or browser navigation capture.
7. Submit with skillId h1-open-redirect with the canary/redirect proof and impact context.

## High-value patterns from disclosed reports
- 302/301 Location header injection via return/redirect parameters; client-side window.location/router redirects.
- Allowlist bypass: //evil.com, \\evil.com, https://good.com@evil.com, good.com.evil.com, good.com?x=evil, encoded characters.
- Path-based redirects (/redirect/evil.com), CRLF injection in Location, scheme-relative and unicode normalization.
- OAuth/SSO redirect_uri bypass and token leakage via open redirect; login returnTo / next redirect.
- Redirect through trusted domain whitelist with open redirect subdomain.
- JavaScript/meta refresh/HTML injection redirect variants; URL parser differential between validator and browser/curl.

## Required evidence
- Exact endpoint and redirect parameter/field.
- Payload and observed Location header, 3xx status or browser navigation to the controlled canary domain.
- Bypass reasoning if allowlist/parser validation was evaded.
- Impact chain context (OAuth token, SSRF, XSS) if claimed.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-open-redirect and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Self-redirect or only same-site navigation, not attacker-controlled external destination.
- Reflected text mentioning URL without actual redirect behavior.
- Speculative payload without response/Location proof.
- Non-web arbitrary link suggestion without server/client redirect.

## Top disclosed HackerOne reports (24 of 398)
- [357 upvotes, $0] [\[cs.money\] Open Redirect Leads to Account Takeover](https://hackerone.com/reports/905607) — CS Money · Improper Authentication - Generic
- [248 upvotes, $1,540] [XSS and Open Redirect on MoPub Login](https://hackerone.com/reports/683298) — X / xAI · Open Redirect
- [225 upvotes, $550] [Open Redirect in secure.showmax.com](https://hackerone.com/reports/749338) — Showmax · Open Redirect
- [188 upvotes, $0] [\[PayPal Android\] Remote theft of user session using push_notification_webview deeplink](https://hackerone.com/reports/424443) — PayPal · Open Redirect
- [179 upvotes, $1,200] [Open redirect at https://inventory.upserve.com/http://google.com/](https://hackerone.com/reports/469803) — Upserve · Open Redirect
- [171 upvotes, $0] [Open Redirect in Logout & Login](https://hackerone.com/reports/1788006) — Expedia Group Bug Bounty · Open Redirect
- [151 upvotes, $0] [\[Venmo Android\] Remote theft of user session](https://hackerone.com/reports/401940) — PayPal · Open Redirect
- [148 upvotes, $0] [Open redirect due to scanning QR code via brave browser](https://hackerone.com/reports/1946534) — Brave Software · Open Redirect
- [144 upvotes, $0] [Open Redirect on central.uber.com allows for account takeover](https://hackerone.com/reports/206591) — Uber · Improper Authentication - Generic
- [143 upvotes, $0] [Open redirect](https://hackerone.com/reports/2957962) — XVIDEOS · Open Redirect
- [126 upvotes, $0] [1-Click Account Takeover via Open Redirect through Regex Bypass in Domain Validation](https://hackerone.com/reports/3723458) — Khan Academy · Improper Access Control - Generic
- [102 upvotes, $0] [Open URL Redirection](https://hackerone.com/reports/1238684) — Unikrn · Open Redirect
- [97 upvotes, $0] [CRLF to XSS & Open Redirection](https://hackerone.com/reports/2012519) — TikTok · Cross-site Scripting (XSS) - Reflected
- [95 upvotes, $0] [Twitter lite(Android): Vulnerable to local file steal, Javascript injection, Open redirect](https://hackerone.com/reports/499348) — X / xAI · Improper Access Control - Generic
- [91 upvotes, $0] [Confirmed #2118458: Intentional redirect from www.hackerone.com to domain which is up for sale](https://hackerone.com/reports/2476149) — HackerOne
- [83 upvotes, $250] [Open redirect vulnerability](https://hackerone.com/reports/380760) — Rockstar Games · Open Redirect
- [81 upvotes, $0] [Open redirect](https://hackerone.com/reports/753399) — Nord Security · Open Redirect
- [79 upvotes, $0] [OAuth redirect uri validation bypass for :proxima_first_party_sync apps](https://hackerone.com/reports/3588801) — GitHub · Open Redirect
- [77 upvotes, $0] [another liberapay member team twitter account broken Link Hijacking via Expired Twitter Account Link](https://hackerone.com/reports/3723002) — Liberapay · Open Redirect
- [75 upvotes, $1,120] [\[dev.twitter.com\] XSS and Open Redirect](https://hackerone.com/reports/260744) — X / xAI
- [74 upvotes, $250] [Open Redirect](https://hackerone.com/reports/1213580) — Affirm · Open Redirect
- [74 upvotes, $0] [Bypass of Open Redirect Fix on lovable.dev via /..// Path Traversal in redirect parameter](https://hackerone.com/reports/3599248) — Lovable VDP · Open Redirect
- [74 upvotes, $0] [Open Redirect on ███████](https://hackerone.com/reports/2265413) — Fastly VDP · Open Redirect
- [73 upvotes, $0] [open redirected by host header](https://hackerone.com/reports/2828499) — Localize · Open Redirect
- ... 374 more in reports.md (use skill_read {id:"h1-open-redirect", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 398 report(s) mapped to this class
- Related WebAegis skill: ssrf-open-redirect-safe
- Related WebAegis skill: h1-ssrf
- Related WebAegis skill: h1-oauth
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
