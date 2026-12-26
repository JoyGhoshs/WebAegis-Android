---
name: h1-csrf
description: Disclosed-report playbook for CSRF: token/origin/SameSite failures, form-based state changes and before/after account proof on test accounts.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: csrf, cross-site-request-forgery, state-change, samesite, origin-check, preflight-bypass
---
# HackerOne CSRF Playbook — Cross-Site Request Forgery (CSRF) and state-change abuse

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 590 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-csrf and evidence references.

## When to use
- When the target surface or candidate matches cross-site request forgery (csrf) and state-change abuse (csrf, cross-site-request-forgery, state-change, samesite, origin-check, preflight-bypass); read similar case studies and apply the workflow.

## Workflow
1. Inventory state-changing actions: email/password change, 2FA/MFA enable/disable, role/plan change, API key creation, deletion, payment, follow/invite, account linking and OAuth consent.
2. For each action inspect token enforcement (hidden field, custom header, double-submit), Origin/Referer validation, SameSite cookie behavior and content-type checks.
3. Reproduce the baseline action in a controlled test account and record the state before and after.
4. Attempt the cross-site request without the anti-CSRF token/header (or remove/alter Origin/Referer) using a minimal HTML form/fetch PoC; use JSON content-type tricks (text/plain, enctype) where needed.
5. Check GET-based or method-override state changes, token-fixation/reuse, login CSRF only when it has concrete impact, and multi-step flows where the final step lacks checks.
6. Confirm the state change in the victim/test account (email changed, MFA disabled, role updated) and capture before/after evidence without harming real users.
7. Submit with skillId h1-csrf including the action endpoint, missing control, request PoC and observed before/after state.

## High-value patterns from disclosed reports
- Token validation skipped on legacy/v2 endpoints, JSON APIs trusting text/plain/form-urlencoded, or token not bound to session.
- SameSite=None/Lax gaps, Origin/Referer allowlist bypass (null origin, subdomain/suffix confusion, missing Referer).
- CSRF to email change/password reset/2FA disable leading to account takeover; CSRF to API key creation or app authorization.
- Multi-step flows where step 1 checks CSRF but the final confirmation step does not.
- GET or HEAD state changes; method override (_method, X-HTTP-Method-Override); CORS misconfig enabling credentialed fetch.
- Login CSRF attaching the victim to an attacker-controlled account, or upload/URL-import CSRF processing attacker content with victim session.

## Required evidence
- Exact endpoint/method and parameter set of the state change.
- Proof the anti-CSRF control is missing or bypassed (raw request, headers, token state).
- Before/after state evidence from the controlled test account (field names/values masked).
- Minimal cross-site PoC HTML/steps and the observed resulting state change.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-csrf and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Logout-only CSRF with no security impact.
- GET endpoint without a real state change; UI-only concerns.
- Speculation without an executed cross-site/request proof and before/after state.
- Any proof that modifies a real user or destructive data.

## Top disclosed HackerOne reports (24 of 590)
- [366 upvotes, $0] [\[CSRF\] TikTok Careers Portal Account Takeover](https://hackerone.com/reports/1010522) — TikTok · Cross-Site Request Forgery (CSRF)
- [304 upvotes, $0] [CSRF on connecting Paypal as Payment Provider](https://hackerone.com/reports/807924) — Shopify · Cross-Site Request Forgery (CSRF)
- [238 upvotes, $0] [Account Takeover using Linked Accounts due to lack of CSRF protection](https://hackerone.com/reports/463330) — Rockstar Games · Cross-Site Request Forgery (CSRF)
- [224 upvotes, $1,540] [Periscope android app deeplink leads to CSRF in follow action](https://hackerone.com/reports/583987) — X / xAI · Cross-Site Request Forgery (CSRF)
- [186 upvotes, $1,100] [Chaining Bugs: Leakage of CSRF token which leads to Stored XSS and Account Takeover (xs1.tribalwars.cash)](https://hackerone.com/reports/604120) — InnoGames · Insecure Storage of Sensitive Information
- [184 upvotes, $0] [Take over of accounts created using Google or Facebook](https://hackerone.com/reports/442901) — Khan Academy · Cross-Site Request Forgery (CSRF)
- [168 upvotes, $0] [Improper CSRF token validation allows attackers to access victim's accounts linked to Hackerone](https://hackerone.com/reports/1727221) — HackerOne · Cross-Site Request Forgery (CSRF)
- [162 upvotes, $0] [Site wide CSRF affecting both job seeker and Employer account on glassdoor.com](https://hackerone.com/reports/790061) — Glassdoor · Cross-Site Request Forgery (CSRF)
- [152 upvotes, $10,000] [CSRF protection bypass in GitHub Enterprise management console](https://hackerone.com/reports/1497169) — GitHub · Cross-Site Request Forgery (CSRF)
- [149 upvotes, $2,500] [Slack integration setup lacks CSRF protection](https://hackerone.com/reports/170552) — HackerOne · Cross-Site Request Forgery (CSRF)
- [145 upvotes, $0] [CSRF leads to a stored self xss](https://hackerone.com/reports/323005) — Imgur · Cross-site Scripting (XSS) - Reflected
- [140 upvotes, $0] [Lack of CSRF header validation at https://g-mail.grammarly.com/profile](https://hackerone.com/reports/629892) — Superhuman (formerly Grammarly) · Information Disclosure
- [116 upvotes, $0] [SocialClub Account Take Over Through Import Friends feature](https://hackerone.com/reports/901728) — Rockstar Games · Cross-Site Request Forgery (CSRF)
- [113 upvotes, $0] [CSRF token validation system is disabled on Stripe Dashboard](https://hackerone.com/reports/1483327) — Stripe · Cross-Site Request Forgery (CSRF)
- [112 upvotes, $0] [Referer Leakage Vulnerability in socialclub.rockstargames.com/crew/ leads to FB'S OAuth token theft.](https://hackerone.com/reports/787160) — Rockstar Games · Cross-Site Request Forgery (CSRF)
- [111 upvotes, $0] [Cross-Site Request Forgery (CSRF) vulnerability on API endpoint allows account takeovers](https://hackerone.com/reports/419891) — Khan Academy · Cross-Site Request Forgery (CSRF)
- [111 upvotes, $0] [Cross-Site Request Forgery](https://hackerone.com/reports/2041007) — ownCloud · Cross-Site Request Forgery (CSRF)
- [104 upvotes, $0] [CSRF Vulnerability on https://signin.rockstargames.com/tpa/facebook/link/](https://hackerone.com/reports/474833) — Rockstar Games · Cross-Site Request Forgery (CSRF)
- [99 upvotes, $2,450] [Account takeover due to insufficient URL validation on RelayState parameter](https://hackerone.com/reports/1923672) — GitLab · Cross-Site Request Forgery (CSRF)
- [99 upvotes, $0] [One Click Account takeover using Ouath CSRF bypass by adding Null byte %00 in state parameter on www.streamlabs.com](https://hackerone.com/reports/1046630) — Logitech · Cross-Site Request Forgery (CSRF)
- [95 upvotes, $0] [CSRF to HTML Injection in Comments](https://hackerone.com/reports/428019) — WordPress · Cross-Site Request Forgery (CSRF)
- [95 upvotes, $0] [CSRF Account Takeover](https://hackerone.com/reports/1253462) — TikTok · Cross-Site Request Forgery (CSRF)
- [92 upvotes, $0] [CSRF in Account Deletion feature (https://www.flickr.com/account/delete)](https://hackerone.com/reports/615448) — Flickr · Cross-Site Request Forgery (CSRF)
- [89 upvotes, $0] [Account takeover at https://try.discourse.org due to no CSRF protection in connecting Yahoo account](https://hackerone.com/reports/423022) — Discourse · Cross-Site Request Forgery (CSRF)
- ... 566 more in reports.md (use skill_read {id:"h1-csrf", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 590 report(s) mapped to this class
- Related WebAegis skill: hunt-csrf
- Related WebAegis skill: auth-session-jwt
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
