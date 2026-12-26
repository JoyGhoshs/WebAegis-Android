---
name: h1-authentication
description: Disclosed-report playbook for authentication/session flaws: default creds, reset/verification bypass, session fixation and auth-state proofs.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: authentication, auth-bypass, session, session-fixation, default-credentials, password-reset
---
# HackerOne Authentication Playbook — Authentication bypass, session and credential flaws

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 1402 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-authentication and evidence references.

## When to use
- When the target surface or candidate matches authentication bypass, session and credential flaws (authentication, auth-bypass, session, session-fixation, default-credentials, password-reset); read similar case studies and apply the workflow.

## Workflow
1. Enumerate authentication entry points: login, signup, password reset, email/phone verification, OTP, remember-me, SSO/magic link, API tokens and alternate/mobile endpoints.
2. Test documented/default/demo credentials, weak lockout/rate limit bypass (bounded) and response/state manipulation on login flows.
3. Inspect password reset/verification tokens: predictability, reuse, expiry, binding to user, host header poisoning, response leakage and account enumeration.
4. Test session handling: fixation, rotation after login/password change, cookie flags/scope, token entropy, logout invalidation and concurrent session behavior.
5. Check enforcement of email verification and step requirements; try direct API access to post-login endpoints.
6. Prove unauthorized authenticated access or session compromise with controlled accounts; mask tokens/cookies.
7. Submit with skillId h1-authentication with endpoints, flow steps and auth-state proof.

## High-value patterns from disclosed reports
- Default/documented admin credentials and legacy login endpoints without lockout.
- Password reset token leakage (response/Referer/host poisoning), reuse, short/weak token and user binding failure.
- Email verification bypass / unverified account login / change-email without verification.
- Session fixation, non-rotation on login, session not invalidated after password reset/change.
- Auth bypass via response manipulation, method/content-type tricks, alternate endpoints (mobile/legacy) and missing auth middleware.
- Remember-me/token predictability and API key/token leakage; step-skip by calling step-2 endpoints directly.

## Required evidence
- Exact endpoints and full authentication/reset/session flow steps.
- Before/after auth state or session proof with controlled accounts.
- Token/cookie evidence masked; expected vs observed behavior.
- Concrete unauthorized access/session impact.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-authentication and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- User enumeration alone without further impact (unless program treats it as valid).
- Missing cookie flags/security hygiene without exploit path.
- Brute force/credential stuffing or real-account attacks.
- Speculative token weakness without observed behavior.

## Top disclosed HackerOne reports (24 of 1402)
- [1642 upvotes, $20,000] [Account takeover via leaked session cookie](https://hackerone.com/reports/745324) — HackerOne · Insufficiently Protected Credentials
- [1409 upvotes, $15,300] [Token leak in security challenge flow allows retrieving victim's PayPal email and plain text password](https://hackerone.com/reports/739737) — PayPal · Missing Authentication for Critical Function
- [1246 upvotes, $20,160] [Potential pre-auth RCE on Twitter VPN](https://hackerone.com/reports/591295) — X / xAI · OS Command Injection
- [972 upvotes, $0] [Improper Authentication - any user can login as other user with otp/logout & otp/login](https://hackerone.com/reports/921780) — Snapchat · Improper Authentication - Generic
- [783 upvotes, $0] [Subdomain Takeover to Authentication bypass](https://hackerone.com/reports/335330) — Roblox
- [619 upvotes, $0] [Bypassing Digits origin validation which leads to account takeover](https://hackerone.com/reports/129873) — X / xAI · Improper Authentication - Generic
- [440 upvotes, $0] [Flickr Account Takeover using AWS Cognito API](https://hackerone.com/reports/1342088) — Flickr · Improper Authentication - Generic
- [427 upvotes, $0] [Chained Bugs to Leak Victim's Uber's FB Oauth Token](https://hackerone.com/reports/202781) — Uber · Improper Authentication - Generic
- [391 upvotes, $1,700] [Account Takeover worki.ru](https://hackerone.com/reports/744662) — Mail.ru · Improper Restriction of Authentication Attempts
- [359 upvotes, $1,700] [Account TakeOver at my.33slona.ru](https://hackerone.com/reports/773519) — Mail.ru · Improper Restriction of Authentication Attempts
- [357 upvotes, $0] [\[cs.money\] Open Redirect Leads to Account Takeover](https://hackerone.com/reports/905607) — CS Money · Improper Authentication - Generic
- [340 upvotes, $0] [\[ RCE \] Through stopping the redirect in /admin/* the attacker able to bypass Authentication And Upload Malicious File](https://hackerone.com/reports/683957) — Mail.ru · Improper Access Control - Generic
- [339 upvotes, $1,000] [OTP token bypass in accessing user settings](https://hackerone.com/reports/699082) — Razer · Improper Authentication - Generic
- [312 upvotes, $0] [Change any Uber user's password through /rt/users/passwordless-signup - Account Takeover (critical)](https://hackerone.com/reports/143717) — Uber · Improper Authentication - Generic
- [311 upvotes, $0] [Shopify admin authentication bypass using partners.shopify.com](https://hackerone.com/reports/270981) — Shopify · Improper Authorization
- [303 upvotes, $0] [2FA bypass by sending blank code](https://hackerone.com/reports/897385) — Glassdoor · Improper Authentication - Generic
- [288 upvotes, $0] [Bypass Password Authentication for updating email and phone number - Security Vulnerability](https://hackerone.com/reports/770504) — X / xAI · Improper Authentication - Generic
- [277 upvotes, $0] [Insufficient OAuth callback validation which leads to Periscope account takeover](https://hackerone.com/reports/110293) — X / xAI · Improper Authentication - Generic
- [263 upvotes, $0] [Insufficient validation on Digits bridge](https://hackerone.com/reports/168116) — X / xAI · Improper Authentication - Generic
- [260 upvotes, $10,500] [Ability to DOS any organization's SSO and open up the door to account takeovers](https://hackerone.com/reports/976603) — Superhuman (formerly Grammarly) · Improper Authentication - Generic
- [257 upvotes, $3,000] [Ability to bypass email verification for OAuth grants results in accounts takeovers on 3rd parties](https://hackerone.com/reports/922456) — GitLab · Authentication Bypass Using an Alternate Path or Channel
- [253 upvotes, $0] [Mass Account Takeover at https://app.taxjar.com/ - No user Interaction](https://hackerone.com/reports/1581240) — Stripe · Authentication Bypass Using an Alternate Path or Channel
- [251 upvotes, $2,000] [Improper Validation at Partners Login](https://hackerone.com/reports/990048) — Eternal · Improper Authentication - Generic
- [244 upvotes, $7,500] [Stealing SSO Login Tokens (snappublisher.snapchat.com)](https://hackerone.com/reports/265943) — Snapchat · Authentication Bypass
- ... 1378 more in reports.md (use skill_read {id:"h1-authentication", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 1402 report(s) mapped to this class
- Related WebAegis skill: auth-session-jwt
- Related WebAegis skill: hunt-session
- Related WebAegis skill: hunt-mfa-bypass
- Related WebAegis skill: h1-account-takeover
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
