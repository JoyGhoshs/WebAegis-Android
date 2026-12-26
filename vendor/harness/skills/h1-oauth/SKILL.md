---
name: h1-oauth
description: Disclosed-report playbook for OAuth: redirect_uri/state/PKCE flaws, account linking takeover and token leakage proofs with test accounts.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: oauth, oauth2, redirect-uri, state, pkce, account-linking, token-leak, sso
---
# HackerOne OAuth Playbook — OAuth / OAuth2 misconfiguration and token theft

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 87 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-oauth and evidence references.

## When to use
- When the target surface or candidate matches oauth / oauth2 misconfiguration and token theft (oauth, oauth2, redirect-uri, state, pkce, account-linking); read similar case studies and apply the workflow.

## Workflow
1. Map OAuth/OIDC flows and endpoints: authorize, token, consent, callback, scope, response_type, grant_type, discovery/.well-known config and redirect_uri rules.
2. Test redirect_uri validation: exact-match bypasses, path traversal/encoded traversal, open redirect on allowlisted host, subdomain/suffix confusion, scheme changes, wildcard and missing path constraints.
3. Test state/nonce/PKCE: missing or reusable state (login CSRF/account takeover via code injection), nonce not validated, PKCE downgrade, response_type confusion.
4. Test token leakage paths: Referer, fragment, redirect to attacker-controlled domain, implicit flow, token in URL logs, postMessage origin checks.
5. Test identity/account linking: unverified email mapping, pre-account takeover, provider/client secret leakage, scope escalation, consent bypass.
6. Prove with two controlled accounts: attacker obtains victim authorization code/token or binds victim identity to attacker account; mask tokens and stop before harming real accounts.
7. Submit with skillId h1-oauth with exact endpoints, full redirect/flow steps and account-impact proof.

## High-value patterns from disclosed reports
- redirect_uri bypass via path traversal, subdomain allowlist confusion, open redirect, scheme/userinfo tricks and wildcard matching.
- Missing/weak state enabling login CSRF or authorization-code injection into attacker account.
- OAuth account linking by unverified email leading to pre-account takeover.
- Token/code leakage via Referer, implicit flow fragments, response in HTML, logs or misconfigured CORS.
- Scope creep, consent bypass, client secret leakage and dynamic client registration abuse.
- Mix-up attacks, response_type/id_token validation flaws, audience/issuer not verified, PKCE downgrade and code reuse/race.

## Required evidence
- Exact OAuth endpoints and full request/response flow parameters (client_id, redirect_uri, state, scope, response_type).
- Proof of redirect bypass/token leakage/account linking with controlled accounts; masked tokens only.
- Account or authorization impact (whose account/session was accessed).
- Server-side behavior vs client-only issue distinction.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-oauth and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- redirect_uri change rejected or only client-side check without server behavior.
- Client secret leakage in public mobile/SPA by design without concrete abuse path.
- Speculative flow without executed authorization requests/proof.
- Real victim accounts or destructive token revocation.

## Top disclosed HackerOne reports (24 of 87)
- [527 upvotes, $0] [Shopify Stocky App OAuth Misconfiguration](https://hackerone.com/reports/740989) — Shopify · Privilege Escalation
- [427 upvotes, $0] [Chained Bugs to Leak Victim's Uber's FB Oauth Token](https://hackerone.com/reports/202781) — Uber · Improper Authentication - Generic
- [277 upvotes, $0] [Insufficient OAuth callback validation which leads to Periscope account takeover](https://hackerone.com/reports/110293) — X / xAI · Improper Authentication - Generic
- [265 upvotes, $0] [OAuth `redirect_uri` bypass using IDN homograph attack resulting in user's access token leakage](https://hackerone.com/reports/861940) — Semrush · Information Disclosure
- [257 upvotes, $3,000] [Ability to bypass email verification for OAuth grants results in accounts takeovers on 3rd parties](https://hackerone.com/reports/922456) — GitLab · Authentication Bypass Using an Alternate Path or Channel
- [253 upvotes, $2,000] [Stealing Users OAuth authorization code via redirect_uri](https://hackerone.com/reports/1861974) — pixiv · Improper Authorization
- [238 upvotes, $4,000] [Unauthenticated blind SSRF in OAuth Jira authorization controller](https://hackerone.com/reports/398799) — GitLab · Server-Side Request Forgery (SSRF)
- [200 upvotes, $0] [Stealing Facebook OAuth Code Through Screenshot viewer](https://hackerone.com/reports/488269) — Rockstar Games · Information Disclosure
- [112 upvotes, $0] [Referer Leakage Vulnerability in socialclub.rockstargames.com/crew/ leads to FB'S OAuth token theft.](https://hackerone.com/reports/787160) — Rockstar Games · Cross-Site Request Forgery (CSRF)
- [101 upvotes, $0] [User account compromised authentication bypass via oauth token impersonation](https://hackerone.com/reports/739321) — Picsart · Improper Access Control - Generic
- [90 upvotes, $0] [Misconfigured oauth leads to Pre account takeover](https://hackerone.com/reports/1074047) — Bumble · Business Logic Errors
- [80 upvotes, $2,940] [Incorrect details on OAuth permissions screen allows DMs to be read without permission](https://hackerone.com/reports/434763) — X / xAI · Privacy Violation
- [79 upvotes, $0] [OAuth redirect uri validation bypass for :proxima_first_party_sync apps](https://hackerone.com/reports/3588801) — GitHub · Open Redirect
- [79 upvotes, $0] [Forced OAuth authorization using button ID in hash and holding space](https://hackerone.com/reports/2649615) — LinkedIn · Improper Authentication - Generic
- [74 upvotes, $0] [CSRF on Periscope Web OAuth authorization endpoint](https://hackerone.com/reports/215381) — X / xAI · Cross-Site Request Forgery (CSRF)
- [71 upvotes, $0] [Facebook OAuth Code Theft through referer leakage on support.rockstargames.com](https://hackerone.com/reports/482743) — Rockstar Games · Cross-Site Request Forgery (CSRF)
- [70 upvotes, $0] [Open Redirect Vulnerability in OAuth Flow Leading to Potential Phishing Attack](https://hackerone.com/reports/3099816) — Lichess · Open Redirect
- [67 upvotes, $750] [Stealing Users OAuth Tokens through redirect_uri parameter](https://hackerone.com/reports/665651) — GSA Bounty · Open Redirect
- [57 upvotes, $0] [Double Clickjacking Attack on WakaTime OAuth Authorization Flow at https://wakatime.com/oauth/authorize](https://hackerone.com/reports/3287060) — WakaTime · Violation of Secure Design Principles
- [52 upvotes, $0] [Race Conditions in OAuth 2 API implementations](https://hackerone.com/reports/55140) — Internet Bug Bounty · Improper Authentication - Generic
- [51 upvotes, $0] [\[auth2.zomato.com\] Reflected XSS at `oauth2/fallbacks/error` | ORY Hydra an OAuth 2.0 and OpenID Connect Provider](https://hackerone.com/reports/456333) — Eternal · Cross-site Scripting (XSS) - Reflected
- [49 upvotes, $0] [launchpad.37signals.com OAuth AS issues victim-bound credential to unverified attacker redirect → full CIA triad on Basecamp API](https://hackerone.com/reports/3955956) — Basecamp · Improper Authentication - Generic
- [44 upvotes, $900] [Mattermost Server OAuth Flow Cross-Site Scripting](https://hackerone.com/reports/1216203) — Mattermost · Cross-site Scripting (XSS) - Reflected
- [44 upvotes, $0] [Stealing Users OAUTH Tokens via redirect_uri](https://hackerone.com/reports/405100) — BOHEMIA INTERACTIVE a.s. · Improper Authentication - Generic
- ... 63 more in reports.md (use skill_read {id:"h1-oauth", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 87 report(s) mapped to this class
- Related WebAegis skill: hunt-oauth
- Related WebAegis skill: hunt-ato
- Related WebAegis skill: h1-account-takeover
- Related WebAegis skill: h1-authentication
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
