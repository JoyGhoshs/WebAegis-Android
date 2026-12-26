---
name: h1-openid
description: Disclosed-report playbook for OpenID/OIDC: discovery config, redirect_uri/state/nonce, id_token validation and claim/account-linking proofs.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: openid, oidc, id-token, discovery, claims, redirect-uri, nonce
---
# HackerOne OpenID Playbook — OpenID Connect (OIDC) flaws and claim tampering

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 30 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-openid and evidence references.

## When to use
- When the target surface or candidate matches openid connect (oidc) flaws and claim tampering (openid, oidc, id-token, discovery, claims, redirect-uri); read similar case studies and apply the workflow.

## Workflow
1. Inspect OIDC discovery metadata (.well-known/openid-configuration), JWKS, authorize/token/userinfo endpoints and client configuration.
2. Test redirect_uri validation with the same bypass classes as OAuth and check exact-match/path/subdomain rules.
3. Test state/nonce enforcement, id_token verification (signature, alg=none/confusion, audience, issuer, expiry), token reuse and mix-up.
4. Test claims handling: email_verified, sub/email mapping, unverified email account linking, claim injection/overposting and userinfo trust.
5. Use two controlled accounts to prove token acceptance or identity/account mapping impact; mask tokens.
6. Document exact requests, decoded token claims (masked), validation failure/success and account impact.
7. Submit with skillId h1-openid with endpoint/config, payload and claim/account proof.

## High-value patterns from disclosed reports
- redirect_uri weak validation, open redirect on callback domain, wildcard registration.
- state/nonce missing or not validated; id_token signature/audience/issuer/expiry not checked; alg confusion/none.
- Unverified email claim trusted for account linking or pre-account takeover.
- sub/email collision and provider mix-up; dynamic registration abuse.
- Token leakage via Referer/fragment/logs and userinfo response over-trust.
- Discovery endpoint exposing internal/test endpoints; PKCE/response_type confusion and code reuse; scope/claims over-disclosure.

## Required evidence
- Exact OIDC endpoints/config and request/response flow.
- Decoded token/claims (masked) and validation outcome.
- Proof of identity/account impact with controlled accounts.
- Client/server boundary and prerequisite clearly documented.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-openid and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- OIDC config public by design with no weakness or impact.
- Speculative claim spoofing without token acceptance proof.
- Real user data or destructive token actions.
- Client-side-only validation mismatch without server impact.

## Top disclosed HackerOne reports (24 of 30)
- [1922 upvotes, $0] [Email Confirmation Bypass in myshop.myshopify.com that Leads to Full Privilege Escalation to Any Shop Owner by Taking Advantage of the Shopify SSO](https://hackerone.com/reports/791775) — Shopify
- [310 upvotes, $0] [Able to Takeover Merchants Accounts Even They Have Already Setup SSO, After Bypassing the Email Confirmation](https://hackerone.com/reports/796956) — Shopify
- [260 upvotes, $10,500] [Ability to DOS any organization's SSO and open up the door to account takeovers](https://hackerone.com/reports/976603) — Superhuman (formerly Grammarly) · Improper Authentication - Generic
- [244 upvotes, $7,500] [Stealing SSO Login Tokens (snappublisher.snapchat.com)](https://hackerone.com/reports/265943) — Snapchat · Authentication Bypass
- [228 upvotes, $0] [HackerOne SAML signup domain enforcement bypass results in unauthorized access to HackerOne PullRequest organization](https://hackerone.com/reports/2101076) — HackerOne · Improper Null Termination
- [196 upvotes, $0] [SAML Signature verification bypass allows logging into any user (with specific conditions)](https://hackerone.com/reports/2579939) — GitHub · Improper Access Control - Generic
- [102 upvotes, $0] [Insecure Zendesk SSO implementation by generating JWT client-side](https://hackerone.com/reports/638635) — Trint Ltd · Password in Configuration File
- [88 upvotes, $8,500] [SAML Authentication Bypass on uchat.uberinternal.com](https://hackerone.com/reports/223014) — Uber · Improper Authentication - Generic
- [70 upvotes, $0] [Twitter SSO allows unverified e-mail registration, leads to Slack and social media hijacks](https://hackerone.com/reports/235139) — Zendesk · Improper Authentication - Generic
- [66 upvotes, $0] [ID4me feature of OpenID connect app available even when disabled](https://hackerone.com/reports/2376929) — Nextcloud · Improper Access Control - Generic
- [51 upvotes, $0] [\[auth2.zomato.com\] Reflected XSS at `oauth2/fallbacks/error` | ORY Hydra an OAuth 2.0 and OpenID Connect Provider](https://hackerone.com/reports/456333) — Eternal · Cross-site Scripting (XSS) - Reflected
- [44 upvotes, $0] [(HackerOne SSO-SAML) Login CSRF, Open Redirect, and Self-XSS Possible Exploitation](https://hackerone.com/reports/171398) — HackerOne · Cross-site Scripting (XSS) - Generic
- [41 upvotes, $0] [Authentication bypass on JetPack SSO manager - Allows to access the administration panel of wordpress without user interaction](https://hackerone.com/reports/2037902) — Automattic
- [39 upvotes, $0] [Authentication Bypass via XML Signature Wrapping in SAML SSO](https://hackerone.com/reports/3827674) — Rocket.Chat · Improper Authentication - Generic
- [34 upvotes, $0] [Accidental Access to Programs Information via SAML Login](https://hackerone.com/reports/438306) — HackerOne
- [31 upvotes, $0] [wordpress.org/openverse/: unauthenticated open redirect — `str_replace()`'s 4th arg is a count, not a limit; bypasses WordPress.org SSO allow-list](https://hackerone.com/reports/3933198) — WordPress · Open Redirect
- [26 upvotes, $0] [SAML Response Reuse on hackerone.com/users/saml/auth](https://hackerone.com/reports/888930) — HackerOne · Improper Authentication - Generic
- [24 upvotes, $0] [Ability to enumerate private programs using SAML](https://hackerone.com/reports/167828) — HackerOne · Information Disclosure
- [21 upvotes, $0] [████ discloses valid Airbnb SSO login names via Google Search Results](https://hackerone.com/reports/161659) — Airbnb · Information Disclosure
- [19 upvotes, $0] [Limited Open redirection using SSO-SAML](https://hackerone.com/reports/178345) — HackerOne · Open Redirect
- [16 upvotes, $0] [SSO bypass in zendesk using trint organization able to leak internal ticket information](https://hackerone.com/reports/734936) — Trint Ltd · Improper Authentication - Generic
- [15 upvotes, $0] [SAML authentication bypass](https://hackerone.com/reports/812064) — Rocket.Chat · Improper Authentication - Generic
- [14 upvotes, $150] [SSO through odnoklassniki uses http rather than https](https://hackerone.com/reports/703759) — Bumble · Cleartext Transmission of Sensitive Information
- [12 upvotes, $0] [SSO Authentication Bypass](https://hackerone.com/reports/168108) — New Relic · Improper Authentication - Generic
- ... 6 more in reports.md (use skill_read {id:"h1-openid", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 30 report(s) mapped to this class
- Related WebAegis skill: hunt-oauth
- Related WebAegis skill: h1-oauth
- Related WebAegis skill: h1-account-takeover
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
