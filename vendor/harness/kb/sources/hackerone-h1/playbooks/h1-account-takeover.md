# HackerOne Account Takeover Playbook — Account takeover (ATO) end-to-end chains

Skill id: h1-account-takeover | report count: 245 | tags: account-takeover, ato, password-reset, session-hijack, email-verification, token-leak
Description: Disclosed-report playbook for account takeover: reset poisoning, token/IDOR/OAuth/MFA chains and two-account impact proof.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

## Workflow
1. Enumerate ATO primitives: password reset/forgot password, email/phone change, signup/verification, magic links, OAuth/social linking, MFA recovery, invitation/sharing, IDOR on user/token objects, session fixation and token leakage.
2. For each primitive, inspect token generation, delivery binding (host header, email, phone), single-use/expiry, session invalidation and second-factor requirements.
3. Use two controlled accounts (attacker owns account A, controlled test account B as victim) to execute the complete chain; never target a real user.
4. Confirm takeover by performing an authenticated victim-only action (profile read/change, settings, data access) with attacker control; capture before/after session/account state.
5. Test chained paths: host-header poisoned reset link, token leakage via Referer/redirect, IDOR on email change, unverified email then re-register, 2FA disable without reauth, OAuth pre-account takeover, magic link reuse.
6. Record every step with exact requests/responses and masked tokens/cookies; document why the victim must interact (if any).
7. Submit with skillId h1-account-takeover with the full chain, victim/attacker account context and takeover proof.

## High-value patterns from disclosed reports
- Password reset poisoning via Host/X-Forwarded-Host header; reset token leakage via Referer/open redirect/third-party script.
- Email change without current-password/verification; email verification bypass; duplicate/unicode/plus-address email collisions.
- IDOR or GraphQL mutation exposing/changing another user's email/password/token/2FA state.
- OAuth account linking with unverified email (pre-account takeover) or state missing.
- MFA bypass via direct endpoint access, step skip, recovery/backup code abuse or session state.
- Session fixation, predictable session tokens, non-invalidated sessions after password change/reset; magic-link/token reuse; team invite/delegation flows.

## Required evidence
- Full takeover chain with exact endpoints, requests and responses.
- Two-account context: attacker account/state and controlled victim account impact.
- Proof of authenticated victim action/session obtained; masked tokens/cookies only.
- Prerequisite (victim interaction) clearly stated and verified.

## Reject / suppress
- Theoretical chain without completing it on controlled accounts.
- Leak of non-sensitive data that does not enable account control.
- Self-account takeover (attacker can only take their own account).
- Speculation, brute force or attacks on real users.

## Top disclosed HackerOne reports (20 of 245)
- [1642 upvotes, $20,000] [Account takeover via leaked session cookie](https://hackerone.com/reports/745324) — HackerOne · Insufficiently Protected Credentials
- [989 upvotes, $35,000] [Account Takeover via Password Reset without user interactions](https://hackerone.com/reports/2293343) — GitLab · Improper Access Control - Generic
- [870 upvotes, $0] [Mass account takeovers using HTTP Request Smuggling on https://slackb.com/ to steal session cookies](https://hackerone.com/reports/737140) — Slack · HTTP Request Smuggling
- [619 upvotes, $0] [Bypassing Digits origin validation which leads to account takeover](https://hackerone.com/reports/129873) — X / xAI · Improper Authentication - Generic
- [565 upvotes, $0] [Request smuggling on admin-official.line.me could lead to account takeover](https://hackerone.com/reports/740037) — LY Corporation · HTTP Request Smuggling
- [440 upvotes, $0] [Flickr Account Takeover using AWS Cognito API](https://hackerone.com/reports/1342088) — Flickr · Improper Authentication - Generic
- [412 upvotes, $0] [Full account takeover](https://hackerone.com/reports/314808) — Reverb.com · Improper Access Control - Generic
- [391 upvotes, $1,700] [Account Takeover worki.ru](https://hackerone.com/reports/744662) — Mail.ru · Improper Restriction of Authentication Attempts
- [375 upvotes, $0] [CVE-2019-5765: 1-click HackerOne account takeover on all Android devices](https://hackerone.com/reports/563870) — Chrome
- [366 upvotes, $0] [\[CSRF\] TikTok Careers Portal Account Takeover](https://hackerone.com/reports/1010522) — TikTok · Cross-Site Request Forgery (CSRF)
- [359 upvotes, $1,700] [Account TakeOver at my.33slona.ru](https://hackerone.com/reports/773519) — Mail.ru · Improper Restriction of Authentication Attempts
- [357 upvotes, $0] [\[cs.money\] Open Redirect Leads to Account Takeover](https://hackerone.com/reports/905607) — CS Money · Improper Authentication - Generic
- [324 upvotes, $0] [yelp.com XSS ATO (via login keylogger, link Google account)](https://hackerone.com/reports/2010530) — Yelp · Cross-site Scripting (XSS) - Generic
- [312 upvotes, $0] [Change any Uber user's password through /rt/users/passwordless-signup - Account Takeover (critical)](https://hackerone.com/reports/143717) — Uber · Improper Authentication - Generic
- [292 upvotes, $0] [Account takeover through the combination of cookie manipulation and XSS](https://hackerone.com/reports/534450) — Superhuman (formerly Grammarly) · Cross-site Scripting (XSS) - Stored
- [291 upvotes, $0] [\[CRITICAL\] 0-Click Account Takeover via Password Reset \[AUTH-3243\] /orchestrator/v1/password_reset/start](https://hackerone.com/reports/2831902) — Remitly · Improper Access Control - Generic
- [287 upvotes, $750] [Reflected XSS at https://pay.gold.razer.com escalated to account takeover](https://hackerone.com/reports/723060) — Razer · Cross-site Scripting (XSS) - Reflected
- [277 upvotes, $0] [Insufficient OAuth callback validation which leads to Periscope account takeover](https://hackerone.com/reports/110293) — X / xAI · Improper Authentication - Generic
- [260 upvotes, $10,500] [Ability to DOS any organization's SSO and open up the door to account takeovers](https://hackerone.com/reports/976603) — Superhuman (formerly Grammarly) · Improper Authentication - Generic
- [260 upvotes, $0] [Singapore - Account Takeover via IDOR](https://hackerone.com/reports/876300) — Starbucks · Insecure Direct Object Reference (IDOR)

Related WebAegis skills: hunt-ato, hunt-mfa-bypass, h1-oauth, h1-authentication, h1-idor
