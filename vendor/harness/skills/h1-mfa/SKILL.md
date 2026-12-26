---
name: h1-mfa
description: Disclosed-report playbook for MFA/2FA bypass: step-skip, OTP weaknesses, recovery abuse, session/enforcement gaps and protected-action proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: mfa, 2fa, otp, multi-factor, mfa-bypass, backup-code, enforcement
---
# HackerOne MFA Playbook — MFA/2FA bypass and enforcement gaps

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 93 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-mfa and evidence references.

## When to use
- When the target surface or candidate matches mfa/2fa bypass and enforcement gaps (mfa, 2fa, otp, multi-factor, mfa-bypass, backup-code); read similar case studies and apply the workflow.

## Workflow
1. Complete first-factor login on a controlled account and map the MFA challenge flow, endpoints, session state and protected actions.
2. Test enforcement: direct access to post-login pages/APIs without completing MFA, skipping the challenge step, reusing pre-MFA session/cookies and alternate login endpoints.
3. Test OTP handling: null/empty/expired/reused codes, missing rate limit (bounded), response manipulation, cross-account OTP reuse, backup/recovery code abuse and remember-device cookie tampering.
4. Test disabling/changing MFA without re-authentication, recovery flow bypass and trusted-device/session persistence.
5. Verify bypass by accessing a protected action or account with victim/controlled second account; record session/state evidence.
6. Avoid brute force/OTP flooding; bounded logic checks only.
7. Submit with skillId h1-mfa with exact endpoints, flow steps and protected-action proof.

## High-value patterns from disclosed reports
- Post-login endpoints accessible with pre-MFA session/response; step-skip via direct API call.
- OTP reuse, null/expired acceptance, missing attempt limits, response/status manipulation.
- Backup/recovery code weakness, cross-account OTP acceptance and trusted-device cookie forgery.
- MFA disable/change without current password or second factor.
- MFA bypass via alternate/mobile/legacy endpoints and OAuth/social flows.
- Race between MFA verification and session state; OTP leak via response/logs/Referer or predictable generation; session persistence after MFA reset/password change.

## Required evidence
- Exact MFA/login endpoints and step-by-step flow.
- Protected-action or victim-account access proof with controlled accounts.
- Session/state diff and masked OTP/token details.
- No brute force/flooding; bounded logic proof.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-mfa and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Missing rate limit alone without bypass proof (unless scoped as valid).
- OTP brute-force/flooding attempts.
- Speculation without executing the flow.
- Self-only behavior by design with no bypass.

## Top disclosed HackerOne reports (24 of 93)
- [303 upvotes, $0] [2FA bypass by sending blank code](https://hackerone.com/reports/897385) — Glassdoor · Improper Authentication - Generic
- [208 upvotes, $10,000] [Hacker can bypass 2FA requirement and reporter blacklist through embedded submission form](https://hackerone.com/reports/418767) — HackerOne · Improper Authorization
- [207 upvotes, $0] [2FA Bypass leads to impersonation of legimate users](https://hackerone.com/reports/2885636) — Drugs.com · Improper Authentication - Generic
- [194 upvotes, $1,564] [TikTok 2FA Bypass](https://hackerone.com/reports/1247108) — TikTok · Improper Authorization
- [176 upvotes, $0] [Previously created sessions continue being valid after MFA activation](https://hackerone.com/reports/667739) — Superhuman (formerly Grammarly) · Improper Access Control - Generic
- [149 upvotes, $0] [Enable 2FA without verifying the email](https://hackerone.com/reports/649533) — Moneybird · Uncontrolled Resource Consumption
- [139 upvotes, $0] [Bypassing HackerOne 2FA due to race condition](https://hackerone.com/reports/2598548) — HackerOne · Business Logic Errors
- [105 upvotes, $0] [2FA requirement bypass when inviting team members](https://hackerone.com/reports/3356149) — Omise · Improper Access Control - Generic
- [96 upvotes, $0] [2FA bypass possible on https://authsvc.singlestore.com](https://hackerone.com/reports/3329361) — SingleStore · Authentication Bypass
- [95 upvotes, $0] [Password not checked when disabling 2FA on HackerOne](https://hackerone.com/reports/587910) — HackerOne · Violation of Secure Design Principles
- [92 upvotes, $0] [Account takeover w/o interaction for a user that doesn't have 2fa enabled via 2fa linking and improper auth at /api/2fa/verify](https://hackerone.com/reports/810880) — Helium · Improper Authentication - Generic
- [90 upvotes, $300] [Session Doesn't expire after 2fa and also other session can change passsword](https://hackerone.com/reports/2234736) — SideFX · Improper Access Control - Generic
- [82 upvotes, $2,500] [“email” MFA mode allows bypassing MFA from victim’s device when the device trust is not expired](https://hackerone.com/reports/665722) — Superhuman (formerly Grammarly) · Improper Authentication - Generic
- [76 upvotes, $0] [Information disclosure -> 2fa bypass -> POST exploitation](https://hackerone.com/reports/1276373) — Algolia · Information Disclosure
- [72 upvotes, $200] [2FA doesn't work in "https://insider.razer.com"](https://hackerone.com/reports/701901) — Razer · Improper Authorization
- [70 upvotes, $300] [Able to blocking users with 2fa from login into their accounts by just knowing the SteamID](https://hackerone.com/reports/1179232) — CS Money · Reliance on Cookies without Validation and Integrity Checking in a Sec
- [70 upvotes, $0] [Enable 2FA without verifying the email](https://hackerone.com/reports/3016540) — XVIDEOS · Improper Access Control - Generic
- [64 upvotes, $750] [Two-factor authentication enforcement bypass](https://hackerone.com/reports/1050244) — Nextcloud
- [57 upvotes, $0] [Changing the 2FA secret key and backup codes without knowing the 2FA OTP](https://hackerone.com/reports/1139535) — HackerOne · Modification of Assumed-Immutable Data (MAID)
- [55 upvotes, $0] [bypass two-factor authentication in Android apps and web](https://hackerone.com/reports/1747978) — TikTok · Authentication Bypass Using an Alternate Path or Channel
- [53 upvotes, $1,000] [Account deletion using the /v1/account/destroy API endpoint using account password without 2FA verification](https://hackerone.com/reports/2197244) — Mozilla · Improper Authentication - Generic
- [52 upvotes, $0] [Missing ownership check in 2FA for secondary client login](https://hackerone.com/reports/1250474) — LY Corporation
- [49 upvotes, $0] [No rate limit in OTP code sending](https://hackerone.com/reports/1780399) — MTN Group
- [47 upvotes, $0] [Two factor authentication bypass](https://hackerone.com/reports/2463279) — HackerOne
- ... 69 more in reports.md (use skill_read {id:"h1-mfa", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 93 report(s) mapped to this class
- Related WebAegis skill: hunt-mfa-bypass
- Related WebAegis skill: h1-account-takeover
- Related WebAegis skill: h1-authentication
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
