---
name: h1-business-logic
description: Disclosed-report playbook for business logic: invariant mapping, price/plan/quota tampering, mass assignment and before/after impact proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: business-logic, logic-flaw, mass-assignment, price-tampering, quota-bypass, workflow-bypass
---
# HackerOne Business Logic Playbook — Business logic, pricing, quota and workflow tampering

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 1513 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-business-logic and evidence references.

## When to use
- When the target surface or candidate matches business logic, pricing, quota and workflow tampering (business-logic, logic-flaw, mass-assignment, price-tampering, quota-bypass, workflow-bypass); read similar case studies and apply the workflow.

## Workflow
1. Map business invariants and state machines: price/amount, currency, discount/coupon, tax, shipping, quota/limits, subscription plan, role/entitlements, inventory, approvals, trial/upgrade, refunds and rewards.
2. Run the normal workflow on a controlled account to capture baseline requests, server responses and resulting state.
3. Tamper systematically: negative/zero/huge quantities, price/amount fields, plan/role/feature flags, hidden fields, mass assignment extra properties, duplicate/coupon stacking, currency/rounding, step skips and out-of-order transitions.
4. Test client-side-only checks by replaying requests directly; test API versions/endpoints with weaker validation and reusing old request bodies.
5. Prove a concrete impact (free purchase, plan/feature escalation, quota bypass, privilege gain, economic loss) with before/after state on the test account.
6. Document exact manipulated request vs baseline, server acceptance and resulting state/entitlement change.
7. Submit with skillId h1-business-logic with the invariant violated and before/after proof.

## High-value patterns from disclosed reports
- Price/amount/total manipulation in cart/checkout/invoice, negative quantity, discount/coupon stacking, currency mismatch.
- Plan/entitlement/role mass assignment or hidden feature flags enabling paid features/admin capabilities.
- Quota/limit bypass by tampering counters, headers or concurrent requests.
- Workflow state machine skips (complete payment, verification, approval or onboarding without required steps).
- Trial abuse / upgrade-downgrade race / refund without returning value.
- Parameter pollution/duplicate keys/JSON type confusion accepted by server; client-side validation only on coupon, invite, file size, usage limits or payment status.

## Required evidence
- Exact baseline vs tampered requests and server responses.
- Before/after state or entitlement evidence on a controlled test account.
- Exact invariant violated and concrete real-world impact.
- No real payments/losses; minimal reversible proof.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-business-logic and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Cosmetic/UI-only logic difference with no server-side impact.
- Speculation from code reading without executed tampering.
- Use of real payment cards or harming real accounts/inventory.
- Expected behavior or documented feature limitation.

## Top disclosed HackerOne reports (24 of 1513)
- [466 upvotes, $0] [Steal ALL collateral during liquidation by exploiting lack of validation in `flip.kick`](https://hackerone.com/reports/684092) — BlockDev Sp. Z o.o · Improper Input Validation
- [457 upvotes, $12,000] [Project Template functionality can be used to copy private project data, such as repository, confidential issues, snippets, and merge requests](https://hackerone.com/reports/689314) — GitLab · Privilege Escalation
- [443 upvotes, $7,500] [Modify in-flight data to payment provider Smart2Pay](https://hackerone.com/reports/1295844) — Valve · Business Logic Errors
- [372 upvotes, $0] [H1514 Ability to MiTM Shopify PoS Session to Takeover Communications](https://hackerone.com/reports/423467) — Shopify · Business Logic Errors
- [363 upvotes, $0] [Bypass of GitLab CI runner slash fix in YAML validation](https://hackerone.com/reports/409395) — GitLab · Improper Input Validation
- [356 upvotes, $0] [Hackerone is not properly deleting user id](https://hackerone.com/reports/1133118) — HackerOne · Business Logic Errors
- [343 upvotes, $500] [Web cache poisoning attack leads to user information and more](https://hackerone.com/reports/492841) — Postmates · Violation of Secure Design Principles
- [324 upvotes, $10,000] [Double Payout via PayPal](https://hackerone.com/reports/307239) — Coinbase · Business Logic Errors
- [322 upvotes, $0] [Getting New Invitations without Leaving Programs](https://hackerone.com/reports/999789) — HackerOne · Business Logic Errors
- [319 upvotes, $0] [\[fleet.city-mobil.ru\] Driver balance increasing](https://hackerone.com/reports/751347) — Mail.ru · Business Logic Errors
- [308 upvotes, $0] [Race Condition allows to redeem multiple times gift cards which leads to free "money"](https://hackerone.com/reports/759247) — Reverb.com · Business Logic Errors
- [307 upvotes, $12,000] [An attacker can run pipeline jobs as arbitrary user](https://hackerone.com/reports/894569) — GitLab · Business Logic Errors
- [292 upvotes, $0] [Account takeover through the combination of cookie manipulation and XSS](https://hackerone.com/reports/534450) — Superhuman (formerly Grammarly) · Cross-site Scripting (XSS) - Stored
- [276 upvotes, $0] [SSRF leaking internal google cloud data through upload function \[SSH Keys, etc..\]](https://hackerone.com/reports/549882) — Vimeo · Server-Side Request Forgery (SSRF)
- [276 upvotes, $0] [Ethereum account balance manipulation](https://hackerone.com/reports/300748) — Coinbase · Business Logic Errors
- [267 upvotes, $0] [An attacker can buy marketplace articles for lower prices as it allows for negative quantity values leading to business loss](https://hackerone.com/reports/771694) — Semrush · Business Logic Errors
- [266 upvotes, $5,000] [Fee discounts can be redeemed many times, resulting in unlimited fee-free transactions](https://hackerone.com/reports/1849626) — Stripe · Business Logic Errors
- [258 upvotes, $0] [Bruteforce password recovery code](https://hackerone.com/reports/743545) — Bumble · Violation of Secure Design Principles
- [249 upvotes, $0] [Bypass Email Verification -- Able to Access Internal Gitlab Services that use Login with Gitlab and Perform Check on email domain](https://hackerone.com/reports/565883) — GitLab · Reliance on Untrusted Inputs in a Security Decision
- [241 upvotes, $2,000] [Change phone number OTP flaw leads to any phone number takeover](https://hackerone.com/reports/2588329) — inDrive · Business Logic Errors
- [229 upvotes, $0] [\[www.zomato.com\] Availing Zomato Gold membership for free by tampering plan id(s)](https://hackerone.com/reports/511044) — Eternal · Business Logic Errors
- [223 upvotes, $0] [Config override using non-validated query parameter allows at least reflected XSS by injecting configuration into state](https://hackerone.com/reports/1082847) — Superhuman (formerly Grammarly) · Business Logic Errors
- [214 upvotes, $2,048] [Account Takeover via Email ID Change and Forgot Password Functionality](https://hackerone.com/reports/1089467) — New Relic · Improper Authentication - Generic
- [211 upvotes, $0] [Blind SQL injection and making any profile comments from any users to disappear using "like" function (2 in 1 issues)](https://hackerone.com/reports/363815) — Pornhub · SQL Injection
- ... 1489 more in reports.md (use skill_read {id:"h1-business-logic", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 1513 report(s) mapped to this class
- Related WebAegis skill: business-logic-tampering
- Related WebAegis skill: race-condition-state-machines
- Related WebAegis skill: hunt-race-condition
- Related WebAegis skill: bb-logic
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
