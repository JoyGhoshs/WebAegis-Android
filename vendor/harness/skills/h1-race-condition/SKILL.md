---
name: h1-race-condition
description: Disclosed-report playbook for race conditions/TOCTOU: state-machine mapping, bounded parallel proof and before/after side-effect evidence.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: race-condition, race, toctou, concurrency, double-spend, idempotency
---
# HackerOne Race Condition Playbook — Race conditions, TOCTOU and concurrency abuse

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 97 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-race-condition and evidence references.

## When to use
- When the target surface or candidate matches race conditions, toctou and concurrency abuse (race-condition, race, toctou, concurrency, double-spend, idempotency); read similar case studies and apply the workflow.

## Workflow
1. Map state transitions and single-use invariants: coupon/voucher redeem, balance transfer/withdraw, refund, order/payment, invite/claim, vote/like, follow, booking/quota, trial/upgrade, licence activation.
2. Capture the normal single-request baseline and expected state (counts, balance, quota, unique constraint) on a controlled account.
3. Send a small bounded parallel batch (typically 2-10 near-simultaneous requests, same or slightly varied inputs) and compare the resulting state to baseline.
4. Test parallel variants: same request repeated, different voucher/object ids, mixed methods, first-request-wins vs last-write-wins, and race between validation and consumption.
5. Confirm a real side effect (duplicate credits, extra redemptions, quota bypass, multiple actions beyond limit) and record the before/after state diff.
6. Do not flood, DDoS or run high-concurrency load tests; stay minimal and stop once the race side effect is proven.
7. Submit with skillId h1-race-condition with endpoint, request timing/concurrency setup and before/after state proof.

## High-value patterns from disclosed reports
- Coupon/gift-card/referral redemption multiple times; withdrawal/transfer double-spend; refund/order price race.
- Quota/limit bypass (unlimited follows/likes/votes, multiple claims, bypass rate limit on single-use action).
- TOCTOU between check and consume (invite validation, booking/seat reservation, licence activation, account linking).
- Parallel profile/settings updates causing inconsistent state or authz bypass.
- Race in file upload/processing, verification token reuse or password-reset token single-use failure.
- Race between MFA/email change and session validation; database uniqueness constraint absence and non-atomic read-modify-write flows.

## Required evidence
- Exact endpoint/method and requests used in the parallel batch (number/timing).
- Before/after state evidence showing the violated invariant (counts, balance, duplicates) from a controlled account.
- Baseline single-request result for comparison.
- No destructive or high-volume traffic; minimal reproducible concurrency setup.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-race-condition and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- No observable side effect or violated invariant.
- High-concurrency flooding or DoS-style load.
- Speculation based only on code reading without executed requests.
- Duplicate of normal expected behavior or client-only latency.

## Top disclosed HackerOne reports (24 of 97)
- [308 upvotes, $0] [Race Condition allows to redeem multiple times gift cards which leads to free "money"](https://hackerone.com/reports/759247) — Reverb.com · Business Logic Errors
- [273 upvotes, $15,250] [Ability to bypass partner email confirmation to take over any store given an employee email](https://hackerone.com/reports/300305) — Shopify · Time-of-check Time-of-use (TOCTOU) Race Condition
- [240 upvotes, $0] [Race condition in performing retest allows duplicated payments](https://hackerone.com/reports/429026) — HackerOne · Concurrent Execution using Shared Resource with Improper Synchronizati
- [154 upvotes, $0] [Client-Side Race Condition using Marketo, allows sending user to data-protocol in Safari when form without onSuccess is submitted on www.hackerone.com](https://hackerone.com/reports/381356) — HackerOne · Business Logic Errors
- [153 upvotes, $0] [Race Condition leads to undeletable group member](https://hackerone.com/reports/604534) — HackerOne · Time-of-check Time-of-use (TOCTOU) Race Condition
- [139 upvotes, $0] [Bypassing HackerOne 2FA due to race condition](https://hackerone.com/reports/2598548) — HackerOne · Business Logic Errors
- [137 upvotes, $2,000] [Race condition in activating email resulting in infinite amount of diamonds received](https://hackerone.com/reports/509629) — InnoGames · Time-of-check Time-of-use (TOCTOU) Race Condition
- [125 upvotes, $0] [Race Conditions in Popular reports feature.](https://hackerone.com/reports/146845) — HackerOne · Memory Corruption - Generic
- [113 upvotes, $0] [Race Condition when following a user](https://hackerone.com/reports/927384) — Staging.every.org · Concurrent Execution using Shared Resource with Improper Synchronizati
- [96 upvotes, $0] [Race Condition : Exploiting the loyalty claim https://xxx.vendhq.com/loyalty/claim/email/xxxxx url and gain x amount of loyalty bonus/cash](https://hackerone.com/reports/331940) — Vend VDP · Violation of Secure Design Principles
- [95 upvotes, $3,000] [Race Condition Enables Bypassing Verification Check](https://hackerone.com/reports/2110030) — Tools for Humanity · Concurrent Execution using Shared Resource with Improper Synchronizati
- [94 upvotes, $0] [Race Condition in Flag Submission](https://hackerone.com/reports/454949) — HackerOne · Concurrent Execution using Shared Resource with Improper Synchronizati
- [93 upvotes, $0] [Race condition on add 1 free domain](https://hackerone.com/reports/2616045) — Automattic · Business Logic Errors
- [74 upvotes, $250] [Race Condition of Transfer data Credits to Organization Leads to Add Extra free Data Credits to the Organization](https://hackerone.com/reports/974892) — Helium · Business Logic Errors
- [73 upvotes, $0] [Race condition leads to duplicate payouts](https://hackerone.com/reports/220445) — HackerOne · Improper Access Control - Generic
- [72 upvotes, $500] [Race condition in joining CTF group](https://hackerone.com/reports/1540969) — HackerOne · Time-of-check Time-of-use (TOCTOU) Race Condition
- [70 upvotes, $0] [Exceed the maximum number of subscribers using Race Condition](https://hackerone.com/reports/3221185) — SingleStore · Business Logic Errors
- [70 upvotes, $0] [Email Verification Bypass via Race Condition](https://hackerone.com/reports/3020733) — Malwarebytes · Improper Authentication - Generic
- [69 upvotes, $0] [Session works after logout from Shopify account](https://hackerone.com/reports/340191) — Shopify · Concurrent Execution using Shared Resource with Improper Synchronizati
- [65 upvotes, $0] [Race Condition in Folder Creation Allows Bypassing Folder Limit](https://hackerone.com/reports/3104355) — Dust · Business Logic Errors
- [62 upvotes, $0] [Exceeding the limit of Workspaces via Race Condition](https://hackerone.com/reports/3226838) — SingleStore · Business Logic Errors
- [61 upvotes, $5,000] [Race condition in faucet when using starport](https://hackerone.com/reports/1438052) — Cosmos
- [58 upvotes, $0] [\[pandao.ru\] Возможность списания несуществующих бонусных баллов](https://hackerone.com/reports/484634) — Mail.ru · Time-of-check Time-of-use (TOCTOU) Race Condition
- [57 upvotes, $0] [Race Condition on "Get free Badoo Premium" which allows to get more days of free premium for Free.](https://hackerone.com/reports/1037430) — Bumble
- ... 73 more in reports.md (use skill_read {id:"h1-race-condition", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 97 report(s) mapped to this class
- Related WebAegis skill: race-condition-state-machines
- Related WebAegis skill: hunt-race-condition
- Related WebAegis skill: h1-business-logic
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
