# HackerOne Race Condition Playbook — Race conditions, TOCTOU and concurrency abuse

Skill id: h1-race-condition | report count: 97 | tags: race-condition, race, toctou, concurrency, double-spend, idempotency
Description: Disclosed-report playbook for race conditions/TOCTOU: state-machine mapping, bounded parallel proof and before/after side-effect evidence.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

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

## Reject / suppress
- No observable side effect or violated invariant.
- High-concurrency flooding or DoS-style load.
- Speculation based only on code reading without executed requests.
- Duplicate of normal expected behavior or client-only latency.

## Top disclosed HackerOne reports (20 of 97)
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

Related WebAegis skills: race-condition-state-machines, hunt-race-condition, h1-business-logic
