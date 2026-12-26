---
name: race-condition-state-machines
description: Business-logic and race-condition assessment - state machine mapping, TOCTOU, concurrent request windows, idempotency keys, coupons/credits/quota/payment/invite/password-reset races and safe proof methodology with controlled accounts and reversible side effects.
version: 1.0.0
roles: [observer, assessor, validator, exploiter, static-analyst]
targets: [web, api]
tags: [race, business-logic, state-machine, toctou, idempotency, payment, quota, logic, bug-bounty]
---

# Race Conditions and State Machines

Business logic bugs are often more valuable than classic injection. They require an explicit model of the
application's state and the exact transition that is missing validation. Race conditions are one family of
state-machine failure: the check and the mutation are not atomic or the operation is not idempotent.

## 1. State-machine inventory

For each valuable feature, list:

- States: `draft`, `pending`, `verified`, `paid`, `approved`, `shipped`, `cancelled`, `refunded`,
  `active`, `suspended`, `expired`.
- Actors: anonymous, owner, member, admin, support, system/webhook.
- Transitions: which method/endpoint changes state, required preconditions, side effects (money, quota,
  credits, entitlements, notifications, object ownership).
- Shared resources: coupon codes, invites, gift cards, voucher balances, referral credits, usernames/emails,
  seats, rate counters, inventory, unique claims.
- Idempotency: is there an idempotency key, nonce, DB constraint or transaction? Can the same request replay?
- Sequential logic: can you skip a step, reorder steps, replay an old step, or invoke an endpoint in a state
  where it should be rejected?

Map the *intended* flow from UI and observed requests. Then test state transition abuse **sequentially first**:
cancel an order after refund, reuse a password-reset token, accept an invite twice, change email while pending,
downgrade/upgrade plan in the wrong order. Sequential flaws need no concurrency.

## 2. Candidate race conditions

- **TOCTOU authorization**: ownership/role check happens before the mutation; two requests with different
  sessions/roles race.
- **One-time resources**: coupon redemption, gift card, invite acceptance, reset token, verification token,
  username/email uniqueness, vote/like/claim actions.
- **Balance/quota**: spend credits/withdraw/redeem more times than available; negative quantities; concurrent
  checkout; seat limits; free-trial activation; refunds.
- **Workflow**: approve + modify, submit + delete, invite + role change, purchase + refund, order + cancel.
- **Email/account change**: verify old email while changing to new email; reset password while session active;
  MFA enable/disable race; session revocation race.
- **Uploads/processing**: convert/replace file while validation runs; quota accounting.
- **Pagination/cursor or rate-limit bypass**: non-atomic counters or missing unique constraints.

Use a **controlled test account** and a **controlled second account**; prefer read-only or reversible actions.
Never run real payments, mass withdrawals, mass invites, inventory depletion, or requests that can deny service
to other users. If a candidate requires financial impact, prove it with the smallest possible unit (e.g. 1 credit)
and stop immediately after the differential is observed.

## 3. Safe race testing method

1. Establish clean baseline state and capture exact request(s) including cookies, headers, CSRF tokens, body.
2. Determine whether the endpoint is idempotent and what the expected single-request effect is.
3. Design a **small burst** (typically 2–20 parallel requests) using a synchronized start; record every status,
   response body marker and resulting state/counter. Use a script in `shell_run` or `http_request` from
   coordinated workers; keep total requests low and paced per the request governor.
4. Compare final state to the expected single-request state:
   - Expected: one success, remaining rejected/conflict/idempotent replay.
   - Bug: multiple successes, balance/quantity exceeding limits, duplicate records, privilege/entitlement duplicates.
5. Repeat at least once to rule out flaky timing; log exact timing/concurrency and the differential.
6. Cleanup/reverse your controlled changes where the application permits; do not leave other users affected.

Concurrency tips (conceptual, adapt to the app):

- HTTP/2 multiplexing or parallel `curl`/python threads with a barrier can align requests; HTTP/1.1 keep-alive
  pipelining may also expose window differences.
- Last-byte synchronization can be useful in labs/proxies, but do not attempt destructive flooding or high-rate
  bursts against production. A few requests with a shared start time are usually enough.
- Idempotency keys: replay the same key with different bodies; generate multiple keys for the same logical action;
  omit the key; race the same key from two sessions.
- Session/cookie variants: separate sessions for account A/B, fresh CSRF tokens, duplicate headers/body params.
- Send identical logical operations with different request encodings (JSON vs form, query vs body) to hit separate
  handlers that share state.

## 4. Sequential business-logic tests

- Abbreviated flows: call step 2/3 without step 1; call finalize/confirm before verification; call cancel/refund
  after completion; replay old links/tokens.
- Parameter tampering: price, amount, quantity, discount, tax, shipping, currency, coupon, plan, role, ownerId,
  tenantId, limits, booleans (`isPaid`, `verified`), hidden fields, negative/zero values, decimals, duplicate keys.
- State/object binding: swap an object id between draft and submitted requests; use an object from another session;
  transfer ownership then act on it; use archived/deleted objects.
- Workflow bypass: direct navigation/API call to privileged step; alternative method/content-type; old API version.
- Invitation/referral: accept invite for wrong tenant/role; reuse invite; self-invite; referral self-redemption;
  coupon stacking with quantity/currency/plan changes.
- Trial/paywall: cancel/restart trial; downgrade/upgrade while payment pending; feature gate only enforced in UI.

## 5. Proof requirements

A business-logic/race finding must include:

- State-machine diagram or concise before/after state description.
- Exact request sequence including parallelization method/concurrency count when relevant.
- Observed differential: multiple successes, wrong balance/quantity, duplicate entitlement, skipped approval or
  cross-account effect, with statuses and field names (mask values/PII).
- Reproducibility (at least two runs for timing-dependent issues; note success rate).
- Impact in concrete terms (e.g., "one £10 coupon redeemed 5 times for £50 discount" using the smallest test unit)
  and cleanup confirmation.
- Evidence that the behavior is not intended (UI/docs/feature flags/expected idempotency).

Reject: UI glitches with no server state effect, theoretical race with no observed differential, scanner-only
claims, high-rate DoS-style tests, or a result that depends on unexplained timing with no reproducible state.

## 6. Tools and coordination

Use `http_request` for single-step checks, `shell_run` for small controlled concurrent scripts, `browser_network`
and `analyze_traffic` to capture the real requests/CSRF/headers, and `record_exploit_attempt` for every meaningful
attempt. Cite `skill:race-condition-state-machines` on related candidates/findings and call `skill_validate`.
Keep the Coordinator's goal state updated with the exact state transition or counter differential; never repeat
the same burst without changing the hypothesis.
