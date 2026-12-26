---
name: business-logic-tampering
description: Test price/role/plan/quantity/hidden-field tampering, mass assignment and workflow bypass with controlled data.
roles: static-analyst, observer, assessor, validator
targets: web, api
tags: logic, mass-assignment, tampering, price
---

# Business Logic & Parameter Tampering

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Map business rules and client-trusted fields from JS/traffic/forms (price, amount, total, role, plan, coupon, quantity, status, owner, credits).
2. Replay observed requests changing one field at a time (role/plan/price/quantity/hidden/mass assignment); compare server response and real effect.
3. Test workflow steps out of order, replay/duplicate, negative/zero/overflow values, currency/rounding, coupon stacking within test accounts.
4. Confirm server-side enforcement vs client-side gating with second role/account; avoid real payments or irreversible actions.
5. Capture before/after state and exact request/response evidence showing impact.

## Required evidence
- Exact request body/parameters changed and baseline vs tampered response
- Observed side effect (order/plan/credit/role field) with controlled data
- Role/account context and business-rule explanation

## Reject / suppress
- Client-only gate with no server effect
- Price/role field present but server rejects/ignores with no impact
- Speculative coupon/price guesses without a request

## Sources / attribution
- Claude-BugHunter hunt-business-logic (methodology reference)
- NoorQureshi api-mass-assignment (MIT)
- OWASP WSTG
