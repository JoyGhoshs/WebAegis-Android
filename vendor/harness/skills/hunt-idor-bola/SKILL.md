---
name: hunt-idor-bola
description: Find, evidence and prove broken object-level authorization with two-account or adjacent-object differential checks.
roles: static-analyst, observer, assessor, validator
targets: api, web
tags: idor, bola, access-control, api
---

# IDOR / BOLA Hunting

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Map all object references: path/query/body ids (numeric, uuid, slug, org_id, account_id, user_id, order_id, invoice_id, tenant_id).
2. Capture own object ids from list/search/profile responses and JS bundles; establish user A and user B (or one controlled neighbour id).
3. Replay the same request with user A session against user B object using GET first; compare status, length and response field names (never dump PII).
4. Test write methods (PUT/PATCH/DELETE) only on objects owned by the controlled test account; avoid destructive actions on real data.
5. Try adjacent ids, leaked ids, GraphQL object ids, old API versions and shadow/internal endpoints for missing authorization.
6. Record exact request/response evidence, session role, object ownership and diff; submit candidate or verified finding with evidence refs.

## Required evidence
- Exact endpoint path and method with object id parameter
- Session context: attacker role/session and expected vs observed access
- Response diff summary: status/content-type/field names/length (mask values)
- Proof type: two-account or controlled adjacent-object check; no enumeration

## Reject / suppress
- Static-only id guess without a concrete object endpoint and parameter
- UI-only role gate with no server-side request evidence
- Wildcard or unrelated endpoint not reachable by the tested session
- Raw victim PII or bulk enumeration

## Sources / attribution
- Claude-BugHunter hunt-idor (methodology reference)
- NoorQureshi/security-skills api-bola (MIT)
- OWASP API1:2023 / API5:2023
