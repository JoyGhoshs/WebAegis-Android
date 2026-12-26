---
name: api-secret-exposure-triage
description: Triage masked API-key regex signals and embedded secrets with context, validity and impact before submitting candidates.
roles: static-analyst, assessor, validator
targets: web, api
tags: secrets, api-key, regex, exposure
---

# API Key / Secret Exposure Triage

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Inspect api_key_signals and original artifact context; verify the matched string is a real secret/credential, not example/placeholder/test/dummy/publishable key.
2. Check whether the secret is actually delivered to clients, in source maps, API responses or accessible config; confirm provider/pattern.
3. Do not print raw values; use masked value/hash and cite file:line or endpoint.
4. Validate only with safe read-only checks when authorized; never mutate, enumerate or probe third-party accounts beyond authorization.
5. Assess scope/impact (which service/permissions/tenant) and chain with client-side issues if relevant.
6. Submit candidate with masked evidence; Assessor proves live impact and submits verified only with safe proof.

## Required evidence
- Masked value + pattern ID + hash + source file/line or endpoint
- Context proving real secret vs placeholder
- Impact/scope reasoning; safe validation evidence if performed

## Reject / suppress
- Placeholder/example/test/dummy values
- Publishable/public keys with no secret exposure
- Raw unmasked secrets in reports/blackboard
- Regex match without delivered-asset context or impact
- Duplicate of existing secret finding

## Sources / attribution
- System00-Security/API-Key-regex (curated patterns; attribution retained)
- WebAegis secrets analyzer
- bug-bounty-triage auto-reject list (MIT)
