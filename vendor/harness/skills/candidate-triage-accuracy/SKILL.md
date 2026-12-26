---
name: candidate-triage-accuracy
description: Strict accuracy gate: reject unnecessary/noise/duplicate/unproven candidates and ensure reproducible proof artifacts.
roles: coordinator, static-analyst, assessor, validator, reviewer, judge
targets: web, api, cve
tags: triage, accuracy, supervision, proof
---

# Candidate Triage & Accuracy Gate

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Review candidate evidence refs (file/line/snippet or endpoint/response) and concrete live test; reject hygiene/info-only/speculation/duplicates.
2. Require proof plan: exact steps, required accounts/roles, expected marker/status, contradiction/control.
3. For valid candidates verify proof artifact exists (request/response, DOM marker, two-account diff, safe PoC output + live confirmation).
4. Use skill_validate/verify_cve/candidate supervisor; record rejection reasons and coverage gaps.
5. Never inflate severity or claim untested impact; preserve masked secrets/PII per WebAegis policy.

## Required evidence
- Candidate id/title, evidence reference, reject/keep reason
- Proof artifact reference and reproducible steps
- Supervisor/Judge verdict trail

## Reject / suppress
- Informational/missing headers/version disclosure only
- Best-practice without exploit
- Self-XSS/no delivery
- Scanner output unvalidated
- Theoretical/untested chains
- Duplicate of kept/valid finding

## Sources / attribution
- Sequester-AG/bug-bounty-triage (MIT; adapted to WebAegis masking policy)
- Claude-BugHunter triage-validation/evidence-hygiene (methodology reference)
- WebAegis Supervisor/Judge rules
