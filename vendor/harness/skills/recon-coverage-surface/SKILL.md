---
name: recon-coverage-surface
description: Drive agent-led recon and maintain coverage across routes, parameters, auth states and vulnerability classes.
roles: coordinator, observer, static-analyst, assessor, validator
targets: web, api
tags: recon, coverage, planning
---

# Agentic Recon & Coverage Planning

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Consume evidence store + brief: pages/scripts/API docs/forms/traffic/auth hints/tech profile/previous target memory.
2. Map routes/APIs/auth states/roles/parameters; mark untested surfaces in coverage_status.
3. Use tools: browser_open/click/fill_form/network, http_request, katana/ffuf/nuclei/whatweb, analyze_traffic, gf_filter, tech_profile, skill_list/skill_apply.
4. Prioritize uncovered high-value classes (IDOR/BOLA/BFLA, auth, XSS, API data, logic, CVE) with concrete evidence refs; replan around WAF blockers.
5. Write compact recon notes and coverage gaps to blackboard; no speculative candidates.

## Required evidence
- Routes/endpoints/params/forms discovered with source
- Auth/session states and roles tested
- Coverage gaps ranked by expected impact

## Reject / suppress
- Unbounded recon with no evidence or test target
- Repeating already-covered routes
- Candidates without concrete artifact/endpoint evidence

## Sources / attribution
- transilienceai/communitytools reconnaissance (MIT)
- Claude-BugHunter web2-recon/recon-scope-triage (methodology reference)
- OWASP WSTG
