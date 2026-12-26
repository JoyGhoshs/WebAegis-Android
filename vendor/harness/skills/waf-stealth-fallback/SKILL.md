---
name: waf-stealth-fallback
description: Respond to 403/406/429/challenge/WAF blocks with stealth variations, browser fallback and alternate routes without brute force.
roles: coordinator, observer, assessor, validator, developer
targets: web, api
tags: waf, stealth, blocked, resilience
---

# WAF / Block-Fallback Playbook

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Detect block type via tech_profile/WAF status and exact responses; log status/body snippet and attempted request on blackboard.
2. Vary realistic User-Agent/Accept-Language/Referer/Sec-Fetch headers via http_request; switch to browser tools for JS challenges.
3. Vary method/content-type/parameter encoding/casing/whitespace/duplicate params, API version/shadow route, session/account, slow pacing.
4. Research provider-specific bypasses with kb_search/web_search; never brute force or DoS.
5. Replan around blocked surfaces; record coverage gap if unresolved.

## Required evidence
- Exact blocked response/status + WAF headers/signature
- Attempts made and result of each variation
- Unblocked proof response if validation succeeds

## Reject / suppress
- Brute-force/high-rate attempts
- Bypass claims without a successful response
- Destructive WAF evasion

## Sources / attribution
- WebAegis stealth playbook
- Claude-BugHunter hunt-misc/waf notes (methodology reference)
- OWASP WSTG
