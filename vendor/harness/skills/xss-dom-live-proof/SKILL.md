---
name: xss-dom-live-proof
description: Find XSS sources/sinks and prove reflection/execution with harmless markers using browser evidence.
roles: static-analyst, observer, assessor, validator
targets: web
tags: xss, dom, client-side
---

# XSS / DOM XSS Live Proof

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Trace sources (query/hash/location/storage/postMessage/API fields) into sinks (innerHTML/eval/script/attribute/URL handlers).
2. Verify context and input encoding; prefer DOM/browser proof with a harmless unique marker.
3. Use browser_open/eval to set marker state, observe document.title/DOM/console change; capture screenshot/DOM evidence.
4. Check stored flows through forms/API with controlled test account; test CSP/trusted types/global gadgets only when relevant.
5. Prove impact (e.g., session token theft in controlled environment, privileged action) without touching real users.
6. Submit with URL/payload marker and browser proof evidence.

## Required evidence
- Source→sink file:line or HTML/DOM evidence
- Exact URL/parameter/body and harmless marker
- Browser proof: title/DOM/console change, screenshot or marker status

## Reject / suppress
- Self-XSS without delivery vector
- Unencoded reflection without executable context
- Raw reflected payload dumps without proof
- Missing CSP without XSS

## Sources / attribution
- Claude-BugHunter hunt-xss / hunt-dom (methodology reference)
- OWASP WSTG
- PortSwigger Web Security Academy
