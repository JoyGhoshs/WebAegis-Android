---
name: ssrf-open-redirect-safe
description: Validate server-side URL fetch and redirect parameters with controlled in-scope canaries and safe proof.
roles: static-analyst, observer, assessor, validator, developer
targets: web, api
tags: ssrf, redirect, network
---

# SSRF & Open Redirect Validation

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Identify URL/host/path/callback/webhook/proxy parameters from traffic, JS, Swagger or error messages.
2. Use controlled in-scope or benign canary destinations; verify server-side fetch via response difference/DNS/log callback; do not hit internal metadata or unrelated systems without authorization.
3. Test redirect/return/next/url parameters with an allowed canary domain; observe Location/redirect behavior with redirects disabled.
4. Check chaining potential (OAuth redirect_uri, SSRF to internal service) only within authorized scope.
5. Capture request/response/canary evidence and exact parameter.

## Required evidence
- Exact endpoint/parameter/payload
- Canary/redirect evidence (status, Location, callback log/response difference)
- Scope/authorization context

## Reject / suppress
- Blind redirect without Location/effect proof
- SSRF only to external arbitrary hosts with no security impact
- Internal metadata/private service probes outside authorization
- Open redirect without consequence considered against program policy

## Sources / attribution
- SSRF/redirect methodology references (HackTricks/PayloadsAllTheThings/OWASP WSTG)
- Claude-BugHunter hunt-ssrf / hunt-open-redirect (methodology reference)
