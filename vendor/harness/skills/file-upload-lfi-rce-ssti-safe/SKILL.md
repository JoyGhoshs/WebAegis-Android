---
name: file-upload-lfi-rce-ssti-safe
description: Validate file upload, path traversal, template injection and command injection with harmless safe markers.
roles: static-analyst, observer, assessor, validator, developer, reviewer
targets: web, api
tags: upload, lfi, rce, ssti, cdve
---

# Upload / LFI / RCE / SSTI Safe Validation

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Identify upload handlers, path parameters, template inputs, command-like parameters and version/CVE leads.
2. For upload: test content-type/extension/filename bypass with a harmless marker file in an isolated test area; verify accessibility without executing destructive payloads.
3. For LFI/traversal: use harmless relative traversal to a known safe file within authorized scope; do not extract secrets beyond proof.
4. For SSTI: use arithmetic markers (e.g., 7*7) to prove evaluation; avoid OS commands unless necessary and safe.
5. For RCE: use harmless echo/time markers only; never run destructive commands; prefer safe-harbor scripts.
6. Capture exact request/response, marker, file path and impact; submit findings.

## Required evidence
- Exact endpoint/parameter/filename/payload marker
- Response proof (marker string, file accessible, evaluated expression, timing delta)
- Controlled test artifact and scope context

## Reject / suppress
- Destructive payloads or reverse shells
- Unverified scanner output
- Blind claims without marker/time confirmation
- Sensitive file exfiltration beyond minimum proof

## Sources / attribution
- Claude-BugHunter hunt-file-upload/hunt-lfi/hunt-ssti/hunt-rce (methodology reference)
- PayloadsAllTheThings (reference)
- OWASP WSTG
