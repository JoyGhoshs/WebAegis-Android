---
name: h1-ssti
description: Disclosed-report playbook for SSTI: template-context detection, arithmetic/marker proof and safe read-only escalation.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: ssti, template-injection, server-side-template-injection, jinja, twig, freemarker, velocity
---
# HackerOne SSTI Playbook — Server-side template injection (SSTI)

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 14 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-ssti and evidence references.

## When to use
- When the target surface or candidate matches server-side template injection (ssti) (ssti, template-injection, server-side-template-injection, jinja, twig, freemarker); read similar case studies and apply the workflow.

## Workflow
1. Find template-rendered inputs: names, email/notification templates, PDF/invoice generation, preview endpoints, error pages, custom fields, translation/lang files and user-controlled templates.
2. Send context-appropriate arithmetic markers ({{7*7}}, ${7*7}, <%= 7*7 %>, #{7*7}) to identify engine and evaluation.
3. Confirm evaluation via unique arithmetic/marker output; classify the engine/context before further payloads.
4. Prove impact with a safe read-only expression (product/version info or benign file marker); avoid OS command execution unless required and within safe-harbor.
5. Test variants: template injection via stored fields rendered in admin/email/PDF, header/error reflections, double evaluation and sandbox escapes.
6. Capture exact endpoint, payload and evaluated response marker.
7. Submit with skillId h1-ssti with payload, engine fingerprint and evaluated marker.

## High-value patterns from disclosed reports
- Arithmetic probe reflection/evaluation in HTML, email, PDF, error pages and API fields.
- Engine-specific gadget chains: Jinja2/Twig/Freemarker/Velocity/Handlebars/ERB with read-only version/file probes.
- Stored SSTI rendered in admin/email/invoice/export templates.
- Sandbox escape gadgets and context-specific delimiters/encoding bypasses.
- Template injection via filename/metadata/translation strings.
- SSTI to RCE chain only with harmless marker and safe-harbor constraints; WAF bypass with alternate delimiters/encoding.

## Required evidence
- Exact endpoint/field and payload used.
- Evaluated response marker (arithmetic result or safe read-only output) proving server-side evaluation.
- Engine fingerprint and injection context.
- No destructive commands; minimal read-only proof.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-ssti and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Reflected template syntax without evaluation.
- Client-side template (Angular/Vue) confusion with server-side evaluation.
- Destructive commands or full RCE shells without need.
- Scanner-only detection without an evaluated marker.

## Top disclosed HackerOne reports (14 of 14)
- [409 upvotes, $0] [H1514 Server Side Template Injection in Return Magic email templates?](https://hackerone.com/reports/423541) — Shopify · Code Injection
- [152 upvotes, $2,000] [Path traversal, SSTI and RCE on a MailRu acquisition](https://hackerone.com/reports/536130) — Mail.ru · Code Injection
- [122 upvotes, $0] [Urgent: Server side template injection via Smarty template allows for RCE](https://hackerone.com/reports/164224) — Unikrn · Code Injection
- [64 upvotes, $0] [Reflected XSS and Server Side Template Injection in all HubSpot CMSes](https://hackerone.com/reports/399462) — HubSpot Inactive
- [47 upvotes, $0] [Unrestricted File System Access via Twig Template Injection on dev-ucrm-billing-demo.ubnt.com](https://hackerone.com/reports/301406) — Ubiquiti Inc.
- [29 upvotes, $0] [Python : Add query to detect Server Side Template Injection](https://hackerone.com/reports/944359) — GitHub Security Lab
- [28 upvotes, $0] [Server Side Template Injection on Name parameter during Sign Up process](https://hackerone.com/reports/1104349) — Glovo · Code Injection
- [25 upvotes, $0] [SSTI leads to Command injection](https://hackerone.com/reports/3584149) — curl · Command Injection - Generic
- [13 upvotes, $2,300] [\[Ruby\]: Server Side Template Injection](https://hackerone.com/reports/1928279) — GitHub Security Lab
- [8 upvotes, $0] [Server-side Template Injection in lodash.js](https://hackerone.com/reports/904672) — Node.js third-party modules · Code Injection
- [8 upvotes, $0] [CodeQL query to detect Server-Side Template Injections (JavaScript)](https://hackerone.com/reports/894872) — GitHub Security Lab
- [7 upvotes, $0] [Self-DoS due to template injection via email field in password reset form on access.acronis.com](https://hackerone.com/reports/1265344) — Acronis
- [5 upvotes, $0] [Server-side template injection at ujs test server](https://hackerone.com/reports/942103) — Ruby on Rails · Command Injection - Generic
- [4 upvotes, $0] [Java : Add query to detect Server Side Template Injection (SSTI)](https://hackerone.com/reports/1490372) — GitHub Security Lab

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 14 report(s) mapped to this class
- Related WebAegis skill: file-upload-lfi-rce-ssti-safe
- Related WebAegis skill: bb-injection
- Related WebAegis skill: h1-rce
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
