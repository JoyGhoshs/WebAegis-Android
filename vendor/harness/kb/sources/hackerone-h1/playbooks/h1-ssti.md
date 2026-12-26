# HackerOne SSTI Playbook — Server-side template injection (SSTI)

Skill id: h1-ssti | report count: 14 | tags: ssti, template-injection, server-side-template-injection, jinja, twig, freemarker, velocity
Description: Disclosed-report playbook for SSTI: template-context detection, arithmetic/marker proof and safe read-only escalation.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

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

Related WebAegis skills: file-upload-lfi-rce-ssti-safe, bb-injection, h1-rce
