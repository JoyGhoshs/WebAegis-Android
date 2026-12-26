---
name: h1-authorization
description: Disclosed-report playbook for authorization bypass/BFLA/privilege escalation: role matrices, admin/internal endpoint access and boundary proofs.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: authorization, authz, bfla, access-control, privilege-escalation, forced-browsing, admin-bypass
---
# HackerOne Authorization Playbook — Authorization bypass, BFLA and privilege escalation

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 1839 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-authorization and evidence references.

## When to use
- When the target surface or candidate matches authorization bypass, bfla and privilege escalation (authorization, authz, bfla, access-control, privilege-escalation, forced-browsing); read similar case studies and apply the workflow.

## Workflow
1. Map roles, tenants, permissions and privileged functions (admin panels, internal routes, user/role management, billing, exports, approvals).
2. Create/obtain two controlled accounts at different privilege levels (low-priv user vs admin or two tenants) and record baseline access.
3. Test function-level authorization: direct requests to admin/internal endpoints, method/verb bypass, path normalization/case/extension tricks, header/role spoofing and API version gaps.
4. Test object/tenant boundaries and role mutation via mass assignment, GraphQL mutations, invitation/team flows and legacy routes.
5. Verify forced browsing/UI-hidden endpoints with server-side requests; compare low-priv vs admin responses (status, fields, actions).
6. Prove unauthorized access to a privileged function or another tenant/role capability with before/after request evidence; avoid destructive admin actions.
7. Submit with skillId h1-authorization with endpoint, role context and response/action proof.

## High-value patterns from disclosed reports
- Low-priv user calling admin/internal endpoints; hidden admin routes in JS bundles and API docs.
- BFLA via method override, path normalization, trailing slash/case, alternate API versions and legacy endpoints.
- Role/tenant mass assignment, privilege field tampering and invitation/team role escalation.
- Header/claim-based authorization bypass (X-User-Id, X-Role, internal headers, JWT claim confusion).
- Forced browsing to unpublished admin/management interfaces.
- Tenant isolation gaps and cross-organisation resource access (see also h1-idor); GraphQL/REST mutation authorization missing on high-privilege actions.

## Required evidence
- Exact endpoint/method and role/session context of attacker.
- Expected privilege boundary vs observed unauthorized access/action.
- Request/response diff (status, field names, action performed) on controlled data.
- No destructive admin actions or real-user harm.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-authorization and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- UI-only hidden button without server-side access proof.
- Static route guesses that return 404/403 with no bypass.
- Self-role change that is by-design for your own account.
- Speculative privilege gain or destructive admin operations.

## Top disclosed HackerOne reports (24 of 1839)
- [1922 upvotes, $0] [Email Confirmation Bypass in myshop.myshopify.com that Leads to Full Privilege Escalation to Any Shop Owner by Taking Advantage of the Shopify SSO](https://hackerone.com/reports/791775) — Shopify
- [989 upvotes, $35,000] [Account Takeover via Password Reset without user interactions](https://hackerone.com/reports/2293343) — GitLab · Improper Access Control - Generic
- [894 upvotes, $0] [\[Part II\] Email Confirmation Bypass in myshop.myshopify.com that Leads to Full Privilege Escalation](https://hackerone.com/reports/796808) — Shopify
- [762 upvotes, $11,000] [Exfiltrate and mutate repository and project data through injected templated service](https://hackerone.com/reports/446585) — GitLab · Improper Access Control - Generic
- [671 upvotes, $0] [Email address of any user can be queried on Report Invitation GraphQL type when username is known](https://hackerone.com/reports/792927) — HackerOne · Improper Authorization
- [638 upvotes, $20,000] [Getting all the CD keys of any game](https://hackerone.com/reports/391217) — Valve · Improper Access Control - Generic
- [637 upvotes, $0] [Ability to reset password for account](https://hackerone.com/reports/322985) — Upserve · Improper Access Control - Generic
- [565 upvotes, $0] [Request smuggling on admin-official.line.me could lead to account takeover](https://hackerone.com/reports/740037) — LY Corporation · HTTP Request Smuggling
- [562 upvotes, $0] [Publicly accessible Continuous Integration Tool](https://hackerone.com/reports/313457) — Snapchat · Improper Access Control - Generic
- [559 upvotes, $0] [Email Confirmation Bypass in your-store.myshopify.com which leads to privilege escalation](https://hackerone.com/reports/910300) — Shopify · Privilege Escalation
- [553 upvotes, $0] [Privilege Escalation From user to SYSTEM via unauthenticated command execution](https://hackerone.com/reports/544928) — Ubiquiti Inc. · Command Injection - Generic
- [527 upvotes, $0] [Shopify Stocky App OAuth Misconfiguration](https://hackerone.com/reports/740989) — Shopify · Privilege Escalation
- [509 upvotes, $0] [One-click account hijack for anyone using Apple sign-in with Reddit, due to response-type switch + leaking href to XSS on www.redditmedia.com](https://hackerone.com/reports/1567186) — Reddit · Improper Access Control - Generic
- [493 upvotes, $0] [Able to Become Admin for Any LINE Official Account](https://hackerone.com/reports/698579) — LY Corporation · Privilege Escalation
- [457 upvotes, $12,000] [Project Template functionality can be used to copy private project data, such as repository, confidential issues, snippets, and merge requests](https://hackerone.com/reports/689314) — GitLab · Privilege Escalation
- [440 upvotes, $750] [Reset password link sent over unsecured http protocol](https://hackerone.com/reports/1888915) — Mattermost · Improper Access Control - Generic
- [412 upvotes, $0] [Full account takeover](https://hackerone.com/reports/314808) — Reverb.com · Improper Access Control - Generic
- [398 upvotes, $0] [Read-only application can publish/delete fleets](https://hackerone.com/reports/1032468) — X / xAI · Privilege Escalation
- [374 upvotes, $8,000] [Cross-organization data access in city-mobil.ru](https://hackerone.com/reports/863983) — Mail.ru · Improper Access Control - Generic
- [372 upvotes, $0] [H1514 Ability to MiTM Shopify PoS Session to Takeover Communications](https://hackerone.com/reports/423467) — Shopify · Business Logic Errors
- [351 upvotes, $0] [Attacker is able to access commit title and team member comments which are supposed to be private](https://hackerone.com/reports/502593) — GitLab · Improper Access Control - Generic
- [346 upvotes, $0] [Private list members disclosure via GraphQL](https://hackerone.com/reports/885539) — X / xAI · Improper Access Control - Generic
- [340 upvotes, $0] [\[ RCE \] Through stopping the redirect in /admin/* the attacker able to bypass Authentication And Upload Malicious File](https://hackerone.com/reports/683957) — Mail.ru · Improper Access Control - Generic
- [311 upvotes, $1,000] [\[Razer Pay Mobile App\] Broken access control allowing other user's bank account to be deleted](https://hackerone.com/reports/757095) — Razer · Improper Authorization
- ... 1815 more in reports.md (use skill_read {id:"h1-authorization", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 1839 report(s) mapped to this class
- Related WebAegis skill: api-authz-deep-matrix
- Related WebAegis skill: 401-403-bypass-techniques
- Related WebAegis skill: h1-idor
- Related WebAegis skill: h1-api
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
