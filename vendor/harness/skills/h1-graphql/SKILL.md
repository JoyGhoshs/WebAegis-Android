---
name: h1-graphql
description: Disclosed-report playbook for GraphQL: introspection/schema mapping, field/mutation authz, IDOR via node IDs and abuse-aware proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: api, web
tags: graphql, graphql-api, introspection, field-authorization, global-id, batching
---
# HackerOne GraphQL Playbook — GraphQL introspection, authz and abuse

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 74 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-graphql and evidence references.

## When to use
- When the target surface or candidate matches graphql introspection, authz and abuse (graphql, graphql-api, introspection, field-authorization, global-id, batching); read similar case studies and apply the workflow.

## Workflow
1. Locate GraphQL endpoints and clients; try introspection and schema/field suggestions when introspection is disabled; inspect JS queries/mutations and persisted queries.
2. Map queries/mutations/subscriptions, arguments and object types; identify sensitive fields and admin-only mutations.
3. Test per-field/per-mutation authorization with unauthenticated and low-privilege sessions; compare admin/user responses and error messages.
4. Test object authorization: global/node IDs, aliases, nested connections, batch queries and mutation inputs referencing other objects.
5. Test abuse classes: alias-based brute force (bounded), query depth/complexity (minimal), batching bypass of rate limits, CSRF via GET, field suggestions and error leakage.
6. Use controlled accounts/objects; avoid data dumps, unbounded queries or DoS.
7. Submit with skillId h1-graphql with the exact query/mutation, endpoint, auth context and response diff.

## High-value patterns from disclosed reports
- Missing field-level authorization on sensitive fields; admin mutations callable by normal users.
- IDOR via global IDs/node() and nested connection fields; mutations updating/deleting other users' objects.
- Introspection disabled but field suggestion/error messages leak schema; GraphQL Playground/GraphiQL exposed.
- Alias-based enumeration/rate-limit bypass and batching; query complexity abuse (minimal).
- Persisted-query/operation confusion and CSRF via GET content-type.
- Hidden/internal mutations discovered in JS bundles and old API versions; error messages revealing stack traces/DB state; WebSocket subscription auth bypass.

## Required evidence
- Exact GraphQL endpoint and full query/mutation (with variables).
- Auth/session context and expected authorization boundary.
- Response diff/status/error and field names; masked values.
- Impact proof (unauthorized data/action) using controlled objects.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-graphql and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Introspection enabled alone with no sensitive schema or authorization finding.
- Speculative schema fields without executed queries.
- Bulk data dumping or DoS query load.
- Client-only field hiding with server checks intact.

## Top disclosed HackerOne reports (24 of 74)
- [1033 upvotes, $0] [Confidential data of users and limited metadata of programs and reports accessible via GraphQL](https://hackerone.com/reports/489146) — HackerOne · Information Disclosure
- [671 upvotes, $0] [Email address of any user can be queried on Report Invitation GraphQL type when username is known](https://hackerone.com/reports/792927) — HackerOne · Improper Authorization
- [395 upvotes, $0] [IDOR - Delete all Licenses and certifications from users account using CreateOrUpdateHackerCertification GraphQL query](https://hackerone.com/reports/2122671) — HackerOne · Insecure Direct Object Reference (IDOR)
- [361 upvotes, $12,000] [Unauthenticated RCE in Taskcluster web-server via GraphQL filter argument (sift $where)](https://hackerone.com/reports/3782701) — Mozilla · Code Injection
- [346 upvotes, $0] [Private list members disclosure via GraphQL](https://hackerone.com/reports/885539) — X / xAI · Improper Access Control - Generic
- [295 upvotes, $25,000] [Disclosing PolicyPageAssetGroup in Private Programs via /graphql `gid://hackerone/PolicyPageAssetGroupsIndex::PolicyPageAssetGroup/{id}`](https://hackerone.com/reports/1618347) — HackerOne
- [261 upvotes, $3,000] [SSRF in graphQL query (pwapi.ex2b.com)](https://hackerone.com/reports/1864188) — EXNESS · Server-Side Request Forgery (SSRF)
- [198 upvotes, $0] [Github Apps can use Scoped-User-To-Server Tokens to Obtain Full Access to User's Projects in Project V2 GraphQL api](https://hackerone.com/reports/1711938) — GitHub · Improper Access Control - Generic
- [187 upvotes, $5,000] [IDOR on GraphQL queries BillingDocumentDownload and BillDetails](https://hackerone.com/reports/2207248) — Shopify · Insecure Direct Object Reference (IDOR)
- [185 upvotes, $0] [DOS via Mutation Aliasing in GraphQL Account Recovery Phone Number Verification API](https://hackerone.com/reports/3287208) — HackerOne
- [178 upvotes, $0] [Disclosure of `payment_transactions` for programs via GraphQL query](https://hackerone.com/reports/707433) — HackerOne · Information Disclosure
- [174 upvotes, $0] [SQL injection in GraphQL endpoint through embedded_submission_form_uuid parameter](https://hackerone.com/reports/435066) — HackerOne · SQL Injection
- [173 upvotes, $0] [GraphQL AdminGenerateSessionPayload is leaked to staff with no permission](https://hackerone.com/reports/898528) — Shopify
- [157 upvotes, $2,000] [Undocumented `fileCopy` GraphQL API](https://hackerone.com/reports/981472) — Shopify · Improper Access Control - Generic
- [146 upvotes, $2,500] [Team object in GraphQL disclosed private_comment](https://hackerone.com/reports/978143) — HackerOne · Information Disclosure
- [144 upvotes, $0] [Bug in GraphQL and API integration leads to limited user address disclosure](https://hackerone.com/reports/473742) — Starbucks · Improper Access Control - Generic
- [142 upvotes, $2,500] [Unauthorized user can obtain `report_sources` attribute through Team GraphQL object](https://hackerone.com/reports/770209) — HackerOne · Information Disclosure
- [138 upvotes, $2,500] [Private program disclosure via `vpn_suspended` GraphQL query](https://hackerone.com/reports/715192) — HackerOne · Information Disclosure
- [107 upvotes, $2,500] [GraphQL field on Team node can be used to determine if External Program runs invite-only program](https://hackerone.com/reports/877642) — HackerOne · Information Disclosure
- [93 upvotes, $2,500] [Team object in GraphQL disclosed total number of whitelisted hackers](https://hackerone.com/reports/342978) — HackerOne · Information Disclosure
- [84 upvotes, $0] [Cross-Tenant IDOR ( graphql `AddRulesToPixelEvents` query ) allowing to add, update, and delete rules of any Pixel events on the platform](https://hackerone.com/reports/984965) — TikTok · Insecure Direct Object Reference (IDOR)
- [81 upvotes, $0] [Private information exposed through GraphQL filters](https://hackerone.com/reports/645299) — HackerOne · Information Disclosure
- [80 upvotes, $0] [Insecure Direct Object Reference (IDOR) in GraphQL deleteProfileImages Mutation](https://hackerone.com/reports/2968039) — Autodesk · Insecure Direct Object Reference (IDOR)
- [76 upvotes, $500] [Unauthenticated GraphQL access by prepending __schema to private operations](https://hackerone.com/reports/3452015) — Enjin · Authentication Bypass
- ... 50 more in reports.md (use skill_read {id:"h1-graphql", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 74 report(s) mapped to this class
- Related WebAegis skill: graphql-audit
- Related WebAegis skill: graphql-shadow-api
- Related WebAegis skill: api-authz-deep-matrix
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
