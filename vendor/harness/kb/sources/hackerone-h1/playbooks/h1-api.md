# HackerOne REST API Playbook — REST API surface, authz and excessive data exposure

Skill id: h1-api | report count: 348 | tags: api, rest-api, api-security, excessive-data-exposure, mass-assignment, api-version
Description: Disclosed-report playbook for REST APIs: endpoint discovery, missing auth, excessive data exposure, mass assignment and version bypasses.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

## Workflow
1. Discover API surface from Swagger/OpenAPI docs, JS bundles, captured traffic, mobile configs and endpoint wordlists; map method, auth requirement, version and object model per route.
2. Test authentication/authorization per endpoint: unauthenticated access, low-privilege vs admin roles, cross-tenant object access, hidden/internal routes and admin prefixes.
3. Inspect responses for excessive data exposure (PII, internal fields, tokens, debug metadata) and mass assignment (extra/unknown fields accepted on create/update).
4. Test method/version/content-type shifts: GET/POST/PUT/PATCH override, v1 vs v2/v3 gaps, JSON vs form, alternate paths, trailing slash/case/dot segments.
5. Use pagination/filter/sort parameters and batch endpoints for object enumeration only in a controlled minimal way; avoid bulk dumps.
6. Prove concrete impact with exact requests/responses and field names/statuses; mask sensitive values.
7. Submit with skillId h1-api with endpoint, method, auth context, response diff and impact.

## High-value patterns from disclosed reports
- Unauthenticated/weakly authenticated endpoints, admin endpoints reachable by user tokens, API docs exposing internal routes.
- Excessive data exposure: response returns other users' emails/phones/tokens/internal flags not shown in UI.
- Mass assignment/extra JSON fields mutating role/is_admin/verified/plan/balance.
- API version gaps (v1 vulnerable, v2 fixed) and legacy/zombie endpoints in JS bundles.
- BOLA/BFLA on REST resources and nested resources; batch/bulk endpoints missing per-item checks.
- Method override/tunneling, content-type confusion, CORS misconfiguration with credentials, pagination/search/filter injection and unbounded export endpoints.

## Required evidence
- Exact endpoint, HTTP method and auth/session context.
- Request/response diff: status, content-type, field names/length (masked values).
- Expected authorization boundary vs observed behavior.
- Evidence of concrete impact (data exposure/privilege/state change).

## Reject / suppress
- Scanner-only endpoint list without a proof request.
- Public/non-sensitive API data with no boundary violation.
- UI-only access differences without server-side authorization evidence.
- Bulk enumeration or dumping user data.

## Top disclosed HackerOne reports (20 of 348)
- [1191 upvotes, $25,000] [Exposed Kubernetes API - RCE/Exposed Creds](https://hackerone.com/reports/455645) — Snapchat · OS Command Injection
- [739 upvotes, $0] [JumpCloud API Key leaked via Open Github Repository.](https://hackerone.com/reports/716292) — Starbucks · Use of Hard-coded Credentials
- [458 upvotes, $39,999.99] [\[Pre-Submission\]\[H1-4420-2019\] API access to Phabricator on code.uberinternal.com from leaked certificate in git repo](https://hackerone.com/reports/591813) — Uber · Insecure Storage of Sensitive Information
- [440 upvotes, $0] [Flickr Account Takeover using AWS Cognito API](https://hackerone.com/reports/1342088) — Flickr · Improper Authentication - Generic
- [405 upvotes, $0] [Denial of service to WP-JSON API by cache poisoning the CORS allow origin header](https://hackerone.com/reports/591302) — Automattic · Uncontrolled Resource Consumption
- [344 upvotes, $6,000] [Blind SSRF to internal services in matrix preview_link API](https://hackerone.com/reports/1960765) — Reddit · Server-Side Request Forgery (SSRF)
- [236 upvotes, $0] [Blind SQLi leading to RCE, from Unauthenticated access to a test API Webservice](https://hackerone.com/reports/592400) — Starbucks · SQL Injection
- [228 upvotes, $0] [Google API key leaked to Public](https://hackerone.com/reports/1065041) — FetLife · Information Disclosure
- [198 upvotes, $0] [Github Apps can use Scoped-User-To-Server Tokens to Obtain Full Access to User's Projects in Project V2 GraphQL api](https://hackerone.com/reports/1711938) — GitHub · Improper Access Control - Generic
- [185 upvotes, $0] [DOS via Mutation Aliasing in GraphQL Account Recovery Phone Number Verification API](https://hackerone.com/reports/3287208) — HackerOne
- [172 upvotes, $375] [\[IDOR\] API endpoint leaking sensitive user information](https://hackerone.com/reports/723118) — Razer · Improper Access Control - Generic
- [167 upvotes, $0] [Unauthorized Access to TikTok Account \[Private Videos\] via API Endpoint](https://hackerone.com/reports/2868084) — TikTok · Insecure Direct Object Reference (IDOR)
- [157 upvotes, $2,000] [Undocumented `fileCopy` GraphQL API](https://hackerone.com/reports/981472) — Shopify · Improper Access Control - Generic
- [150 upvotes, $0] [Banned user still has access to their deleted account via HackerOne's API using their API key](https://hackerone.com/reports/1577940) — HackerOne · Improper Access Control - Generic
- [148 upvotes, $0] [Public and secret api key leaked in JavaScript source](https://hackerone.com/reports/983331) — Stripo Inc · Cleartext Storage of Sensitive Information
- [144 upvotes, $0] [Bug in GraphQL and API integration leads to limited user address disclosure](https://hackerone.com/reports/473742) — Starbucks · Improper Access Control - Generic
- [140 upvotes, $0] [Disclose any user's private email through API](https://hackerone.com/reports/196655) — HackerOne · Information Disclosure
- [135 upvotes, $0] [Yet Another OTP code Leaked in the API Response](https://hackerone.com/reports/2635315) — MTN Group · Improper Authentication - Generic
- [134 upvotes, $6,000] [Apache Flink RCE via GET jar/plan API Endpoint](https://hackerone.com/reports/1418891) — Aiven Ltd · Command Injection - Generic
- [130 upvotes, $7,000] [Git flag injection - Search API with scope 'blobs'](https://hackerone.com/reports/682442) — GitLab · Command Injection - Generic

Related WebAegis skills: api-authz-deep-matrix, api-noauth-hunt, api-secret-exposure-triage, h1-authorization
