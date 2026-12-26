---
name: api-authz-deep-matrix
description: Deep API authorization and tenant-isolation assessment - BOLA/BFLA, object ownership, hidden methods/fields, GraphQL field/node/mutation authz, WebSocket channels, token and session boundaries, multi-tenant pivots, excessive data exposure and mass assignment, with two-account proof standards and safe enumeration limits.
version: 1.0.0
roles: [observer, assessor, validator, exploiter, static-analyst]
targets: [api, web]
tags: [api, authz, access-control, idor, bola, bfla, graphql, websocket, tenant, rest]
---

# API Authorization Deep Matrix

Use when an API, SPA backend, mobile API, GraphQL service or multi-tenant application is reachable. Basic IDOR
checks are not enough; authorization must be tested consistently across **verbs, versions, channels, field
projections, object relationships and business state**.

## 1. Build the authorization inventory

Collect from traffic, JS bundles, Swagger/OpenAPI, GraphQL introspection/field suggestions, error messages, mobile
captures and robots/sitemap:

- Base hosts and API versions (`/api`, `/api/v1`, `/v2`, `/graphql`, `/ws`, internal/shadow hosts).
- Operation inventory: method + path, query/body/header fields, object ids and parent-child relationships.
- Identity/session model: cookies, Bearer/JWT, refresh tokens, API keys, OAuth scopes, CSRF tokens, device headers,
  tenant/org headers, custom signing.
- Roles and scopes: anonymous, newly registered, paid/plan tier, support, admin, organization owner/member,
  cross-tenant, service-to-service.
- Data model: users, organizations/tenants, projects, orders, invoices, files, invitations, notifications, audit
  logs, API keys, webhooks, exports, admin resources.

Write down at least one **owned object** and one **foreign-controlled object** (or a controlled second account) for
each object type. Never use real customers' data for proof.

## 2. Authorization test matrix

For each operation and data object, test the columns that make sense:

| Dimension | Tests | Success signal |
|---|---|---|
| Object ownership | own object -> foreign/adjacent/uuid/slug id; parent-child id combinations | 200 with foreign object or operation applied to foreign object |
| Function/role | low-priv role calls admin/support/export/delete/billing mutations | success or privileged side effect |
| Tenant boundary | same request with user A but tenant/org B id/header/subdomain/slug | cross-tenant data or mutation |
| Verbs | GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS; override headers (`X-HTTP-Method-Override`, `_method`) | alternate handler with weaker checks |
| API versions | older `/v1`, shadow/internal, mobile vs web host, RPC-style endpoints | same data with missing authz |
| Fields/projections | request extra fields (`role`, `isAdmin`, `verified`, `ownerId`, `tenantId`, `price`, `balance`, `permissions`, `plan`), GraphQL field selection, `include`/`expand` | persisted privilege/data or extra returned fields |
| Batch/list/filter | list/search/export/count endpoints, pagination cursors, filters, sort, aggregation, bulk mutations, GraphQL aliases/connections | foreign records or aggregate leak |
| Channel | REST vs GraphQL vs WebSocket vs SSE vs webhooks | one channel enforces authz, another does not |
| Auth state | anonymous, expired/logged-out token, MFA-pending session, password-reset session, old token after logout | access with stale/partial session |
| State machine | draft/submitted/approved/cancelled/refunded objects, ownership transfer, invite acceptance | action allowed from wrong state or by wrong actor |

Test **GET first** for data exposure, then state-changing methods only on objects owned by your controlled test
accounts. Avoid deleting or mutating other users' data; prove authorization failure with read-only requests or
with your own second account's object.

## 3. GraphQL-specific authz

- Map mutations/queries/subscriptions and arguments; include node/relay ids, UUIDs, slugs, global ids and
  relationship fields.
- Test field-level authorization: a query may guard the top object but expose nested sensitive fields or
  connections (e.g., `user(id: OTHER) { email tokens auditLogs }`).
- Test node/global-id resolution and connection edges; decode base64 global ids to see the underlying type/id.
- Test aliases/fragments/directives to bypass simplistic query parsers or rate limits; keep requests minimal and
  bounded.
- Test introspection exposure only as an enabler; introspection alone is informational unless sensitive schema
  details enable a concrete unauthorized action/data read.
- Test mutations with extra input fields, null/omitted auth arguments, operation name spoofing, persisted-query
  bypass, batch arrays and GET-based GraphQL requests.
- WebSocket/SSE subscriptions: authenticate handshake? authorize each subscribed channel/topic/object id? test
  cross-user subscription and token expiry.

## 4. Token, session and identity boundaries

- JWT: verify signature enforcement (`alg:none`, algorithm confusion, weak secret only within authorized lab),
  claim trust (`role`, `tenant`, `sub`, `aud`, `iss`, `exp`, `jku`/`kid` injection), key rotation/caching, token
  replay after logout/password change, refresh-token scope escalation, cross-environment token acceptance.
- Cookies: `HttpOnly`/`Secure`/`SameSite` impact, session fixation, cookie tossing, domain/path scope, CSRF on
  state-changing endpoints, CORS with credentials, origin reflection, null origin, subdomain trust.
- API keys: scope enforcement, read/write separation, tenant binding, leakage in JS/logs/URLs, key rotation.
- OAuth/OIDC/SAML: redirect_uri exactness/open redirect chains, state/nonce/PKCE, mix-up, scope upgrade, token
  leakage via Referer/fragment, assertion signature/recipient/audience checks (use a lab/authorized test tenant).
- Password reset / invite / magic links: token entropy/reuse/expiry, host header poisoning, user enumeration via
  timing/status/message differences, deep-link token theft, session invalidation after reset.

## 5. Mass assignment and excessive data exposure

- Send benign extra properties (`role`, `isAdmin`, `verified`, `plan`, `credits`, `price`, `ownerId`, `tenantId`,
  `permissions`, nested objects) in create/update endpoints; verify whether they persist and affect behavior.
- Check server responses for hidden/extra fields, internal ids, stack/debug data, cross-tenant references, tokens
  or PII the UI does not show. Use field-name/status diffs and masked values only.
- Content-type/parser swaps: JSON -> form -> XML/YAML where accepted; duplicate keys; array vs scalar; prototype
  pollution probes (`__proto__`, `constructor.prototype`) only where JS stack is present and keep effects harmless.
- HTTP parameter pollution and method overrides on authorization-sensitive routes.

## 6. Multi-account proof standard

For authorization findings, produce a minimal, reproducible proof:

1. **Account A** (attacker) request with exact route/method/body/headers and owned object baseline.
2. **Account B** (victim/other tenant, controlled by tester) object id or a single adjacent object.
3. Show the response difference: status, content-type, length, field names, object id/ownership marker; never dump
   unrelated PII.
4. Confirm the operation is not intentionally public/shared (check UI, docs, feature flags, scopes).
5. For state changes, show before/after state and cleanup/restore where possible.
6. State exact impact and whether it is read-only, write, privilege escalation, or tenant escape.

Stop at the minimum proof. Do not enumerate ids, scrape tables or retain third-party data.

## 7. Where to look first (high-yield order)

1. Newly added or non-UI API routes discovered in JS bundles/source maps.
2. Mutation/export/bulk/admin/billing/invite/ownership-transfer endpoints.
3. Object relationships, nested resources, parent/child id mismatch, id substitution in path/body/query.
4. GraphQL/WebSocket channels and mobile/legacy API versions.
5. Role/plan/tenant fields and hidden response fields.
6. Shared links, tokens, webhooks and integration endpoints that may bypass normal session checks.
7. Cache/CDN or proxy routes that serve API responses under different keys.

## 8. Failure handling and rejection rules

- 401/403 may mean unauthenticated, wrong role, wrong tenant, CSRF/WAF, or a route that requires a different
  channel/version. Classify before concluding "no bug". Try the matrix on an alternate version/verb/channel.
- If a finding requires an admin/paid tenant, say so and state how a normal attacker would obtain that capability;
  otherwise impact may be limited.
- Reject: UI-only controls without server response proof, introspection-only reports, wildcard CORS without
  credentialed sensitive data, theoretical IDOR without a concrete foreign object response, mass assignment fields
  that are accepted but never used, and secrets that are dead/test keys with no demonstrated access.

## 9. Tools and evidence

Use `http_request` (methods/headers/body/content-type), browser network replay, `analyze_traffic`, `gf_filter`,
`tech_profile`, `api_key_signals`, `skill_apply`, and sandbox `curl`/`jq`. For every meaningful attempt record route,
method, payload summary, status, outcome, blocked/cooldown info and artifact. Cite the route and evidence in
`submit_finding`; include `skill:api-authz-deep-matrix` and validate with `skill_validate`.
