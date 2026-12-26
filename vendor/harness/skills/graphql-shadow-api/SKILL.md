---
name: graphql-shadow-api
description: Test GraphQL, legacy API versions and shadow/internal endpoints for authz, introspection exposure and data leaks.
roles: static-analyst, observer, assessor, validator
targets: api, graphql
tags: graphql, api, shadow-api, authz
---

# GraphQL & Shadow API Testing

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Discover /graphql, schema docs, legacy v1/v2 APIs, /internal, /debug, Swagger/OpenAPI and JS-referenced endpoints.
2. Try full, trimmed then minimal introspection; do not report introspection alone unless it exposes sensitive data or enables concrete abuse.
3. Map queries/mutations/fields and roles; test field-level authz and object-id access with two sessions.
4. Test batching, aliases, GET mutations, nested queries within safe rate limits; compare responses across roles.
5. Test older API versions and shadow endpoints for missing authorization or deprecated behavior.
6. Record exact operation/query, roles, response diff and impact; submit candidate with evidence.

## Required evidence
- Endpoint + operation/query + variables and role context
- Schema/field evidence or response preview with sensitive field names
- Two-role/cross-object response diff

## Reject / suppress
- Introspection alone without sensitive data or concrete abuse
- Query depth/DoS tests beyond scope
- Unrelated batch noise
- Response body dumps with raw PII/tokens

## Sources / attribution
- transilienceai/communitytools api-security (MIT)
- NoorQureshi/security-skills api-graphql (MIT)
- Claude-BugHunter hunt-graphql / hunt-shadow-api (methodology reference)
