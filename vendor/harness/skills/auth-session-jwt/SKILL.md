---
name: auth-session-jwt
description: Test login/session/JWT/OAuth/password-reset flows for auth bypass, token weaknesses and account takeover paths.
roles: static-analyst, observer, assessor, validator
targets: web, api
tags: auth, session, jwt, oauth
---

# Authentication, Session & JWT Testing

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Use WebAegis tools and produce evidence-backed candidates/findings only.

## Workflow
1. Map login, registration, recovery, OAuth/OIDC, MFA and session refresh flows; identify token storage and cookie attributes.
2. Test default/documented credentials, SQLi/login bypass patterns only on authorized test accounts, session fixation/rotation, logout invalidation.
3. Analyze JWT header/claims/signature handling: alg none, weak HMAC secret, key confusion, kid injection, expired/tampered claims; use controlled accounts.
4. Test OAuth redirect_uri, state, PKCE, token leakage; password reset token/host-header flows.
5. Demonstrate impact with controlled accounts (e.g., access to own second account or role escalation) and capture evidence.
6. Submit candidate/verified with exact flow, request/response, role context and proof artifacts.

## Required evidence
- Exact auth endpoint/flow and session context
- Token/cookie evidence masked; decoded claims/header summary (no raw secrets)
- Before/after access proof and role comparison

## Reject / suppress
- Rate-limit/lockout absence alone
- User enumeration alone unless program impact
- Theoretical JWT weaknesses without a working token test
- Raw tokens/passwords in evidence

## Sources / attribution
- transilienceai/communitytools authentication / authenticated-session-acquisition (MIT)
- Claude-BugHunter hunt-auth-bypass / hunt-jwt-crypto / hunt-oauth (methodology reference)
- OWASP WSTG
