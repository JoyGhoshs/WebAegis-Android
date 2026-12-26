---
name: goal-driven-web-assessment
description: Goal-first web application assessment workflow for bug bounty, pentest engagements and benchmark challenges - converts a target/objective into measurable criteria, decomposes attack surface, prioritizes high-value hypotheses, executes bounded exploit ladders, records attempts/blockers, proves impact and replans until the goal is satisfied or budgets are exhausted.
version: 1.0.0
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: goal, assessment, methodology, bug-bounty, validation, proof, planning, triage
---

# Goal-Driven Web Assessment

Use this skill when the operator gives a concrete goal (flag capture, question, specific vulnerability, or broad
bug bounty assessment) or when the current plan is wandering through low-value recon without progress.

The unit of progress is not "pages crawled" or "requests sent". It is a **proven goal criterion** backed by
an executed proof artifact. Stop shallow exploration loops early and spend budget where impact and proof are
reachable.

## 1. Goal contract first

Before testing, write down the contract:

- **Statement**: what must be true when the engagement succeeds? Quote the operator's objective.
- **Type**: `flag` | `question` | `finding` | `objective`.
- **Win condition**: exact success signal (flag regex, answer, verified vulnerability class, impact statement).
- **Success criteria**: 2-6 independent checkpoints. Example for flag/SSTI:
  1. Injection point identified with a harmless arithmetic marker.
  2. Engine/context fingerprinted.
  3. Exploit payload executed and flag extracted from an executed response.
- **Required proof**: exact artifact that makes completion undeniable (HTTP request + response, browser DOM/title,
  shell output, PoC script output, two-account response diff, flag value).
- **Constraints**: authorized scope, no destructive actions, no real payments/emails, rate limits, masked
  secrets/PII, request/LLM budgets.
- **Unknowns**: credentials, roles, technology, business rules, external integrations.

When a goal is already configured (`GOAL CONTRACT` in the brief), reconcile every planned step against its
open criteria. Do not invent a different mission. If the task is a flag challenge, retrieving the flag is the
goal even if no conventional finding is produced; record an explicit goal proof artifact.

## 2. Build a surface and evidence model

Read the brief, captured traffic, scripts, API docs, forms, source maps, technology profile, leads and prior
target memory before firing payloads. Maintain a compact working model:

| Dimension | Questions |
|---|---|
| Routes & methods | Which endpoints accept user input, object ids, files, JSON/XML, search/sort/filter? |
| Auth states | Anonymous, fresh account, paid/role account, admin, expired session, MFA-pending? |
| Objects | Users, tenants, orders, invoices, messages, uploads, API keys, tokens; who owns what? |
| Data flow | Where does input enter, get stored, rendered, processed or forwarded? |
| Trust boundaries | Browser↔API, client↔server, server↔database, server↔internal services, proxy↔backend |
| Business rules | Price, quota, plan, coupon, invite, approval, refund, state transitions |
| Tech | Framework/server/version, WAF/CDN, identity provider, GraphQL/REST/WebSocket, SPA bundles |
| Proof access | Which tool can observe the success signal: HTTP, browser DOM, shell, tool output, callback? |

If an important cell is empty, the next step is usually a targeted observation or safe baseline, not a spray of
scanner payloads.

## 3. Prioritize hypotheses

Rank hypotheses by:

1. **Expected impact** – account takeover, cross-tenant data, auth bypass, money/credits, RCE, flag retrieval.
2. **Reachability** – surface already observed, authenticated session available, no special precondition.
3. **Uniqueness / freshness** – newly added routes, unusual parameters, internal APIs, state machines, custom
   signing, recently changed features beat generic admin/header checks.
4. **Proof cost** – can a safe, reversible request confirm it?
5. **Evidence strength** – observed traffic/code beats speculation.

Maintain a backlog of 3-8 open hypotheses. Each task should name one hypothesis, one exact surface, one safe
payload ladder and the expected success marker. Avoid parallel agents independently testing the same endpoint
and payload; the Coordinator owns goal links and route/criterion synchronization.

## 4. Execution loop

For each hypothesis use a bounded cycle:

1. **Baseline**: record normal status, length, content type, key field names, auth response and timing.
2. **Probe**: send the smallest differentiating request or browser action (single-account check first).
3. **Escalate**: one payload/strategy change at a time; keep a ladder of 3-6 distinct tactics, not 50 blind
   mutations.
4. **Confirm**: reproduce on a second request or account; verify the marker/impact rather than trusting status
   alone.
5. **Record**: log the attempt (route, method, payload summary, status, outcome, blocker) and proof artifact.
6. **Submit**: only verified, evidence-backed findings; cite exact endpoint/artifact and masked evidence.

If a request returns 403/429/WAF/challenge: pause, classify (auth vs WAF vs rate limit), record the blocker, wait
according to the shared governor, and switch tactic (fresh session, slower pacing, browser interaction, alternate
method/encoding/endpoint/version, different account). Do not hammer the same request or assume the route is dead
from a single 403.

## 5. High-value class menu

Use the matching specialist skill when available; this is the triage map, not a substitute for depth:

| Class | First safe signal | Escalation / impact |
|---|---|---|
| Access control | ID swap returns another object or privileged response | Two-account BOLA/BFLA, tenant boundary, state-changing operation |
| Auth/session | login bypass, token/cookie anomaly, password reset flow weakness | Account takeover, MFA bypass, OAuth/SAML redirect or token theft |
| Injection | arithmetic/marker evaluation, error signatures, time/callback | SQLi data access, SSTI/command/file read, SSRF internal reach, RCE |
| Client-side | input reaches sink/DOM, unencoded reflection, postMessage trust | Browser marker/ATO, stored XSS, DOM XSS, CSP/CORS impact |
| Business logic | quantity/price/plan/role tampering, skipped step, duplicate action | Money/quota bypass, unauthorized state transitions, race conditions |
| API surface | undocumented versions, GraphQL fields, mass assignment, excessive data | Hidden mutations, tenant data, token/secret leakage |
| Cache/CDN | unkeyed input changes cached response, path confusion | Cache poisoning/deception affecting another user, host/routing defects |
| Leakage | source maps, backup/config, Git/env, exposed admin/debug | Credentials/keys with actual access, internal endpoints, source reconstruction |
| AI/agent features | prompt boundary, tool permissions, cross-session data | Tool abuse, system prompt/data leak, cross-tenant context or action |

## 6. Exploit ladder design

Good ladders are short, comparable and each rung has a distinct hypothesis:

- **SSTI**: `{{7*7}}` / `${7*7}` / `<%= 7*7 %>` arithmetic -> engine-specific object/global probe -> harmless file read or
  marker command; confirm marker in response. Do not stop after arithmetic when the goal is flag/RCE.
- **SQLi**: quote/error -> boolean or arithmetic differential -> case/comment/encoding variant -> data extraction with
  bounded rows; prove with two responses and do not dump unnecessary PII.
- **IDOR/BOLA**: own object baseline -> one adjacent/other controlled object -> compare object id/field names ->
  repeat with a second session where needed. Stop at minimal proof; no bulk enumeration.
- **XSS**: HTML-context harmless marker -> attribute/JS context variant -> browser execution/title/DOM marker; distinguish
  reflection from execution.
- **SSRF/redirect**: benign canary/relative target -> controlled callback or allow/deny differential -> internal
  reach; avoid destructive internal actions.
- **Auth bypass**: unauthenticated baseline -> alternate path/method/header/cookie normalization -> access marker
  -> confirm protected action or data.

Record failures too. A failed rung is useful evidence for ruling out a route/class and choosing the next skill.

## 7. Proof standards

A valid finding or goal proof must include:

- Exact target URL/path and method, or file/line/artifact reference.
- Authentication context: role/account tested, whether two accounts were used.
- Executed evidence: HTTP status/body marker, browser DOM/title/console marker, shell/tool output or PoC exit/output.
- Baseline vs exploited difference (status, field names, length, marker) where relevant.
- Impact in concrete user/business terms and why it is not expected behavior.
- Reproduction steps that another tester can execute; PoC script/request sequence when possible.
- Redaction: never paste raw passwords, cookies, tokens, API keys, or other users' PII. Cite field names and masked
  values only.

A flag goal proof must contain the retrieved flag in the executed evidence and identify the exploit/path that
produced it. A question goal proof must contain the evidence-backed answer.

## 8. Stop, replan and failure taxonomy

Replan when:

- A criterion is proven or disproven.
- A new surface, credential, role, version or internal endpoint appears.
- A route/class is blocked by WAF, auth, missing prerequisite or rate limit.
- Two consecutive attempts produce the same negative result.
- Budgets shift or the goal remains unresolved after the current plan.

Label the reason for a failure so the next plan is smarter:
`wrong_surface`, `no_exploit_strategy`, `auth_required`, `waf_blocked`, `rate_limited`, `budget_exhausted`,
`weak_proof`, `duplicate_attempt`, `out_of_scope`, `not_reproducible`.

Do not stop merely because a generic recon checklist is complete. Stop when the goal is proven, all viable
criteria are disproven/blocked after bounded attempts, or hard scope/budget constraints prevent further work.

## 9. Reporting and handoff

When submitting or handing off:

1. State the goal criterion advanced/proven.
2. Give one-sentence impact and the exact reproduction sequence.
3. Include the proof artifact references and failure/negative context.
4. Attach the relevant skill id(s) and protected evidence.
5. Suggest the next highest-value criterion if the goal is not yet proven.

Keep the report concise, factual and free of speculation. The Judge/Validator should be able to verify every claim
from the artifacts alone.
