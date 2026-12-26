# WebAegis Full Implementation Plan

## Current baseline (already implemented)

- Strict proof-gated findings, candidate separation, root-cause dedupe, chain impact attachment via `parent_finding_id`.
- Candidate resolution rounds, `invalidate_candidate`, `infra_blocked` preservation on provider failures.
- Agentic proof generator, Exploit playbooks (SQLi/RCE/LFI/SSTI/SSRF/XSS/IDOR/upload/logic/auth/CVE, plus smuggling/cache/race/OAuth-JWT/WebSocket/GraphQL/upload-chain).
- Automatic CVE safe-PoC workflow: verify -> requirements -> Developer safe-harbor PoC -> Reviewer approval -> Exploiter execution/confirmation.
- Interactsh OOB/SSRF integration (`ssrf_test`, `oob_generate`, `oob_poll`, `oob_test_id` proof gating).
- Persistent exploration graph, graph planning summary, multi-target seed config, `asset_orchestration`.
- Two-account isolated browser contexts, auto-login, `browser_account`, `http_request account`.
- Scanner output ingestion, ARTEX/SecLists wordlists, hardened DOM XSS heuristics, benchmark harness.
- Workspace multi-chat history UI, Configuration tab scope/report/OOB/account management.
- Current verification: 89/89 tests; Juice Shop review identified remaining systemic gaps below.

## Phase 0: Reliability and proof integrity (highest priority)

### 0.1 Provider resilience
- Add provider preflight health/model checks before proof generation, CVE workflow, candidate resolution and Judge.
- Add per-role fallback chain from `scan.config.providers`; retry with backoff; circuit breaker; mark phase `infra_blocked` instead of losing state.
- Persist candidate state `unproven | confirmed | failed | invalidated | infra_blocked | deferred`.
- Ensure continuation merges prior candidates and preserves unresolved candidates; add invariant checks (candidates in = resolved + invalidated + remaining + blocked).

Deliverables: `src/providers.js` health/fallback helpers, `src/swarm.js` phase gating, engine persistence tests.

### 0.2 Proof replay verification
- For every confirmed finding with structured request evidence, optionally replay safe GET/HEAD or approved idempotent request after completion using the stored session; compare status/body marker.
- Store `validation.replay = { at, ok, status, diff }`; downgrade to candidate/needs-review if replay fails; never replay destructive requests.
- Proof ledger binds exact path + method + body hash + status; wrong-path matches rejected.

### 0.3 Candidate lifecycle consistency
- Ensure failed/provider-blocked steps never auto-invalidate; only explicit invalidation or exhausted successful rounds.
- Surface `infra_blocked`/`deferred` counts in UI and reports.

## Phase 1: Graph-driven multi-target planning

- Expand `config.targets` to ordered target manifests with labels, scope hosts, auth/account mappings and per-target budgets.
- Planner input includes persisted graph host/asset coverage, untouched endpoints, blocked/failed hypotheses and candidate backlogs.
- Replan automatically prioritizes uncovered assets/hosts and chains, with per-target concurrency and isolation.
- Add tools: `asset_orchestration`, `graph_query`, `target_plan`; add UI graph/asset overview.
- Persist cross-scan target memory with tenant isolation.

## Phase 2: Browser and session realism

- MFA/captcha human-in-the-loop takeover with timeout and approval UI.
- Multi-account role switching (existing) plus token refresh, session snapshot/restore, HAR import/export, request replay diff.
- SPA route discovery, file upload/download workflows, cross-origin popup/iframe handling, client storage diff.
- Add browser replay verifier for client-side proofs and screenshots/video evidence.

## Phase 3: Broader agent-powered proof engines

Implement safe, evidence-backed proof generators and playbooks for:
- Request smuggling/desync (bounded controlled probes).
- Web cache poisoning/deception (unique cache-buster/marker, second-request confirmation).
- Race conditions/state-machine abuse (small bounded parallel controlled requests).
- OAuth/OIDC/JWT (redirect/state/nonce/PKCE/claims with controlled accounts).
- WebSocket authorization/message-injection proofs.
- GraphQL batching/shadow API/field authz.
- Complex upload/parser chains and CVE safe-harbor PoC execution.
- Each proof generator returns deterministic evidence + replayable request sequence and remains candidate-only until proof gate passes.

## Phase 4: Governed self-learning KB

- Experience log per scan: hypothesis, payload ladder, baseline, result, evidence hash, failure reason, cost.
- Structured lesson schema and `lesson_propose` tool; draft -> validated -> stable tiers.
- Independent Validator agent checks evidence, safety, redaction, dedupe and generality; human approve/reject UI.
- Promotion gate: benchmark regression + no secrets/PII + no destructive steps + no benchmark-target leakage.
- Freeze KB hash during benchmarks; disable learning on `benchmark:true` scans; holdout/rotating corpus.
- Add KB versioning, confidence scoring, retest feedback, rollback and provenance.

## Phase 5: Benchmark corpus and quality gates

- Build reproducible Docker cases: OWASP Juice Shop, DVWA, WebGoat, PortSwigger labs, OWASP Benchmark Java, selected Vulhub CVEs, multi-tenant mock app, subdomain/multi-target fixture, WAF/rate-limit profile, OOB SSRF target.
- Metrics: per-class recall/precision, false positives, duplicate rate, proof validity, confirmation rate, severity calibration, retest accuracy, time, tokens/cost, tool calls, coverage and safe-harbor compliance.
- CI thresholds, holdout sets, benchmark manifest/versioning, regression reports and release leaderboard.

## Phase 6: Integrations and ecosystem

- MCP client/server support; Burp/ZAP proxy import/export; HAR ingestion.
- CI/CD hooks (GitHub/GitLab/Jenkins), webhook notifications (Slack/Teams), issue tracker export.
- Nuclei/wordlist/template update workflow and custom tool plugin SDK.
- Add API/CLI/UI integration tests.

## Phase 7: Scale, isolation and operations

- Queue/worker architecture for concurrent scans and resume after restart.
- Per-scan sandbox containers, resource/cost limits, multi-tenant auth and encrypted credential/session storage.
- Structured metrics/traces, audit dashboards, scan cost reporting and alerting.
- Backup/restore and data retention policies.

## Phase 8: Continuous assessment and reporting

- Scheduled retests, remediation verification, finding lifecycle trends, diff reports and regression alerts.
- Client-ready report templates with severity rubric, evidence redaction, chains, coverage gaps, benchmark grade and retest history.
- Add report export formats and notification integrations.

## Test and acceptance strategy

- Unit tests for proof matching, candidate lifecycle, provider failure/fallback, dedupe/chain classification, KB promotion gates and safety.
- Integration tests with mock LLM providers for online proof/resolution/CVE workflows and failure injection.
- E2E/benchmark tests against local vulnerable apps and multi-target fixtures.
- Required invariants: no duplicate root-cause findings, no proof without exact endpoint/method binding, no lost candidates on infra failure, no learning contamination in benchmark runs, 89+ existing tests remain green.

## Suggested execution order and milestones

1. Phase 0 reliability/proof replay; verify on Juice Shop rerun.
2. Phase 1 multi-target graph planner + Phase 2 browser realism.
3. Phase 3 proof engines + benchmark corpus expansion.
4. Phase 4 governed learning with benchmark gates.
5. Phase 6 integrations + Phase 7 scale.
6. Phase 8 continuous assessment/reporting.
