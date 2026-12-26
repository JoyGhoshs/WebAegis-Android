# WebAegis Future Plan

## Completed baseline

- Strict proof-gated findings and candidate separation.
- Interactsh OOB/SSRF integration with proof validation (`ssrf_test`, `oob_generate`, `oob_poll`, `oob_test_id`).
- Two-account isolated browser contexts, auto-login, `browser_account`, and `http_request account`.
- Persistent exploration graph and `exploration_graph` tool.
- Retest before/after snapshots with verdict and delta tracking.
- Structured scanner-output ingestion (ffuf, Gobuster, Feroxbuster, dirsearch, wfuzz, Nuclei, Katana).
- ARTEX curated wordlists, pinned SecLists small tier, and `wordlist_list`.
- Hardened DOM XSS/JS heuristics with sanitizer, safe-context, postMessage and prototype-pollution rules.
- Scope/report/OOB configuration tab, PDF/Markdown/JSON report configuration, benchmark harness.
- Current verification: 86/86 tests passing; benchmark 2/2 demo cases passing.

## Future work (prioritized)

### 1. UI account management
- Add add/edit/remove controls in the Configuration tab for test accounts.
- Store labels, roles, optional pre-seeded headers/cookies (never exposed in public config/reports).
- Add a connection/login test action and isolated-context status display.
- Support account selection in the browser and HTTP test panels.

### 2. Continuous and scheduled retesting
- Schedule recurring retests for selected findings/candidates.
- Persist retest history with before/after snapshots, diff summaries and trend status.
- Automatically notify when a finding changes between confirmed, unconfirmed and fixed.
- Add report sections for retest history and remediation verification.
- Add safe continuous monitoring budgets and rate/scope governance.

### 3. Broader proof generators
Implement verified proof workflows for:
- HTTP request smuggling and response queue poisoning.
- Web cache poisoning/deception with controlled cache keys and safe canaries.
- Race conditions/state-machine abuse with controlled test objects and bounded concurrency.
- OAuth/OIDC and JWT attacks with controlled accounts/tokens (no real user data).
- WebSocket authorization and message-injection proofs.
- Complex upload/parser chains with safe markers and safe-harbor review.
- GraphQL batching/shadow-endpoint authorization proofs.

Each generator must follow the strict proof rule: confirmed only with executed,
correlated evidence and a concrete impact statement; otherwise remain candidates.

### 4. Expanded benchmark corpus
- Add reproducible vulnerable lab targets (Juice Shop, DVWA, WebGoat, PortSwigger labs,
  local mock apps) with ground-truth expected findings and false-positive limits.
- Track valid findings, false positives, time, LLM tokens, tool calls and cost.
- Add CI regression thresholds and per-release benchmark reports.
- Compare releases objectively against ARTEX/XBOW-style benchmark criteria.

### 5. Graph-driven autonomous planning and multi-target scope
- Feed persisted graph summaries and coverage gaps directly into Coordinator replanning.
- Track multi-target/subdomain assets, parent-child scope, and cross-asset relationships.
- Add graph-driven duplicate suppression and untested-surface prioritization.
- Support incremental graph updates from agent tools, requests, proxies and scanner imports.
- Persist cross-scan target memory and reusable asset context safely.

### 6. Operational hardening
- Queue/worker architecture for concurrent scans and restarts.
- Multi-tenant isolation and per-scan resource limits.
- Observability: structured metrics, traces, scan cost dashboards.
- Encrypted/short-lived storage for test credentials and session snapshots.
