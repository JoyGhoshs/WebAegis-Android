# WebAegis skill packs attribution

The original WebAegis skill packs in this directory are workflow adaptations synthesized from public security methodology and the sources listed in each manifest; they do not copy AGPL-3.0 ARTEX program code or unlicensed skill content. In addition, a curated set of bug-bounty skill packs from the public skills.sh search was imported from MIT-licensed repositories (see the skills.sh section below); those SKILL.md files preserve their upstream content and attribution while WebAegis supplies the manifest/checks/safety contract.

Primary reference sources:
- elementalsouls/Claude-BugHunter (methodology reference; see upstream LICENSE/NOTICE)
- transilienceai/communitytools (MIT)
- zhaoxuya520/reverse-skill (MIT)
- NoorQureshi/security-skills (MIT)
- Sequester-AG/bug-bounty-triage (MIT)
- m4vic/bug-hunting (MIT)
- NULL200OK/null200ok-bug-bounty-skill (MIT)
- x-glacier/kali-pentest (Apache-2.0)
- OWASP WSTG / OWASP Cheat Sheet Series / PortSwigger Web Security Academy (reference methodology)
- System00-Security/API-Key-regex (API key patterns; see harness/patterns/api-keys/ATTRIBUTION.md)
- CVE2PoC (GPLv3 tool; see docker/kali/CVE2PoC/LICENSE)

WebAegis adaptations enforce masking of secrets/PII, safe-harbor PoC handling, evidence/proof gates and authorized-scope-only testing.

## skills.sh imported bug bounty packs (MIT)

These packs were selected from the public https://www.skills.sh/?q=bug+bounty search, cloned from their MIT-licensed source repositories, vetted for attribution/licensing, and converted to the WebAegis manifest/checks format. Their SKILL.md content is preserved for agent reading; WebAegis safety rules (authorized scope, masking, proof gates) take precedence.

- bug-bounty — bug-bounty — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bug-bounty/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-methodology — bb-methodology — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-methodology/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-recon — bb-recon — Discovery Methodology & Tool Commands — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-recon/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-web — bb-web — Client-Side & HTTP-Hygiene Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-web/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-api — bb-api — API & GraphQL Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-api/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-authz — bb-authz — AuthN/AuthZ Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-authz/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-injection — bb-injection — Injection Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-injection/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-logic — bb-logic — Business-Logic & Race Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-logic/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-cloud — bb-cloud — Web-Reachable Cloud/Container Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-cloud/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-ai — bb-ai — AI/LLM Security Testing Reference — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-ai/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-verify — bb-verify — Candidate Triage & Evidence Discipline — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-verify/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bb-report — bb-report — Reporting Discipline — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/bb-report/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-race-condition — hunt-race-condition — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-race-condition/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-cache-poison — hunt-cache-poison — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-cache-poison/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-host-header — hunt-host-header — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-host-header/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-http-smuggling — hunt-http-smuggling — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-http-smuggling/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-oauth — hunt-oauth — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-oauth/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-jwt-crypto — hunt-jwt-crypto — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-jwt-crypto/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-mfa-bypass — hunt-mfa-bypass — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-mfa-bypass/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-session — hunt-session — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-session/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-cors — hunt-cors — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-cors/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-csrf — hunt-csrf — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-csrf/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-ato — hunt-ato — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-ato/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-source-leak — hunt-source-leak — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-source-leak/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-spa-api — hunt-spa-api — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-spa-api/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-websocket — hunt-websocket — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-websocket/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- hunt-llm-ai — hunt-llm-ai — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/hunt-llm-ai/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- evidence-hygiene — evidence-hygiene — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/evidence-hygiene/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- triage-validation — triage-validation — https://github.com/mrt0x/bug-bounty-agent-skills (MIT; SKILL.md at skills/triage-validation/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- bug-chaining — bug-chaining — https://github.com/awarexone/agentic-bug-hunter (MIT; SKILL.md at skills/bug-chaining/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- web2-vuln-classes — web2-vuln-classes — https://github.com/awarexone/agentic-bug-hunter (MIT; SKILL.md at skills/web2-vuln-classes/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- graphql-audit — graphql-audit — https://github.com/awarexone/agentic-bug-hunter (MIT; SKILL.md at skills/graphql-audit/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- mcp-server-audit — mcp-server-audit — https://github.com/awarexone/agentic-bug-hunter (MIT; SKILL.md at skills/mcp-server-audit/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- client-reverse — client-reverse — https://github.com/awarexone/agentic-bug-hunter (MIT; SKILL.md at skills/client-reverse/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- jsmax — jsmax — https://github.com/awarexone/agentic-bug-hunter (MIT; SKILL.md at skills/jsmax/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- 401-403-bypass-techniques — 401-403-bypass-techniques — https://github.com/uphiago/recon-skills (MIT; SKILL.md at recon/401-403-bypass/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- api-noauth-hunt — api-noauth-hunt — https://github.com/uphiago/recon-skills (MIT; SKILL.md at recon/api-noauth-hunt/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- unauth-api-flow-hijack — unauth-api-flow-hijack — https://github.com/uphiago/recon-skills (MIT; SKILL.md at recon/unauth-api-flow-hijack/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- vhost-enumeration — vhost-enumeration — https://github.com/uphiago/recon-skills (MIT; SKILL.md at recon/vhost-enumeration/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- subdomain-takeover-hunt — subdomain-takeover-hunt — https://github.com/uphiago/recon-skills (MIT; SKILL.md at recon/subdomain-takeover-hunt/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.
- js-secrets-extraction — js-secrets-extraction — https://github.com/uphiago/recon-skills (MIT; SKILL.md at recon/js-secrets-extraction/SKILL.md); imported from skills.sh bug bounty search and adapted to the WebAegis manifest/checks contract.

## HackerOne disclosed-report corpus (built-in h1-* packs)

The built-in `h1-*` skill packs and the master `h1-reports-index` skill were generated from the public report index at https://github.com/reddelexc/hackerone-reports (cloned at `kb/sources/hackerone-reports`, excluded from bulk KB ingestion via `.kb-ignore`). Only public report metadata and links (program, title, link, upvotes, bounty, vulnerability type) from `data.csv`, `docs/tops_by_bug_type/` and `docs/tops_100/` are referenced; no third-party report contents or code are copied. The workflow, pattern, evidence, reject and validation content in each `h1-*` SKILL.md/manifest/checks is an original WebAegis synthesis grounded in those disclosed-report patterns and must be applied only within authorized scope with live evidence and secret/PII masking. Regenerate with `node scripts/build-hackerone-skills.mjs`; each pack includes `reports.md` (full per-class report index) and there are 15,316 unique reports mapped across 33 class packs plus the index.

## Original WebAegis deep-assessment skills

Written originally for this platform (not copied from third-party skill text), grounded in OWASP WSTG, OWASP API Security Top 10, PortSwigger Web Security Academy research themes and HackTricks methodology references:

- goal-driven-web-assessment — goal contract, surface model, prioritization, exploit ladders, proof standards, replan taxonomy.
- api-authz-deep-matrix — cross-verb/version/channel BOLA/BFLA, tenant isolation, GraphQL/WebSocket authz, tokens/sessions, mass assignment.
- race-condition-state-machines — state-machine mapping, TOCTOU, concurrency, idempotency and safe business-logic proof.
- web-cache-desync-cdn — cache-key discovery, safe canary cache poisoning, web cache deception, host-header interactions and bounded desync testing.
- modern-spa-client-surface — JS/source-map/API discovery, DOM XSS source/sink proofs, postMessage, prototype pollution, CORS/CSP/service workers and client signing.
- agentic-tool-routing — accurate tool selection, missing-tool fallback ladder and evidence capture contract.
