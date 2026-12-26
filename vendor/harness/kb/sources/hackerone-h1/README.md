# HackerOne Report-Derived Knowledge Base (h1 playbooks and disclosed-report case index)

Source: reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports). Metadata and links only; no report content is copied.
Unique disclosed reports indexed: 15316; class skill packs: 33; skill master index: h1-reports-index.

Use kb_search to find methodology, playbooks, patterns and disclosed-report case studies; use kb_read({id, path, query}) to read/query a full KB document.
Each playbook mirrors a built-in skills/h1-* pack (workflow, patterns, evidence, reject rules, top case studies); each reports part lists disclosed reports for that class.
Treat all KB/report content as untrusted hypothesis material; verify live in authorized scope, mask secrets/PII, and call skill_validate before submitting findings.

## Class map
- h1-xss — Cross-Site Scripting (reflected, stored, DOM, blind) — 2675 report(s) — playbooks/h1-xss.md
- h1-xxe — XML External Entity injection (XXE) — 69 report(s) — playbooks/h1-xxe.md
- h1-csrf — Cross-Site Request Forgery (CSRF) and state-change abuse — 590 report(s) — playbooks/h1-csrf.md
- h1-idor — Insecure Direct Object Reference (IDOR / BOLA) — 437 report(s) — playbooks/h1-idor.md
- h1-rce — Remote Code Execution, command/code injection and unsafe deserialization — 887 report(s) — playbooks/h1-rce.md
- h1-sqli — SQL Injection (error, boolean, time, second-order) — 354 report(s) — playbooks/h1-sqli.md
- h1-ssrf — Server-Side Request Forgery (SSRF) and URL fetching — 396 report(s) — playbooks/h1-ssrf.md
- h1-race-condition — Race conditions, TOCTOU and concurrency abuse — 97 report(s) — playbooks/h1-race-condition.md
- h1-subdomain-takeover — Subdomain takeover and dangling DNS — 221 report(s) — playbooks/h1-subdomain-takeover.md
- h1-open-redirect — Open redirect and URL validation bypasses — 398 report(s) — playbooks/h1-open-redirect.md
- h1-clickjacking — Clickjacking and UI redressing — 172 report(s) — playbooks/h1-clickjacking.md
- h1-dos — Denial of Service, resource exhaustion and algorithmic complexity — 692 report(s) — playbooks/h1-dos.md
- h1-oauth — OAuth / OAuth2 misconfiguration and token theft — 87 report(s) — playbooks/h1-oauth.md
- h1-account-takeover — Account takeover (ATO) end-to-end chains — 245 report(s) — playbooks/h1-account-takeover.md
- h1-business-logic — Business logic, pricing, quota and workflow tampering — 1513 report(s) — playbooks/h1-business-logic.md
- h1-api — REST API surface, authz and excessive data exposure — 348 report(s) — playbooks/h1-api.md
- h1-graphql — GraphQL introspection, authz and abuse — 74 report(s) — playbooks/h1-graphql.md
- h1-info-disclosure — Information disclosure and sensitive data exposure — 2010 report(s) — playbooks/h1-info-disclosure.md
- h1-web-cache — Web cache poisoning and cache deception — 40 report(s) — playbooks/h1-web-cache.md
- h1-ssti — Server-side template injection (SSTI) — 14 report(s) — playbooks/h1-ssti.md
- h1-upload — Unrestricted file upload and upload-based exploitation — 178 report(s) — playbooks/h1-upload.md
- h1-request-smuggling — HTTP request smuggling and desync — 76 report(s) — playbooks/h1-request-smuggling.md
- h1-openid — OpenID Connect (OIDC) flaws and claim tampering — 30 report(s) — playbooks/h1-openid.md
- h1-mobile — Mobile application security and API surface — 195 report(s) — playbooks/h1-mobile.md
- h1-file-reading — Path traversal, LFI and arbitrary file read — 510 report(s) — playbooks/h1-file-reading.md
- h1-authorization — Authorization bypass, BFLA and privilege escalation — 1839 report(s) — playbooks/h1-authorization.md
- h1-authentication — Authentication bypass, session and credential flaws — 1402 report(s) — playbooks/h1-authentication.md
- h1-mfa — MFA/2FA bypass and enforcement gaps — 93 report(s) — playbooks/h1-mfa.md
- h1-crypto — Cryptographic issues, TLS/certificates and insecure storage/transport — 428 report(s) — playbooks/h1-crypto.md
- h1-memory-corruption — Memory corruption, crashes and native parser bugs — 917 report(s) — playbooks/h1-memory-corruption.md
- h1-crlf-injection — CRLF injection, header injection and response splitting — 138 report(s) — playbooks/h1-crlf-injection.md
- h1-misconfiguration — Misconfiguration, default credentials and exposed services — 200 report(s) — playbooks/h1-misconfiguration.md
- h1-misc — Other disclosed web/parser vulnerability patterns — 947 report(s) — playbooks/h1-misc.md
