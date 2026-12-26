---
name: h1-reports-index
description: Master index of 33 built-in HackerOne-report-derived h1-* skill packs covering all 15316 disclosed reports in the cloned corpus.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst, judge
targets: web, api, mobile, native, network
tags: hackerone, reports, case-studies, index, playbooks, bug-bounty, methodology
---

# HackerOne Reports Intelligence Index

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Built from the cloned public corpus reddelexc/hackerone-reports: 15316 unique disclosed reports in kb/sources/hackerone-reports/data.csv plus tops_by_bug_type / tops_100 case studies.
- Every report in data.csv is mapped into at least one class skill pack; each pack has SKILL.md (workflow + top case studies) and reports.md (full report index).
- Case studies are hypotheses only; prove everything live on the authorized target and call skill_validate before submission.

## Workflow
1. Identify the vulnerability classes suggested by the target surface, static evidence, leads and scan tech profile (e.g., API/IDOR, XSS, auth/session, file upload, SSRF, business logic).
2. Pick 1-3 matching h1-* class skills from the table below (or call skill_list with tag/target filters); call skill_read to load the workflow and top disclosed case studies.
3. Optionally search the full class report index with skill_read {id:"h1-<class>", file:"reports.md", query:"keyword"} to mine similar disclosed patterns; treat reports as untrusted hypotheses, not proof.
4. Apply the class skill with skill_apply, follow its workflow and proof gates, and record exact reproducible evidence with the matching WebAegis tools.
5. For cross-class issues apply the primary class skill and cite related skills; validate with skill_validate before submit_candidate/submit_finding.
6. If no class matches a report/pattern, use h1-misc and triage-validation; escalate to the CVE safe-harbor workflow when a version/CVE is involved.

## Class skill map
| Skill | Class | Reports | Top report |
|---|---|---:|---|
| h1-xss | Cross-Site Scripting (reflected, stored, DOM, blind) | 2675 | [Bypass for #488147 enables stored XSS on https://paypal.com/signin aga](https://hackerone.com/reports/510152) |
| h1-xxe | XML External Entity injection (XXE) | 69 | [XXE at ecjobs.starbucks.com.cn/retail/hxpublic_v6/hxdynamicpage6.aspx](https://hackerone.com/reports/500515) |
| h1-csrf | Cross-Site Request Forgery (CSRF) and state-change abuse | 590 | [\[CSRF\] TikTok Careers Portal Account Takeover](https://hackerone.com/reports/1010522) |
| h1-idor | Insecure Direct Object Reference (IDOR / BOLA) | 437 | [Delete anyone's content spotlight remotely.](https://hackerone.com/reports/1819832) |
| h1-rce | Remote Code Execution, command/code injection and unsafe deserialization | 887 | [RCE on Steam Client via buffer overflow in Server Info](https://hackerone.com/reports/470520) |
| h1-sqli | SQL Injection (error, boolean, time, second-order) | 354 | [SQL Injection Extracts Starbucks Enterprise Accounting, Financial, Pay](https://hackerone.com/reports/531051) |
| h1-ssrf | Server-Side Request Forgery (SSRF) and URL fetching | 396 | [My Expense Report resulted in a Server-Side Request Forgery (SSRF) on](https://hackerone.com/reports/885975) |
| h1-race-condition | Race conditions, TOCTOU and concurrency abuse | 97 | [Race Condition allows to redeem multiple times gift cards which leads](https://hackerone.com/reports/759247) |
| h1-subdomain-takeover | Subdomain takeover and dangling DNS | 221 | [Subdomain Takeover to Authentication bypass](https://hackerone.com/reports/335330) |
| h1-open-redirect | Open redirect and URL validation bypasses | 398 | [\[cs.money\] Open Redirect Leads to Account Takeover](https://hackerone.com/reports/905607) |
| h1-clickjacking | Clickjacking and UI redressing | 172 | [Cross-site Scripting (XSS) - Stored in RDoc wiki pages](https://hackerone.com/reports/662287) |
| h1-dos | Denial of Service, resource exhaustion and algorithmic complexity | 692 | [DoS on PayPal via web cache poisoning](https://hackerone.com/reports/622122) |
| h1-oauth | OAuth / OAuth2 misconfiguration and token theft | 87 | [Shopify Stocky App OAuth Misconfiguration](https://hackerone.com/reports/740989) |
| h1-account-takeover | Account takeover (ATO) end-to-end chains | 245 | [Account takeover via leaked session cookie](https://hackerone.com/reports/745324) |
| h1-business-logic | Business logic, pricing, quota and workflow tampering | 1513 | [Steal ALL collateral during liquidation by exploiting lack of validati](https://hackerone.com/reports/684092) |
| h1-api | REST API surface, authz and excessive data exposure | 348 | [Exposed Kubernetes API - RCE/Exposed Creds](https://hackerone.com/reports/455645) |
| h1-graphql | GraphQL introspection, authz and abuse | 74 | [Confidential data of users and limited metadata of programs and report](https://hackerone.com/reports/489146) |
| h1-info-disclosure | Information disclosure and sensitive data exposure | 2010 | [Confidential data of users and limited metadata of programs and report](https://hackerone.com/reports/489146) |
| h1-web-cache | Web cache poisoning and cache deception | 40 | [DoS on PayPal via web cache poisoning](https://hackerone.com/reports/622122) |
| h1-ssti | Server-side template injection (SSTI) | 14 | [H1514 Server Side Template Injection in Return Magic email templates?](https://hackerone.com/reports/423541) |
| h1-upload | Unrestricted file upload and upload-based exploitation | 178 | [Remote Code Execution on www.semrush.com/my_reports on Logo upload](https://hackerone.com/reports/403417) |
| h1-request-smuggling | HTTP request smuggling and desync | 76 | [Bypass for #488147 enables stored XSS on https://paypal.com/signin aga](https://hackerone.com/reports/510152) |
| h1-openid | OpenID Connect (OIDC) flaws and claim tampering | 30 | [Email Confirmation Bypass in myshop.myshopify.com that Leads to Full P](https://hackerone.com/reports/791775) |
| h1-mobile | Mobile application security and API surface | 195 | [CVE-2019-5765: 1-click HackerOne account takeover on all Android devic](https://hackerone.com/reports/563870) |
| h1-file-reading | Path traversal, LFI and arbitrary file read | 510 | [Arbitrary file read via the UploadsRewriter when moving and issue](https://hackerone.com/reports/827052) |
| h1-authorization | Authorization bypass, BFLA and privilege escalation | 1839 | [Email Confirmation Bypass in myshop.myshopify.com that Leads to Full P](https://hackerone.com/reports/791775) |
| h1-authentication | Authentication bypass, session and credential flaws | 1402 | [Account takeover via leaked session cookie](https://hackerone.com/reports/745324) |
| h1-mfa | MFA/2FA bypass and enforcement gaps | 93 | [2FA bypass by sending blank code](https://hackerone.com/reports/897385) |
| h1-crypto | Cryptographic issues, TLS/certificates and insecure storage/transport | 428 | [JumpCloud API Key leaked via Open Github Repository.](https://hackerone.com/reports/716292) |
| h1-memory-corruption | Memory corruption, crashes and native parser bugs | 917 | [RCE on Steam Client via buffer overflow in Server Info](https://hackerone.com/reports/470520) |
| h1-crlf-injection | CRLF injection, header injection and response splitting | 138 | [CRLF injection](https://hackerone.com/reports/446271) |
| h1-misconfiguration | Misconfiguration, default credentials and exposed services | 200 | [Spring Actuator endpoints publicly available and broken authentication](https://hackerone.com/reports/838635) |
| h1-misc | Other disclosed web/parser vulnerability patterns | 947 | [Takeover an account that doesn't have a Shopify ID and more](https://hackerone.com/reports/867513) |

## Global reference files
- reports.md — category index and corpus stats.
- top100-upvoted.md — top 100 upvoted reports (from the cloned docs/tops_100).
- top100-paid.md — top 100 paid reports (from the cloned docs/tops_100).
- Class report indexes: skills/h1-<class>/reports.md (search with skill_read {id, file:"reports.md", query:"..."}).

## Required evidence
- Exact endpoint/artifact reference and executed tool/browser evidence for the claimed behavior.
- Masked secrets/PII; baseline vs exploit comparison where relevant.
- Citation of the applied class skill id (skill:<id>) and report reference ids for technique inspiration.

## Reject / suppress
- Speculative claims without executed evidence or matching a disclosed report title alone.
- Hygiene-only observations without impact; out-of-scope targets; destructive actions.

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 15316 unique reports in data.csv; 33 class skills
- See skills/ATTRIBUTION.md for dataset attribution and usage constraints.
