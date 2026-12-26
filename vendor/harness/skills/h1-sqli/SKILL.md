---
name: h1-sqli
description: Disclosed-report playbook for SQL injection: differential proofs, safe minimal impact demonstration and injection points beyond query params.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: sqli, sql-injection, injection, boolean-based, time-based, second-order
---
# HackerOne SQLi Playbook — SQL Injection (error, boolean, time, second-order)

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 354 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-sqli and evidence references.

## When to use
- When the target surface or candidate matches sql injection (error, boolean, time, second-order) (sqli, sql-injection, injection, boolean-based, time-based, second-order); read similar case studies and apply the workflow.

## Workflow
1. Enumerate candidate inputs: query/body params, JSON fields, cookies, headers (X-Forwarded-For/User-Agent), path segments, sort/order/filter parameters, GraphQL arguments and search endpoints.
2. Capture a baseline response; test single-quote/encoding errors and boolean true/false differentials, then confirm with a harmless numeric/time-based differential.
3. Use minimal safe techniques; avoid dumping data or heavy time delays. Confirm reproducibility with repeated baselines and a controlled marker (e.g., row count/field name diff).
4. Test alternate injection surfaces: JSON/XML bodies, nested parameters, second-order stored values (profile names rendered in admin/report queries), ORDER BY and LIMIT contexts, stacked queries only if safe.
5. Check WAF/database-specific behavior (error text, comment syntax, encoding) and record the exact database/framework fingerprint.
6. Capture exact requests and differential responses (status/length/timing/error); mask any leaked data and never exfiltrate large datasets.
7. Submit with skillId h1-sqli with endpoint, parameter, payload, baseline vs injected behavior and proof of query influence.

## High-value patterns from disclosed reports
- Error-based SQLi via quote/backslash/encoding edge cases; boolean-based blind via content or status differences; time-based via measured delay.
- Injection in sort/order/filter/search parameters and JSON/GraphQL fields, not just value params.
- Second-order SQLi: stored input used later in admin reports/exports/cron queries.
- Header/cookie injection (X-Forwarded-For, tracking cookies, custom headers) into logging/analytics queries.
- ORM/query-builder bypasses, parameter pollution and type confusion in numeric vs string contexts.
- Login/auth bypass SQLi only as a path to concrete unauthorized access; database-specific WAF bypass encodings/comments when blocked.

## Required evidence
- Exact endpoint, method and parameter/content-type.
- Baseline vs injected response comparison (status, length, body field names, timing) with repeated confirmation.
- Payload and database/framework fingerprint if known; mask any data values.
- Proof of query influence (boolean/time/error differential), no bulk extraction.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-sqli and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Scanner-only result (sqlmap/nuclei) without a reproducible request and differential.
- Generic 500/error change without baseline comparison or database influence proof.
- Dumping user tables/PII or destructive queries.
- Unreproducible timing claim without control measurements.

## Top disclosed HackerOne reports (24 of 354)
- [801 upvotes, $0] [SQL Injection Extracts Starbucks Enterprise Accounting, Financial, Payroll Database](https://hackerone.com/reports/531051) — Starbucks · SQL Injection
- [699 upvotes, $0] [SQL injection in https://labs.data.gov/dashboard/datagov/csv_to_json via User-agent](https://hackerone.com/reports/297478) — GSA Bounty · SQL Injection
- [631 upvotes, $15,000] [Time-Based SQL injection at city-mobil.ru](https://hackerone.com/reports/868436) — Mail.ru · SQL Injection
- [580 upvotes, $2,000] [SQL injection at https://sea-web.gold.razer.com/ajax-get-status.php via txid parameter](https://hackerone.com/reports/819738) — Razer · SQL Injection
- [528 upvotes, $2,000] [SQL Injection in https://api-my.pay.razer.com/inviteFriend/getInviteHistoryLog](https://hackerone.com/reports/811111) — Razer · SQL Injection
- [475 upvotes, $0] [SQL injection on contactws.contact-sys.com in TScenObject action ScenObjects leads to remote code execution](https://hackerone.com/reports/816254) — QIWI · Code Injection
- [432 upvotes, $2,000] [Blind SQL Injection](https://hackerone.com/reports/758654) — InnoGames · SQL Injection
- [410 upvotes, $25,000] [SQL Injection in report_xml.php through countryFilter\[\] parameter](https://hackerone.com/reports/383127) — Valve · SQL Injection
- [372 upvotes, $10,000] [SQL injection at fleet.city-mobil.ru](https://hackerone.com/reports/881901) — Mail.ru · SQL Injection
- [330 upvotes, $5,000] [\[windows10.hi-tech.mail.ru\] Blind SQL Injection](https://hackerone.com/reports/786044) — Mail.ru · SQL Injection
- [326 upvotes, $4,500] [\[www.zomato.com\] SQLi - /php/██████████ - item_id](https://hackerone.com/reports/403616) — Eternal · SQL Injection
- [323 upvotes, $0] [SQL Injection on cookie parameter](https://hackerone.com/reports/761304) — MTN Group · SQL Injection
- [240 upvotes, $2,000] [SQL Injection at https://sea-web.gold.razer.com/lab/cash-card-incomplete-translog-resend via period-hour Parameter](https://hackerone.com/reports/781205) — Razer · SQL Injection
- [237 upvotes, $0] [SQL Injection in agent-manager](https://hackerone.com/reports/962889) — Acronis · SQL Injection
- [236 upvotes, $0] [Blind SQLi leading to RCE, from Unauthenticated access to a test API Webservice](https://hackerone.com/reports/592400) — Starbucks · SQL Injection
- [232 upvotes, $4,000] [\[api.easy2pay.co\] SQL Injection at fortumo via TransID parameter \[Bypassing Signature Validation🔥\]](https://hackerone.com/reports/894325) — Razer · SQL Injection
- [229 upvotes, $2,000] [SQL Injection in www.hyperpure.com](https://hackerone.com/reports/1044716) — Eternal · Code Injection
- [227 upvotes, $0] [Boolean-based SQL Injection on relap.io](https://hackerone.com/reports/745938) — Mail.ru · SQL Injection
- [224 upvotes, $2,000] [Blind SQL Injection in city-mobil.ru domain](https://hackerone.com/reports/711075) — Mail.ru · SQL Injection
- [217 upvotes, $8,000] [SQL LIKE clauses wildcard injection](https://hackerone.com/reports/852306) — Mail.ru · SQL Injection
- [211 upvotes, $0] [Blind SQL injection and making any profile comments from any users to disappear using "like" function (2 in 1 issues)](https://hackerone.com/reports/363815) — Pornhub · SQL Injection
- [210 upvotes, $0] [Blind SQL Injection on starbucks.com.gt and WAF Bypass :*](https://hackerone.com/reports/549355) — Starbucks · SQL Injection
- [205 upvotes, $4,500] [www.drivegrab.com SQL injection](https://hackerone.com/reports/273946) — Grab · SQL Injection
- [199 upvotes, $4,134] [Blind SQL injection on id.indrive.com](https://hackerone.com/reports/2051931) — inDrive · Blind SQL Injection
- ... 330 more in reports.md (use skill_read {id:"h1-sqli", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 354 report(s) mapped to this class
- Related WebAegis skill: bb-injection
- Related WebAegis skill: h1-rce
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
