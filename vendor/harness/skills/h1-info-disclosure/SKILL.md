---
name: h1-info-disclosure
description: Disclosed-report playbook for information disclosure: source maps/config/env leaks, excessive API data, debug endpoints and masked proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: info-disclosure, information-disclosure, data-exposure, source-map, secrets, debug, pii
---
# HackerOne Information Disclosure Playbook — Information disclosure and sensitive data exposure

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 2010 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-info-disclosure and evidence references.

## When to use
- When the target surface or candidate matches information disclosure and sensitive data exposure (info-disclosure, information-disclosure, data-exposure, source-map, secrets, debug); read similar case studies and apply the workflow.

## Workflow
1. Search for exposed artifacts: .git/.env/config/backup files, source maps, JS bundles with secrets, Swagger/Actuator/debug/health endpoints, directory listings, stack traces and error pages.
2. Inspect API responses for over-fetching/excessive data exposure: hidden fields, other users' PII, internal IDs, tokens, admin metadata and export/download endpoints.
3. Verify access boundary: is the data accessible unauthenticated or to a lower-privileged/other-tenant user? Prove minimal read and classify sensitivity.
4. Test leak paths: Referer, cache, search engines indexed private content, email/share links, old API versions, GraphQL errors, report/bug detail endpoints, archived pages.
5. Mask secrets/PII in evidence; capture only the minimum snippet/field names needed to prove exposure and impact.
6. Assess concrete impact: credential/session exposure, PII/privacy, infrastructure details enabling escalation or customer data.
7. Submit with skillId h1-info-disclosure with exact endpoint/file/artifact and masked proof.

## High-value patterns from disclosed reports
- Exposed source maps/.git/.env/config/backup files and hardcoded secrets in JS bundles (validate context, mask values).
- Excessive data in API responses: email/phone/address/token/internal flags returned to unauthorized or over-broad endpoints.
- Debug/Actuator/Swagger/GraphQL/stack-trace endpoints exposing internal config, env or DB details.
- Directory listing and backup/archive files; error messages leaking stack traces or secrets.
- Private content indexed/cached/shared with guessable links, report/bug endpoints, IDOR-like detail endpoints.
- Email/notification leakage (to/cc/BCC, share links, calendar invites); old API versions/legacy endpoints returning extra fields; CORS misconfiguration exposing authenticated responses.

## Required evidence
- Exact endpoint/file/artifact reference and request/response status.
- Masked snippet/field names proving the sensitive data class or internal info.
- Access context showing the boundary violated (unauth/lower privilege/other tenant).
- Concrete impact statement; no full PII/secret dumps.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-info-disclosure and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Public or non-sensitive information (version banners, robots.txt, generic docs).
- Missing security headers or hygiene-only observations.
- Raw PII/secrets dumped in the report or evidence.
- Speculative exposure without a fetchable artifact/response.

## Top disclosed HackerOne reports (24 of 2010)
- [1033 upvotes, $0] [Confidential data of users and limited metadata of programs and reports accessible via GraphQL](https://hackerone.com/reports/489146) — HackerOne · Information Disclosure
- [643 upvotes, $0] [Sensitive user information disclosure at bonjour.uber.com/marketplace/_rpc via the 'userUuid' parameter](https://hackerone.com/reports/542340) — Uber · Information Disclosure
- [625 upvotes, $0] [The /reports/:id.json endpoint discloses potentially sensitive user attributes when reporter summary is present](https://hackerone.com/reports/3000510) — HackerOne · Information Disclosure
- [589 upvotes, $7,500] [Customer private program can disclose email any users through invited via username](https://hackerone.com/reports/807448) — HackerOne · Information Disclosure
- [582 upvotes, $0] [Github Token Leaked publicly for https://github.sc-corp.net](https://hackerone.com/reports/396467) — Snapchat · Cleartext Storage of Sensitive Information
- [552 upvotes, $0] [\[Grab Android/iOS\] Insecure deeplink leads to sensitive information disclosure](https://hackerone.com/reports/401793) — Grab · Cross-site Scripting (XSS) - Generic
- [464 upvotes, $10,000] [Access to multiple production Grafana dashboards](https://hackerone.com/reports/663628) — Snapchat · Information Disclosure
- [458 upvotes, $39,999.99] [\[Pre-Submission\]\[H1-4420-2019\] API access to Phabricator on code.uberinternal.com from leaked certificate in git repo](https://hackerone.com/reports/591813) — Uber · Insecure Storage of Sensitive Information
- [436 upvotes, $15,000] [Open prod Jenkins instance](https://hackerone.com/reports/231460) — Snapchat · Information Disclosure
- [429 upvotes, $12,500] [An attacker can can view any hacker email via /SaveCollaboratorsMutation operation name](https://hackerone.com/reports/2032716) — HackerOne · Information Disclosure
- [410 upvotes, $10,000] [gitlab-workhorse bypass in Gitlab::Middleware::Multipart allowing files in `allowed_paths` to be read](https://hackerone.com/reports/850447) — GitLab · Information Disclosure
- [408 upvotes, $5,000] [Employee's GitHub Token Found In Travis CI Build Logs](https://hackerone.com/reports/496937) — Superhuman (formerly Grammarly) · Information Disclosure
- [380 upvotes, $0] [Physical Laptop Takeover](https://hackerone.com/reports/393615) — Ed · Privacy Violation
- [376 upvotes, $4,000] [Reflected XSS and sensitive data exposure, including payment details, on lioncityrentals.com.sg](https://hackerone.com/reports/340431) — Uber · Cleartext Transmission of Sensitive Information
- [366 upvotes, $12,000] [JSON serialization of any Project model results in all Runner tokens being exposed through Quick Actions](https://hackerone.com/reports/509924) — GitLab · Information Disclosure
- [355 upvotes, $10,000] [Partial disclosure of report activity through new "Export as .zip" feature](https://hackerone.com/reports/182358) — HackerOne · Information Disclosure
- [344 upvotes, $0] [Github information leaked](https://hackerone.com/reports/676212) — Semrush · Information Disclosure
- [343 upvotes, $500] [Web cache poisoning attack leads to user information and more](https://hackerone.com/reports/492841) — Postmates · Violation of Secure Design Principles
- [332 upvotes, $0] [Connection informaton is sent to a third-party service](https://hackerone.com/reports/752402) — Nord Security · Privacy Violation
- [321 upvotes, $1,500] [AWS bucket leading to iOS test build code and configuration exposure](https://hackerone.com/reports/404822) — Slack · Information Disclosure
- [287 upvotes, $10,000] [Information Disclosure in /skills call](https://hackerone.com/reports/188719) — HackerOne · Information Disclosure
- [280 upvotes, $0] [Brave Browser Tor Window leaks user's real IP to the external DNS server](https://hackerone.com/reports/1077022) — Brave Software · Information Disclosure
- [278 upvotes, $0] [Exfiltrating a victim's exact location (to within 5m)](https://hackerone.com/reports/1234406) — Bumble · Information Disclosure
- [269 upvotes, $12,500] [Internal attachments can be exported via "Export as .zip" feature](https://hackerone.com/reports/186230) — HackerOne · Information Disclosure
- ... 1986 more in reports.md (use skill_read {id:"h1-info-disclosure", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 2010 report(s) mapped to this class
- Related WebAegis skill: api-secret-exposure-triage
- Related WebAegis skill: hunt-source-leak
- Related WebAegis skill: js-secrets-extraction
- Related WebAegis skill: h1-authorization
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
