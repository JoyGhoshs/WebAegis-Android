---
name: h1-misconfiguration
description: Disclosed-report playbook for security misconfiguration: default creds/panels, exposed services, CORS/permissions and impact-focused proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api, network
tags: misconfiguration, default-credentials, default-panel, cors, exposed-service, debug, permissions
---
# HackerOne Misconfiguration Playbook — Misconfiguration, default credentials and exposed services

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 200 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-misconfiguration and evidence references.

## When to use
- When the target surface or candidate matches misconfiguration, default credentials and exposed services (misconfiguration, default-credentials, default-panel, cors, exposed-service, debug); read similar case studies and apply the workflow.

## Workflow
1. Inventory exposed services and configuration surfaces: admin panels, management interfaces, cloud storage/buckets, debug/metrics, default installs, CORS policies, directory listing and permissive permissions.
2. Check known default/documented credentials and open admin/service interfaces only within authorized scope; verify actual access and avoid changing state.
3. Test CORS with credentialed requests to arbitrary/null origins, exposed internal services, misconfigured proxies and default files.
4. Confirm concrete security impact (unauthorized access/data/action) rather than missing-header hygiene; use minimal read-only proof and mask data.
5. Record exact endpoint/service, configuration evidence, credentials source (masked) and access outcome.
6. Submit with skillId h1-misconfiguration with proof of unauthorized access or exploitable misconfiguration.

## High-value patterns from disclosed reports
- Default admin panels/credentials on management interfaces, databases, dashboards and devices.
- Exposed cloud buckets/storage with sensitive data; permissive IAM/public listings.
- CORS origin reflection with credentials enabling authenticated data theft.
- Debug/metrics/actuator/health endpoints with internal info or control.
- Permissive file/directory permissions, directory listing, source/config exposure.
- Exposed internal services/proxies and default sample apps; TLS/domain/email configuration only with concrete abuse impact.

## Required evidence
- Exact endpoint/service/config and observed response/access.
- Proof of unauthorized access or exploitable capability (minimal read-only).
- Credential source masked; no state changes or real data dumps.
- Clear impact beyond hygiene/best-practice observations.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-misconfiguration and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Missing security headers or generic hardening advice with no impact.
- Public-by-design services/data.
- Speculative config claims without fetching the endpoint.
- State-changing or destructive actions on admin/default services.

## Top disclosed HackerOne reports (24 of 200)
- [234 upvotes, $12,500] [Spring Actuator endpoints publicly available and broken authentication](https://hackerone.com/reports/838635) — LY Corporation · Misconfiguration
- [227 upvotes, $12,500] [Internal Access to Hackerone confluence Docs](https://hackerone.com/reports/3113398) — HackerOne · Misconfiguration
- [221 upvotes, $0] [Ability To Delete User(s) Account Without User Interaction](https://hackerone.com/reports/928255) — GitLab · Misconfiguration
- [143 upvotes, $5,000] [Spring Actuator endpoints publicly available, leading to account takeover](https://hackerone.com/reports/862589) — LY Corporation · Misconfiguration
- [131 upvotes, $0] [Session Cookie Leakage via Static Header Field in WebViewerFragment](https://hackerone.com/reports/3475626) — LinkedIn · Misconfiguration
- [109 upvotes, $0] [DLL side-loading vulnerability in Sony Music Center for PC Ver. 2.7.2 (Latest version)](https://hackerone.com/reports/3355766) — Sony · Uncontrolled Search Path Element
- [106 upvotes, $0] [Rate limit bypass on passport.acronis.work using X-Forwarded-For request header](https://hackerone.com/reports/2627062) — Acronis
- [102 upvotes, $1,000] [Wordpress Takeover using setup configuration at http://████.edu \[HtUS\]](https://hackerone.com/reports/1626205) — U.S. Dept Of Defense · Misconfiguration
- [101 upvotes, $6,300] [Exposed Cortex API at https://cortex-ingest.shopifycloud.com/](https://hackerone.com/reports/1258871) — Shopify · Misconfiguration
- [101 upvotes, $0] [Mass account takeover!](https://hackerone.com/reports/1634165) — Stripe · Misconfiguration
- [100 upvotes, $1,000] [Lack of URL normalization renders Blocked-Previews feature ineffectual](https://hackerone.com/reports/1102764) — Slack · Security Through Obscurity
- [98 upvotes, $560] [Safe Redirect Bypass](https://hackerone.com/reports/945990) — X / xAI · Security Through Obscurity
- [97 upvotes, $0] [Cross-origin resource sharing misconfig | steal user information](https://hackerone.com/reports/235200) — Semrush · Misconfiguration
- [90 upvotes, $0] [Complete Admin account takeover due to PhpDebugBar turned on in Uber's production server](https://hackerone.com/reports/1883806) — Uber · Misconfiguration
- [79 upvotes, $0] [Subdomain takeover in Gitlab pages](https://hackerone.com/reports/2523654) — GitLab · Misconfiguration
- [79 upvotes, $0] [Subdomain takeover on one of the subdomain under mozaws.net](https://hackerone.com/reports/2269867) — Mozilla · Misconfiguration
- [78 upvotes, $0] [admin.shopify.com: Shopify Flow continues sending internal emails to a configured recipient after the staff author is removed](https://hackerone.com/reports/3628961) — Shopify
- [75 upvotes, $500] [Subdomain takeover on a subdomain under firefox.com](https://hackerone.com/reports/2899858) — Mozilla · Misconfiguration
- [75 upvotes, $0] [Non-Production API Endpoints for the Forecast Service Fail to Log to CloudTrail Resulting in Silent Permission Enumeration](https://hackerone.com/reports/3022516) — AWS VDP · Insufficient Logging
- [74 upvotes, $0] [Host Header Attac](https://hackerone.com/reports/2627221) — RubyGems
- [72 upvotes, $0] [Remove obsolete domain from handbook subdomain](https://hackerone.com/reports/2599840) — GitLab · Misconfiguration
- [70 upvotes, $560] [Chained open redirects and use of Ideographic Full Stop defeat Twitter's approach to blocking links](https://hackerone.com/reports/1032610) — X / xAI · Security Through Obscurity
- [69 upvotes, $0] [Non-Production API Endpoints for the Amazon S3 Tables Service Fails to Log to CloudTrail Resulting in Silent Permission Enumeration](https://hackerone.com/reports/3780277) — AWS VDP · Insufficient Logging
- [68 upvotes, $0] [Unauthenticated API allows reading, writing to and deleting any user's private chat history on ████████](https://hackerone.com/reports/4020767) — Essity · Misconfiguration
- ... 176 more in reports.md (use skill_read {id:"h1-misconfiguration", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 200 report(s) mapped to this class
- Related WebAegis skill: bb-recon
- Related WebAegis skill: h1-info-disclosure
- Related WebAegis skill: h1-authorization
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
