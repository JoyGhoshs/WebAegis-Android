---
name: h1-subdomain-takeover
description: Disclosed-report playbook for subdomain takeover: CNAME chain analysis, provider fingerprinting and unclaimed-resource verification.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, network
tags: subdomain-takeover, dangling-dns, cname, dns, cloud, cdn
---
# HackerOne Subdomain Takeover Playbook — Subdomain takeover and dangling DNS

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 221 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-subdomain-takeover and evidence references.

## When to use
- When the target surface or candidate matches subdomain takeover and dangling dns (subdomain-takeover, dangling-dns, cname, dns, cloud, cdn); read similar case studies and apply the workflow.

## Workflow
1. Enumerate in-scope subdomains and DNS records via certificate transparency, passive DNS, JS bundle domains and scope lists; focus on CNAME/A/AAAA records pointing to third-party providers.
2. Resolve CNAME chains and fingerprint the target provider response (herokuapp, github.io, s3, azurewebsites, cloudfront, fastly, shopify, readthedocs, zendesk, etc.) including status code, body and headers.
3. Identify dangling/unclaimed resources (provider-specific takeover fingerprint, NXDOMAIN/NoSuchBucket/unclaimed app) and confirm the resource can be claimed within safe boundaries.
4. Only claim/verify with a harmless canary page if the program explicitly permits it; otherwise prove the dangling state with DNS + HTTP evidence and provider docs.
5. Check variants: CNAME to deleted bucket/app, wildcard DNS, NS delegation to expired provider, dangling email/MX and CDN origin takeover.
6. Record subdomain, CNAME chain, provider fingerprint, response evidence and potential impact (cookie scope, CSP, OAuth redirect, phishing).
7. Submit with skillId h1-subdomain-takeover with DNS/HTTP evidence and confirmation that the resource is unclaimed.

## High-value patterns from disclosed reports
- CNAME to unclaimed Heroku/S3/GitHub Pages/Azure/Shopify/CDN endpoints; expired third-party service.
- Fingerprint responses: NoSuchBucket, No such app, There isn't a GitHub Pages site here, 404 provider page.
- Wildcard subdomain pointing to provider; dangling NS delegation; dangling MX/email takeover.
- Takeover enabling cookie theft, CORS trust, OAuth redirect_uri trust, CSP bypass or phishing.
- Subdomain references discovered in JS bundles, CSP headers, API base URLs and mobile configs; CNAME chains through multiple providers.
- Domains that are in scope per program policy; provider-specific claimed-inactive vs unclaimed edge cases.

## Required evidence
- Exact subdomain and full DNS CNAME/A/NS chain.
- HTTP response/body/header fingerprint showing the dangling provider resource.
- Provider documentation/behavior confirming unclaimed takeover eligibility.
- Safe claim/canary proof or permission note; impact context (cookie/CORS/OAuth).

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-subdomain-takeover and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Subdomain resolves to a live service owned by the program.
- Parked/for-sale domain or generic 404 without provider-specific dangling fingerprint.
- Out-of-scope subdomain or takeover requiring claiming someone else's resource.
- Pure DNS speculation with no HTTP/provider evidence.

## Top disclosed HackerOne reports (24 of 221)
- [783 upvotes, $0] [Subdomain Takeover to Authentication bypass](https://hackerone.com/reports/335330) — Roblox
- [311 upvotes, $0] [Subdomain takeover of datacafe-cert.starbucks.com](https://hackerone.com/reports/665398) — Starbucks · Privilege Escalation
- [183 upvotes, $0] [Authentication bypass on auth.uber.com via subdomain takeover of saostatic.uber.com](https://hackerone.com/reports/219205) — Uber · Improper Authentication - Generic
- [163 upvotes, $1,000] [Subdomain takeover of storybook.lystit.com](https://hackerone.com/reports/779442) — Lyst · Privilege Escalation
- [154 upvotes, $0] [Hacker.One Subdomain Takeover](https://hackerone.com/reports/159156) — HackerOne · Violation of Secure Design Principles
- [142 upvotes, $1,000] [Subdomain Takeover Via Insecure CloudFront Distribution cdn.grab.com](https://hackerone.com/reports/352869) — Grab · Array Index Underflow
- [134 upvotes, $0] [Subdomain takeover at info.hacker.one](https://hackerone.com/reports/202767) — HackerOne · Privilege Escalation
- [128 upvotes, $0] [Multiple Subdomain Takeovers: fly.staging.shipt.com, fly.us-west-2.staging.shipt.com, fly.us-east-1.staging.shipt.com](https://hackerone.com/reports/576857) — Shipt · Reliance on Reverse DNS Resolution for a Security-Critical Action
- [122 upvotes, $0] [Subdomain takeover of d02-1-ag.productioncontroller.starbucks.com](https://hackerone.com/reports/661751) — Starbucks · Privilege Escalation
- [122 upvotes, $0] [Subdomain takeover of mydailydev.starbucks.com](https://hackerone.com/reports/570651) — Starbucks · Externally Controlled Reference to a Resource in Another Sphere
- [114 upvotes, $3,000] [Subdomain takeover on http://fastly.sc-cdn.net/](https://hackerone.com/reports/154425) — Snapchat · Violation of Secure Design Principles
- [109 upvotes, $0] [Subdomain takeover on svcgatewayus.starbucks.com](https://hackerone.com/reports/325336) — Starbucks · Privilege Escalation
- [105 upvotes, $0] [Subdomain takeover on usclsapipma.cv.ford.com](https://hackerone.com/reports/484420) — Ford · Privilege Escalation
- [105 upvotes, $0] [Subdomain takeover on happymondays.starbucks.com due to non-used AWS S3 DNS record](https://hackerone.com/reports/186766) — Starbucks · Privilege Escalation
- [99 upvotes, $350] [Subdomain takeover of fr1.vpn.zomans.com](https://hackerone.com/reports/1182864) — Eternal · Business Logic Errors
- [95 upvotes, $500] [Subdomain takeover of resources.hackerone.com](https://hackerone.com/reports/863551) — HackerOne
- [91 upvotes, $0] [Subdomain takeover on wfmnarptpc.starbucks.com](https://hackerone.com/reports/388622) — Starbucks · Privilege Escalation
- [90 upvotes, $0] [Subdomain Takeover at creatorforum.roblox.com](https://hackerone.com/reports/264494) — Roblox · Privilege Escalation
- [84 upvotes, $0] [Subdomain takeover of v.zego.com](https://hackerone.com/reports/1180697) — Zego · Externally Controlled Reference to a Resource in Another Sphere
- [83 upvotes, $0] [Multiple Subdomain takeovers via unclaimed instances](https://hackerone.com/reports/276269) — Starbucks · Privilege Escalation
- [83 upvotes, $0] [Subdomain Takeover](https://hackerone.com/reports/180393) — Paragon Initiative Enterprises · Information Disclosure
- [82 upvotes, $0] [Potential Subdomain Takeover on IBM.com domain.](https://hackerone.com/reports/3592387) — IBM · Improper Access Control - Generic
- [79 upvotes, $0] [Subdomain takeover in Gitlab pages](https://hackerone.com/reports/2523654) — GitLab · Misconfiguration
- [79 upvotes, $0] [Subdomain takeover on one of the subdomain under mozaws.net](https://hackerone.com/reports/2269867) — Mozilla · Misconfiguration
- ... 197 more in reports.md (use skill_read {id:"h1-subdomain-takeover", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 221 report(s) mapped to this class
- Related WebAegis skill: subdomain-takeover-hunt
- Related WebAegis skill: recon-coverage-surface
- Related WebAegis skill: bb-recon
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
