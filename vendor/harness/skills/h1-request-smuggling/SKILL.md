---
name: h1-request-smuggling
description: Disclosed-report playbook for HTTP request smuggling/desync: front-end/back-end fingerprinting, bounded CL/TE/H2 differential probes.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: request-smuggling, http-smuggling, desync, cl-te, te-cl, h2-smuggling
---
# HackerOne Request Smuggling Playbook — HTTP request smuggling and desync

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 76 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-request-smuggling and evidence references.

## When to use
- When the target surface or candidate matches http request smuggling and desync (request-smuggling, http-smuggling, desync, cl-te, te-cl, h2-smuggling); read similar case studies and apply the workflow.

## Workflow
1. Fingerprint the edge/front-end and origin stack (CDN/proxy/server headers, HTTP/1.1 vs HTTP/2 support, normalization behavior).
2. Identify desync-prone paths: keep-alive endpoints, proxy chains, redirects, file uploads and requests with unusual headers.
3. Run bounded differential probes for CL.TE, TE.CL, TE.TE, CL.0 and H2.CL/H2.TE using a unique canary path and timing/response comparisons; capture raw requests.
4. Confirm desync with a minimal reproducible pair of requests showing prefix/smuggled response or timing differential; avoid poisoning other users and stop after proof.
5. Do not flood, target third-party caches or attempt destructive smuggling; follow safe-harbor scope strictly.
6. Record exact raw requests (via shell/curl or http_request), headers used, timing/response difference and canary.
7. Submit with skillId h1-request-smuggling with bounded proof and affected hop explanation.

## High-value patterns from disclosed reports
- CL.TE/TE.CL/TE.TE parser disagreements with obfuscated Transfer-Encoding/Content-Length headers.
- CL.0 and H2.CL/H2.TE desync variants; HTTP/2 downgrade ambiguity.
- Differential timing/single-request smuggle on front-end/origin chain.
- Request splitting/CRLF in path/header leading to smuggling.
- Connection reuse/response queue poisoning in controlled minimal test.
- Desync to bypass auth/routing or capture another request only with safe canary; proxy normalization differences (case, whitespace, duplicate headers).

## Required evidence
- Exact endpoint and raw request bytes/headers used.
- Differential/timing or smuggled canary response proof with repeated confirmation.
- Description of the front-end/back-end parser disagreement.
- Bounded, safe test with no third-party/cache/user poisoning.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-request-smuggling and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Scanner-only warning without differential proof.
- Repeated high-volume/poisoning attacks or DoS.
- Normal proxy behavior with no parser differential.
- Attacks on other users/third-party caches.

## Top disclosed HackerOne reports (24 of 76)
- [2687 upvotes, $20,000] [Bypass for #488147 enables stored XSS on https://paypal.com/signin again](https://hackerone.com/reports/510152) — PayPal · HTTP Request Smuggling
- [870 upvotes, $0] [Mass account takeovers using HTTP Request Smuggling on https://slackb.com/ to steal session cookies](https://hackerone.com/reports/737140) — Slack · HTTP Request Smuggling
- [685 upvotes, $18,900] [Stored XSS on https://paypal.com/signin via cache poisoning](https://hackerone.com/reports/488147) — PayPal · HTTP Request Smuggling
- [565 upvotes, $0] [Request smuggling on admin-official.line.me could lead to account takeover](https://hackerone.com/reports/740037) — LY Corporation · HTTP Request Smuggling
- [559 upvotes, $0] [Stealing Zomato X-Access-Token: in Bulk using HTTP Request Smuggling on api.zomato.com](https://hackerone.com/reports/771666) — Eternal · HTTP Request Smuggling
- [490 upvotes, $3,000] [Password theft login.newrelic.com via Request Smuggling](https://hackerone.com/reports/498052) — New Relic · HTTP Request Smuggling
- [300 upvotes, $7,500] [HTTP Request Smuggling via HTTP/2](https://hackerone.com/reports/1211724) — Basecamp · HTTP Request Smuggling
- [300 upvotes, $0] [HTTP request Smuggling](https://hackerone.com/reports/867952) — Helium · HTTP Request Smuggling
- [241 upvotes, $5,000] [HTTP request smuggling (?) canpol.deti.mail.ru](https://hackerone.com/reports/957881) — Mail.ru
- [160 upvotes, $750] [HTTP Request Smuggling on https://labs.data.gov](https://hackerone.com/reports/726773) — GSA Bounty · HTTP Request Smuggling
- [139 upvotes, $500] [HTTP Request Smuggling at app.workbox.dk](https://hackerone.com/reports/919988) — Visma Public · HTTP Request Smuggling
- [134 upvotes, $0] [HTTP Request Smuggling due to CR-to-Hyphen conversion](https://hackerone.com/reports/922597) — Node.js · HTTP Request Smuggling
- [123 upvotes, $500] [HTTP Request Smuggling on vpn.lob.com](https://hackerone.com/reports/694604) — Lob · HTTP Request Smuggling
- [122 upvotes, $0] [Improper HTTP header block termination in llhttp](https://hackerone.com/reports/2054283) — Node.js · HTTP Request Smuggling
- [116 upvotes, $6,000] [HTTP Request Smuggling in Transform Rules using hexadecimal escape sequences in the concat() function](https://hackerone.com/reports/1478633) — Cloudflare Public Bug Bounty · HTTP Request Smuggling
- [105 upvotes, $0] [HTTP request smuggling using malformed Transfer-Encoding header](https://hackerone.com/reports/735748) — Node.js · HTTP Request Smuggling
- [93 upvotes, $4,660] [Possibility of Request smuggling attack](https://hackerone.com/reports/2280391) — Internet Bug Bounty · HTTP Request Smuggling
- [74 upvotes, $4,000] [Pause-based desync in Apache HTTPD](https://hackerone.com/reports/1667974) — Internet Bug Bounty · HTTP Request Smuggling
- [74 upvotes, $0] [HTTP SMUGGLING EXPOSED HMAC/DOS](https://hackerone.com/reports/753939) — Magic · HTTP Request Smuggling
- [57 upvotes, $4,660] [CVE-2024-21733 Apache Tomcat HTTP Request Smuggling (Client- Side Desync) (CWE: 444)](https://hackerone.com/reports/2327341) — Internet Bug Bounty · HTTP Request Smuggling
- [54 upvotes, $1,500] [HTTP Request Smuggling via Unsanitized Hop-by-Hop Headers](https://hackerone.com/reports/3622877) — Cloudflare Public Bug Bounty · Improper Access Control - Generic
- [53 upvotes, $0] [Potential HTTP Request Smuggling in ruby webrick](https://hackerone.com/reports/965267) — Ruby · HTTP Request Smuggling
- [51 upvotes, $4,660] [Request Smuggling in Apache Tomcat (Important, CVE-2023-45648)](https://hackerone.com/reports/2299692) — Internet Bug Bounty · HTTP Request Smuggling
- [49 upvotes, $0] [HTTP Request Smuggling via Connection: close<TAB> in Node.js llhttp parser](https://hackerone.com/reports/3723248) — Node.js · HTTP Request Smuggling
- ... 52 more in reports.md (use skill_read {id:"h1-request-smuggling", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 76 report(s) mapped to this class
- Related WebAegis skill: hunt-http-smuggling
- Related WebAegis skill: web-cache-desync-cdn
- Related WebAegis skill: h1-web-cache
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
