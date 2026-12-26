# HackerOne SSRF Playbook — Server-Side Request Forgery (SSRF) and URL fetching

Skill id: h1-ssrf | report count: 396 | tags: ssrf, server-side-request-forgery, url-fetch, webhook, cloud-metadata, dns-rebinding
Description: Disclosed-report playbook for SSRF: fetch-parameter discovery, canary callbacks, redirect/allowlist bypasses and cloud metadata boundaries.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

## Workflow
1. Find server-side fetch sinks: avatar/image URL import, webhook testing, PDF/HTML renderers, link previews, RSS/feed import, proxy/fetch endpoints, import-from-URL, SVG/XML and redirect handling.
2. Use a controlled benign canary HTTP/DNS endpoint (own server/collaborator) to prove the server fetched your URL; record callback details.
3. Probe URL validation bypass classes: scheme changes (gopher/file/dict), allowlist suffix/userinfo confusion, redirects, DNS rebinding, numeric/hex IP encodings and URL parser differentials.
4. Only after canary confirmation test internal targets within authorized scope, starting with benign loopback/metadata read-only probes; never hit destructive internal services.
5. Compare direct vs fetched responses where output is reflected (HTML/PDF/text preview) and mask sensitive results.
6. Document the exact request, injected URL, callback or reflected response and the validation bypass used.
7. Submit with skillId h1-ssrf with endpoint/param, canary/callback proof and impact (e.g., internal reachability/metadata read).

## High-value patterns from disclosed reports
- Single URL parameter in import/fetch/preview/avatar/webhook/PDF/HTML-to-image endpoints.
- Allowlist bypass: attacker@allowed.host, allowed.host.attacker.tld, URL parser confusion, backslashes, redirects from allowed host.
- DNS rebinding and time-of-check/time-of-use DNS resolution gaps.
- Cloud metadata endpoints (169.254.169.254 etc.) and internal admin/worker services when authorized.
- Protocol smuggling (gopher/dict/file) into internal TCP services; redirect to internal host.
- SSRF via proxy/webhook/health-check features, split-URL parameter constructions (host, port, scheme fields) and header-based URL injection (X-Forwarded-Host).

## Required evidence
- Exact endpoint and URL parameter/body field.
- Canary/callback proof (HTTP request log or timing differential) or reflected internal response.
- Bypass detail (redirect, allowlist confusion, parser differential) if applicable.
- Masked sensitive data; read-only minimal internal probe only.

## Reject / suppress
- Client-side navigation/reflection only; no server-side fetch proof.
- DNS-only speculation without callback/log evidence.
- Scanning internal ranges or destructive internal requests.
- Generic URL validator comment without a concrete request/response.

## Top disclosed HackerOne reports (20 of 396)
- [653 upvotes, $0] [My Expense Report resulted in a Server-Side Request Forgery (SSRF) on Lyft](https://hackerone.com/reports/885975) — Lyft
- [587 upvotes, $0] [SSRF in Exchange leads to ROOT access in all instances](https://hackerone.com/reports/341876) — Shopify · Server-Side Request Forgery (SSRF)
- [529 upvotes, $25,000] [Server Side Request Forgery (SSRF) via Analytics Reports](https://hackerone.com/reports/2262382) — HackerOne · Server-Side Request Forgery (SSRF)
- [421 upvotes, $0] [Server-Side Request Forgery using Javascript allows to exfill data from Google Metadata](https://hackerone.com/reports/530974) — Snapchat · Server-Side Request Forgery (SSRF)
- [360 upvotes, $4,913] [Server Side Request Forgery (SSRF) at app.hellosign.com leads to AWS private keys disclosure](https://hackerone.com/reports/923132) — Dropbox · Server-Side Request Forgery (SSRF)
- [359 upvotes, $10,000] [SSRF on project import via the remote_attachment_url on a Note](https://hackerone.com/reports/826361) — GitLab · Server-Side Request Forgery (SSRF)
- [350 upvotes, $0] [Server Side Request Forgery mitigation bypass](https://hackerone.com/reports/632101) — GitLab · Server-Side Request Forgery (SSRF)
- [344 upvotes, $6,000] [Blind SSRF to internal services in matrix preview_link API](https://hackerone.com/reports/1960765) — Reddit · Server-Side Request Forgery (SSRF)
- [343 upvotes, $0] [SSRF & LFR via on city-mobil.ru](https://hackerone.com/reports/748123) — Mail.ru · Remote File Inclusion
- [323 upvotes, $3,500] [TURN server allows TCP and UDP proxying to internal network, localhost and meta-data services](https://hackerone.com/reports/333419) — Slack · Server-Side Request Forgery (SSRF)
- [302 upvotes, $17,576] [Full Response SSRF via Google Drive](https://hackerone.com/reports/1406938) — Dropbox · Server-Side Request Forgery (SSRF)
- [276 upvotes, $0] [SSRF leaking internal google cloud data through upload function \[SSH Keys, etc..\]](https://hackerone.com/reports/549882) — Vimeo · Server-Side Request Forgery (SSRF)
- [272 upvotes, $0] [SSRF on fleet.city-mobil.ru leads to local file read](https://hackerone.com/reports/748069) — Mail.ru · Server-Side Request Forgery (SSRF)
- [264 upvotes, $0] [Full read SSRF in www.evernote.com that can leak aws metadata and local file inclusion](https://hackerone.com/reports/1189367) — Evernote · Server-Side Request Forgery (SSRF)
- [261 upvotes, $3,000] [SSRF in graphQL query (pwapi.ex2b.com)](https://hackerone.com/reports/1864188) — EXNESS · Server-Side Request Forgery (SSRF)
- [238 upvotes, $4,000] [Unauthenticated blind SSRF in OAuth Jira authorization controller](https://hackerone.com/reports/398799) — GitLab · Server-Side Request Forgery (SSRF)
- [237 upvotes, $0] [SSRF & LFR on city-mobil.ru](https://hackerone.com/reports/748128) — Mail.ru · Server-Side Request Forgery (SSRF)
- [229 upvotes, $0] [Full Read SSRF on Gitlab's Internal Grafana](https://hackerone.com/reports/878779) — GitLab · Server-Side Request Forgery (SSRF)
- [225 upvotes, $0] [Unsafe charts embedding implementation leads to cross-account stored XSS and SSRF](https://hackerone.com/reports/708589) — New Relic · Cross-site Scripting (XSS) - Stored
- [221 upvotes, $0] [Unauthenticated SSRF in jira.tochka.com leading to RCE in confluence.bank24.int](https://hackerone.com/reports/713900) — QIWI · Code Injection

Related WebAegis skills: ssrf-open-redirect-safe, h1-open-redirect, bb-cloud
