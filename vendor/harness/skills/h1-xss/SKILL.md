---
name: h1-xss
description: Disclosed-report playbook for reflected, stored, DOM and blind XSS: context mapping, harmless marker proofs and escalation paths.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: xss, cross-site-scripting, reflected-xss, stored-xss, dom-xss, html-injection, csp-bypass
---
# HackerOne XSS Playbook — Cross-Site Scripting (reflected, stored, DOM, blind)

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 2675 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-xss and evidence references.

## When to use
- When the target surface or candidate matches cross-site scripting (reflected, stored, dom, blind) (xss, cross-site-scripting, reflected-xss, stored-xss, dom-xss, html-injection); read similar case studies and apply the workflow.

## Workflow
1. Inventory every input that is reflected, persisted or reaches a DOM sink: query/body params, URL fragments, path segments, headers (Referer/User-Agent/X-Forwarded-Host), filenames, profile fields, markdown/HTML editors, support tickets, exports and API JSON fields.
2. Classify the exact output context before payload iteration (HTML body, attribute, URL/href, JS string, template literal, CSS, DOM innerHTML/eval/location/document.write) using the raw response or browser snapshot.
3. Probe with a unique harmless marker (h1probe<random>) to confirm reflection/storage and encoding; then use a minimal non-destructive execution proof in the right context (browser title/DOM marker).
4. For stored XSS, write through the normal feature flow in a controlled account and re-open the victim/admin/export view in a separate browser context; confirm storage and rendering path, not just immediate echo.
5. For DOM XSS, trace source→sink in captured scripts/source maps (postMessage, location.hash/search, document.referrer, innerHTML, eval, insertAdjacentHTML) and prove execution with browser_eval/title marker.
6. When encoding/CSP/DOMPurify blocks the naive payload, test documented bypass classes (context breakout, double encoding, mXSS, script gadgets, JSONP/whitelisted origins) one at a time and record the exact bypass.
7. Capture the request, response snippet or browser marker (title/DOM/console) and submit with skillId h1-xss; mask cookies/PII.

## High-value patterns from disclosed reports
- Encoding mismatches: HTML-entity output in attribute context, single-quote vs double-quote escapes, JS string termination, URL scheme injection (javascript:/data:), CSS expression/import.
- Stored XSS in low-visibility fields: profile names, support tickets, filenames, SVG/XML uploads, markdown/PDF/email renderers, CSV/formula exports, admin moderation and notification views.
- DOM XSS sinks reached from postMessage (missing origin check), window.name, location.hash, document.referrer, localStorage/sessionStorage and API JSON consumed by innerHTML.
- Markdown/rich-text/template sanitizer bypasses (mXSS, namespace confusion, MathML/SVG, DOMPurify version-specific gadgets, allowlisted script gadgets).
- Header/parameter reflection (Host/X-Forwarded-Host/Referer/404 templates), self-XSS chains that become real, and WAF normalization bypasses (case/unicode/entities/double encoding/alternate content-types).
- Blind XSS in admin panels/log viewers via controlled callback canary or unique marker; confirm the admin/background render before claiming impact.

## Required evidence
- Exact endpoint/parameter or JS source→sink file:line (script URL, line, snippet) for the input.
- Harmless marker and execution proof: browser title/DOM mutation, console marker, alert/confirm capture or response snippet showing unescaped output in a dangerous context.
- For stored XSS: the persisted request, the victim/admin/export view where it renders, and the session/role context.
- Encoding/CSP/WAF bypass details when relevant; no raw cookies or PII in evidence.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-xss and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Reflection without an execution context or a sink that can execute (plain text/escaped output).
- Self-XSS-only with no realistic attack path to another user.
- Scanner-only or generic payload list without a concrete request/response or browser marker.
- Hygiene findings (missing CSP/headers) without an actual injection proof.

## Top disclosed HackerOne reports (24 of 2675)
- [2687 upvotes, $20,000] [Bypass for #488147 enables stored XSS on https://paypal.com/signin again](https://hackerone.com/reports/510152) — PayPal · HTTP Request Smuggling
- [685 upvotes, $18,900] [Stored XSS on https://paypal.com/signin via cache poisoning](https://hackerone.com/reports/488147) — PayPal · HTTP Request Smuggling
- [684 upvotes, $0] [Reflected XSS on https://www.glassdoor.com/employers/sem-dual-lp/](https://hackerone.com/reports/846338) — Glassdoor · Cross-site Scripting (XSS) - Reflected
- [633 upvotes, $0] [Stored XSS in Wiki pages](https://hackerone.com/reports/526325) — GitLab · Cross-site Scripting (XSS) - Stored
- [614 upvotes, $0] [Stored XSS on imgur profile](https://hackerone.com/reports/484434) — Imgur · Cross-site Scripting (XSS) - Stored
- [576 upvotes, $1,000] [The return of the ＜](https://hackerone.com/reports/639684) — Rockstar Games · Cross-site Scripting (XSS) - Stored
- [552 upvotes, $0] [\[Grab Android/iOS\] Insecure deeplink leads to sensitive information disclosure](https://hackerone.com/reports/401793) — Grab · Cross-site Scripting (XSS) - Generic
- [509 upvotes, $0] [One-click account hijack for anyone using Apple sign-in with Reddit, due to response-type switch + leaking href to XSS on www.redditmedia.com](https://hackerone.com/reports/1567186) — Reddit · Improper Access Control - Generic
- [499 upvotes, $7,500] [XSS in steam react chat client](https://hackerone.com/reports/409850) — Valve · Cross-site Scripting (XSS) - Stored
- [489 upvotes, $1,989.5] [Reflected XSS in OAUTH2 login flow](https://hackerone.com/reports/697099) — LY Corporation · Cross-site Scripting (XSS) - Reflected
- [473 upvotes, $0] [Cross-Site-Scripting on www.tiktok.com and m.tiktok.com leading to Data Exfiltration](https://hackerone.com/reports/968082) — TikTok · Cross-site Scripting (XSS) - Reflected
- [455 upvotes, $0] [XSS vulnerable parameter in a location hash](https://hackerone.com/reports/146336) — Slack · Cross-site Scripting (XSS) - Generic
- [450 upvotes, $1,000] [Blind XSS on image upload](https://hackerone.com/reports/1010466) — CS Money · Cross-site Scripting (XSS) - Stored
- [420 upvotes, $0] [Panorama UI XSS leads to Remote Code Execution via Kick/Disconnect Message](https://hackerone.com/reports/631956) — Valve · Code Injection
- [403 upvotes, $0] [Stored XSS Vulnerability](https://hackerone.com/reports/643908) — WordPress · Cross-site Scripting (XSS) - Stored
- [394 upvotes, $5,000] [\[accounts.reddit.com\] Redirect parameter allows for XSS](https://hackerone.com/reports/1962645) — Reddit · Cross-site Scripting (XSS) - Generic
- [387 upvotes, $500] [Reflected XSS on www.hackerone.com and resources.hackerone.com](https://hackerone.com/reports/840759) — HackerOne · Cross-site Scripting (XSS) - Reflected
- [376 upvotes, $4,000] [Reflected XSS and sensitive data exposure, including payment details, on lioncityrentals.com.sg](https://hackerone.com/reports/340431) — Uber · Cleartext Transmission of Sensitive Information
- [360 upvotes, $5,000] [HEY.com email stored XSS](https://hackerone.com/reports/982291) — Basecamp · Cross-site Scripting (XSS) - Stored
- [357 upvotes, $0] [Blind XSS on Twitter's internal Big Data panel at █████████████](https://hackerone.com/reports/1207040) — X / xAI · Cross-site Scripting (XSS) - Stored
- [356 upvotes, $0] [Stored XSS in wordpress.com](https://hackerone.com/reports/733248) — Automattic · Cross-site Scripting (XSS) - Stored
- [356 upvotes, $0] [Reflected XSS in TikTok endpoints](https://hackerone.com/reports/1350887) — TikTok · Cross-site Scripting (XSS) - Reflected
- [341 upvotes, $1,750] [XSS while logging using Google](https://hackerone.com/reports/691611) — Shopify · Cross-site Scripting (XSS) - Reflected
- [337 upvotes, $0] [Stored XSS in Private Message component (BuddyPress)](https://hackerone.com/reports/487081) — WordPress · Cross-site Scripting (XSS) - Stored
- ... 2651 more in reports.md (use skill_read {id:"h1-xss", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 2675 report(s) mapped to this class
- Related WebAegis skill: xss-dom-live-proof
- Related WebAegis skill: modern-spa-client-surface
- Related WebAegis skill: jsmax
- Related WebAegis skill: hunt-cache-poison
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
