# HackerOne Clickjacking Playbook — Clickjacking and UI redressing

Skill id: h1-clickjacking | report count: 172 | tags: clickjacking, ui-redressing, iframe, x-frame-options, csp-frame-ancestors, double-clickjacking
Description: Disclosed-report playbook for clickjacking: frame-ancestors/XFO gaps, framed UI proof and double-clickjacking/drag-drop impact.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

## Workflow
1. Identify sensitive pages: account settings, email/password change, MFA/2FA disable, OAuth/consent/authorize screens, payment/transfer, admin actions and delete/confirm dialogs.
2. Inspect X-Frame-Options and CSP frame-ancestors headers (including redirects and error pages) and test framing with a minimal local HTML PoC in the browser tool.
3. Confirm the page renders in an iframe with the victim session and the target control is actionable/visible enough to click or trick.
4. Test modern variants: double-clickjacking (two-step / fullscreen), drag-and-drop, iframe overlays, popup/pointer tricks, mobile viewport, and sandbox/allow attributes.
5. Prove an actual state-changing or authorization outcome with a controlled account or consent action; avoid credential phishing or harmful actions on others.
6. Capture the framing headers, PoC HTML and observed click/state-change evidence.
7. Submit with skillId h1-clickjacking with endpoint, missing framing control and actionable impact.

## High-value patterns from disclosed reports
- Missing/weak X-Frame-Options or CSP frame-ancestors on settings, OAuth consent, payments and admin pages.
- Double-clickjacking bypassing click confirmations; fullscreen/pointer lock tricks.
- Drag-and-drop or selection-based UI redressing; iframe overlay on delete/transfer/role buttons.
- OAuth consent frameable leading to token/app authorization; 2FA disable or email change frameable.
- Frameable error/redirect pages with sensitive actions and multi-step flows frameable end-to-end.
- Old browser-specific or mobile viewport framing gaps; framing through same-origin gadgets or cached pages.

## Required evidence
- Exact endpoint/URL and response headers (X-Frame-Options/CSP frame-ancestors).
- Proof the sensitive page renders inside an attacker-controlled iframe in browser.
- Actionable impact evidence (state change or consent with controlled account).
- PoC HTML or steps; no credential phishing or real-user harm.

## Reject / suppress
- Non-sensitive page framing or pages requiring no action.
- Missing XFO header only without a sensitive framed action/impact.
- Speculative clickjacking without an in-browser framed proof.
- Phishing-like credential capture or real account actions.

## Top disclosed HackerOne reports (20 of 172)
- [282 upvotes, $3,500] [Cross-site Scripting (XSS) - Stored in RDoc wiki pages](https://hackerone.com/reports/662287) — GitLab · UI Redressing (Clickjacking)
- [172 upvotes, $3,000] [RCE of Burp Scanner / Crawler via Clickjacking](https://hackerone.com/reports/1274695) — PortSwigger Web Security · Command Injection - Generic
- [144 upvotes, $1,120] [Twitter Periscope Clickjacking Vulnerability](https://hackerone.com/reports/591432) — X / xAI · UI Redressing (Clickjacking)
- [134 upvotes, $0] [Highly wormable clickjacking in player card](https://hackerone.com/reports/85624) — X / xAI · UI Redressing (Clickjacking)
- [90 upvotes, $0] [Clickjacking on donation page](https://hackerone.com/reports/921709) — WordPress · UI Redressing (Clickjacking)
- [80 upvotes, $0] [Clickjacking in main domain https://topechelon.com/](https://hackerone.com/reports/2964441) — Top Echelon Software
- [70 upvotes, $200] [clickjacing can lead to account takeover](https://hackerone.com/reports/2119892) — pixiv · UI Redressing (Clickjacking)
- [65 upvotes, $0] [HTTP Parameter Pollution using semicolons in iframe element at hackerone.com/careers allows loading external Greenhouse forms](https://hackerone.com/reports/298265) — HackerOne
- [64 upvotes, $0] [Viral Direct Message Clickjacking via link truncation leading to capture of both Google credentials & installation of malicious 3rd party Twitter App](https://hackerone.com/reports/643274) — X / xAI · UI Redressing (Clickjacking)
- [57 upvotes, $0] [Double Clickjacking Attack on WakaTime OAuth Authorization Flow at https://wakatime.com/oauth/authorize](https://hackerone.com/reports/3287060) — WakaTime · Violation of Secure Design Principles
- [55 upvotes, $0] [Sensitive Clickjacking on admin login page.](https://hackerone.com/reports/389145) — Shipt · UI Redressing (Clickjacking)
- [49 upvotes, $0] [Stealing User emails by clickjacking cards.twitter.com/xxx/xxx](https://hackerone.com/reports/154963) — X / xAI · UI Redressing (Clickjacking)
- [44 upvotes, $0] [Clickjacking vkpay](https://hackerone.com/reports/374817) — VK.com · UI Redressing (Clickjacking)
- [35 upvotes, $0] [Change contents of the careers iframe in https://corp.badoo.com/jobs](https://hackerone.com/reports/147776) — Bumble
- [32 upvotes, $0] [\[api.tumblr.com\] Exploiting clickjacking vulnerability to trigger self DOM-based XSS](https://hackerone.com/reports/953579) — Automattic · UI Redressing (Clickjacking)
- [28 upvotes, $0] [URL is vulnerable to clickjacking https://app.passit.io/](https://hackerone.com/reports/530008) — Passit · UI Redressing (Clickjacking)
- [27 upvotes, $500] [Clickjacking Vulnerability Can Leads To Delete Developer APP](https://hackerone.com/reports/1416612) — TikTok · UI Redressing (Clickjacking)
- [22 upvotes, $80] [Clickjacking at ylands.com](https://hackerone.com/reports/405342) — BOHEMIA INTERACTIVE a.s. · UI Redressing (Clickjacking)
- [21 upvotes, $0] [Clickjacking in the admin page](https://hackerone.com/reports/728004) — Rocket.Chat · UI Redressing (Clickjacking)
- [19 upvotes, $0] [Clickjacking on cas.acronis.com login page](https://hackerone.com/reports/971234) — Acronis · UI Redressing (Clickjacking)

Related WebAegis skills: hunt-csrf, h1-oauth
