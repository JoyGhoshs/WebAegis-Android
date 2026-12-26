---
name: h1-mobile
description: Disclosed-report playbook for mobile apps: APK/IPA analysis, deep links, WebViews, exported components, hardcoded secrets and live API proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: mobile, web, api
tags: mobile, android, ios, deep-link, webview, exported-component, apk, ipa
---
# HackerOne Mobile Playbook — Mobile application security and API surface

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 195 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-mobile and evidence references.

## When to use
- When the target surface or candidate matches mobile application security and api surface (mobile, android, ios, deep-link, webview, exported-component); read similar case studies and apply the workflow.

## Workflow
1. Obtain the in-scope app binary/package; inspect manifest/plist, strings, resources, JS bundles and network config for endpoints, deep links, exported components and secrets (mask values).
2. Enumerate mobile API hosts and auth flows; replay them with http_request/browser tools and compare to web surface (version gaps, missing authz, IDOR).
3. Test deep links/universal links: route hijacking, auth token leakage, open redirect into WebView, intent/component abuse and deep-link-triggered state changes.
4. Inspect WebViews for JS bridges, file access, URL allowlists/redirects, mixed content and DOM XSS.
5. Check local storage/keychain/keystore, certificate pinning/cleartext traffic and exported activities/providers/receivers (only safe read-only proof).
6. Prove impact live through API/deep-link/session behavior with controlled accounts; avoid real user data or device compromise.
7. Submit with skillId h1-mobile with artifact/file:line, endpoint/component and executed proof.

## High-value patterns from disclosed reports
- APK/IPA hardcoded secrets/API keys and endpoints (verify validity and mask values).
- Deep link/universal link auth bypass, token theft, open redirect and WebView injection.
- Exported Android components, intent redirection, content provider traversal and iOS URL schemes.
- WebView JS bridge/XSS, local file access and URL allowlist bypass.
- API IDOR/authz gaps reachable from the mobile client; old API versions used by older app versions.
- Cleartext traffic/certificate validation gaps in authorized test setup; insecure local storage/backup and clipboard leakage; app-link collision/task hijacking.

## Required evidence
- Exact artifact/file:line or component and affected app version.
- Deep link/request/component input and observed behavior/response.
- Live API/session proof with controlled accounts; masked tokens/PII.
- Clear in-scope app/version and no real-device compromise.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-mobile and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Hardcoded public API keys with no abuse path/impact.
- Static binary observation without a live/behavioral proof when testable.
- Out-of-scope app versions or third-party SDK-only generic issues.
- Device takeover, malware or real user harm.

## Top disclosed HackerOne reports (24 of 195)
- [375 upvotes, $0] [CVE-2019-5765: 1-click HackerOne account takeover on all Android devices](https://hackerone.com/reports/563870) — Chrome
- [371 upvotes, $0] [Multiple bugs leads to RCE on TikTok for Android](https://hackerone.com/reports/1065500) — TikTok · Improper Export of Android Application Components
- [321 upvotes, $1,500] [AWS bucket leading to iOS test build code and configuration exposure](https://hackerone.com/reports/404822) — Slack · Information Disclosure
- [311 upvotes, $1,000] [\[Razer Pay Mobile App\] Broken access control allowing other user's bank account to be deleted](https://hackerone.com/reports/757095) — Razer · Improper Authorization
- [278 upvotes, $0] [Golden techniques to bypass host validations in Android apps](https://hackerone.com/reports/431002) — ██████
- [224 upvotes, $1,540] [Periscope android app deeplink leads to CSRF in follow action](https://hackerone.com/reports/583987) — X / xAI · Cross-Site Request Forgery (CSRF)
- [186 upvotes, $10,000] [read new emails from any inbox IOS APP in notification center](https://hackerone.com/reports/977212) — Mail.ru · Insecure Direct Object Reference (IDOR)
- [171 upvotes, $0] [CVE-2020-8913 - Persistent arbitrary code execution in Android's Google Play Core Library: details, explanation and the PoC](https://hackerone.com/reports/971386) — Google
- [142 upvotes, $1,120] [url that twitter mobile site can not load](https://hackerone.com/reports/500686) — X / xAI · Uncontrolled Resource Consumption
- [139 upvotes, $1,000] [XSS via message subject - mobile application](https://hackerone.com/reports/368912) — Mail.ru · Cross-site Scripting (XSS) - DOM
- [119 upvotes, $2,940] [Changing email address on Twitter for Android unsets "Protect your Tweets"](https://hackerone.com/reports/472013) — X / xAI · Privacy Violation
- [115 upvotes, $750] [Possible to steal any protected files on Android](https://hackerone.com/reports/377107) — ownCloud · Information Disclosure
- [98 upvotes, $0] [Ability to Add and Verify Uncontrolled Mobile Numbers Leading to Account Takeover (ATO)](https://hackerone.com/reports/2762462) — MTN Group · Authentication Bypass Using an Alternate Path or Channel
- [96 upvotes, $0] [Disclosure of all uploads to Cloudinary via hardcoded api secret in Android app](https://hackerone.com/reports/351555) — Reverb.com
- [90 upvotes, $500] [Bypass of biometrics security functionality is possible in Android application (com.shopify.mobile)](https://hackerone.com/reports/637194) — Shopify · Improper Authentication - Generic
- [87 upvotes, $0] [MetaMask Browser URL and Transaction Origin Spoofing - Metamask wallet Android & Metamask wallet iOS](https://hackerone.com/reports/1751333) — MetaMask · Cross-site Scripting (XSS) - Stored
- [84 upvotes, $1,000] [\[Razer Pay Android App\] Multiple vulnerabilities chained to allow "RedPacket" money to be stolen by a 3rd party](https://hackerone.com/reports/753280) — Razer · Improper Authorization
- [84 upvotes, $0] [Grammarly Keyboard for Android <4.1 leaks user input through logs (except for sensitive input fields)](https://hackerone.com/reports/462416) — Superhuman (formerly Grammarly) · Information Exposure Through Debug Information
- [82 upvotes, $0] [Domain highlighting on External link warning is not working on Chrome & Microsoft Edge browsers on Mobile](https://hackerone.com/reports/2553026) — HackerOne · Violation of Secure Design Principles
- [79 upvotes, $250] [Reflect XSS on Mobile Search page](https://hackerone.com/reports/380246) — Pornhub · Cross-site Scripting (XSS) - Reflected
- [79 upvotes, $0] [Sensitive Info Leak - An Attacker Can Retrieve All the Users Mobile Numbers at https://website-api.production.curve.app/api/waitlist/us](https://hackerone.com/reports/902733) — Curve · Cleartext Transmission of Sensitive Information
- [76 upvotes, $0] [Grammarly Keyboard for Android "Authorization Code with PKCE" flow implementation vulnerability that allows account takeover](https://hackerone.com/reports/824931) — Superhuman (formerly Grammarly) · Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
- [75 upvotes, $0] [\[Mail.Ru Android\] Typo in permission name allows to write contacts without user knowledge](https://hackerone.com/reports/440749) — Mail.ru
- [68 upvotes, $0] [\[Zomato Android/iOS\] Theft of user session](https://hackerone.com/reports/328486) — Eternal
- ... 171 more in reports.md (use skill_read {id:"h1-mobile", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 195 report(s) mapped to this class
- Related WebAegis skill: hunt-source-leak
- Related WebAegis skill: client-reverse
- Related WebAegis skill: h1-api
- Related WebAegis skill: h1-idor
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
