# HackerOne Other Patterns Playbook — Other disclosed web/parser vulnerability patterns

Skill id: h1-misc | report count: 947 | tags: other, misc, edge-case, parser, llm, prompt-injection, phishing, emerging
Description: Disclosed-report patterns not covered by a single class: parser/edge-case flaws, LLM/prompt issues, phishing-like logic and emerging bugs.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

## Workflow
1. Locate the closest class skill first; if none fits, inspect reports.md case studies for similar titles/components and understand the root cause pattern.
2. Identify the affected component, input, invariant or trust boundary and the exact observable impact.
3. Reproduce minimally with a harmless marker or controlled test account; avoid destructive side effects or real user data.
4. Confirm the finding with exact request/response/artifact evidence and compare against expected behavior.
5. If it is a known CVE/version issue, cross-check with cve_intel and verify_cve; if LLM-related use harmless prompt-injection markers and data-boundary proofs.
6. Document exact endpoint/artifact, observed behavior and impact; mask secrets/PII.
7. Submit with skillId h1-misc and the most relevant class skill when applicable.

## High-value patterns from disclosed reports
- Parser/normalization edge cases, host/URL confusion, unusual canonicalization, encoding errors.
- LLM prompt injection/misinformation/data leakage with harmless canary markers and boundary proofs.
- Phishing/spoofing/content-spoofing flows enabled by application behavior or email/DNS gaps.
- Cache/route identity confusion and server-software semantic bugs.
- URL parser differentials, HTTP header semantic confusion and origin validation errors.
- Reports with missing/incomplete taxonomy metadata; review title/component and pick a more specific h1 skill if possible.

## Required evidence
- Exact endpoint/artifact and request/response or file:line.
- Minimal reproducible behavior with harmless marker/controlled account.
- Root-cause boundary/invariant violated and impact.
- Masked secrets/PII; no destructive or real-user harm.

## Reject / suppress
- Non-security bug, feature request or duplicate without impact.
- Speculative behavior without executed proof.
- Reports needing another class skill without applying that skill.
- Harm to real users or destructive actions.

## Top disclosed HackerOne reports (20 of 947)
- [3006 upvotes, $0] [Takeover an account that doesn't have a Shopify ID and more](https://hackerone.com/reports/867513) — Shopify
- [1601 upvotes, $50,000] [Github access token exposure](https://hackerone.com/reports/1087489) — Shopify
- [809 upvotes, $0] [WannaCrypt “Killswitch”](https://hackerone.com/reports/228648) — HackerOne
- [426 upvotes, $0] [June 2022 Incident Report](https://hackerone.com/reports/1622449) — HackerOne
- [362 upvotes, $250] [URL link spoofing](https://hackerone.com/reports/481472) — Slack · Phishing
- [318 upvotes, $0] [An attacker can archive and unarchive any structured scope object on HackerOne](https://hackerone.com/reports/1501611) — HackerOne
- [310 upvotes, $0] [Able to Takeover Merchants Accounts Even They Have Already Setup SSO, After Bypassing the Email Confirmation](https://hackerone.com/reports/796956) — Shopify
- [228 upvotes, $0] [HackerOne SAML signup domain enforcement bypass results in unauthorized access to HackerOne PullRequest organization](https://hackerone.com/reports/2101076) — HackerOne · Improper Null Termination
- [222 upvotes, $0] [Github Account hijack through broken link in developer.twitter.com](https://hackerone.com/reports/1031321) — X / xAI · Phishing
- [201 upvotes, $0] [Testing](https://hackerone.com/reports/815215) — HackerOne H1P BBP1
- [178 upvotes, $0] [protected Tweet settings overwritten by other settings](https://hackerone.com/reports/664038) — X / xAI
- [169 upvotes, $35,000] [Незащищённый экземпляр Zeppelin](https://hackerone.com/reports/992564) — Mail.ru
- [166 upvotes, $3,100] [\[h1-2102\] FQDN takeover on all Shopify wholesale customer domains by trailing dot (RFC 1034)](https://hackerone.com/reports/1086108) — Shopify · Incorrect Permission Assignment for Critical Resource
- [159 upvotes, $0] [LLM01: Invisible Prompt Injection](https://hackerone.com/reports/2372363) — HackerOne · LLM01: Prompt Injection
- [155 upvotes, $2,500] [Hackerone supports accounts organitation takeover](https://hackerone.com/reports/2798380) — HackerOne
- [154 upvotes, $0] [Frans Visits Vegas Announcement](https://hackerone.com/reports/251747) — Frans Visits Vegas
- [150 upvotes, $0] [Informations disclosure - Access to some checkout informations](https://hackerone.com/reports/1064869) — Shopify
- [146 upvotes, $5,000] [Blu-ray Disc Java Sandbox Escape via two vulnerabilities](https://hackerone.com/reports/3104356) — PlayStation · Execution with Unnecessary Privileges
- [140 upvotes, $0] [`socket` command allows sending data over WebSockets to arbitrary origins from Grammarly Extension](https://hackerone.com/reports/395729) — Superhuman (formerly Grammarly)
- [139 upvotes, $0] [Banned researcher gets email updates on a private program.](https://hackerone.com/reports/271506) — HackerOne

Related WebAegis skills: h1-reports-index, bb-methodology, triage-validation
