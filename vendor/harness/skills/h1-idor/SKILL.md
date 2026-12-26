---
name: h1-idor
description: Disclosed-report playbook for IDOR/BOLA: object-id mapping, two-account differential checks and read/write proof on controlled objects.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: idor, bola, object-authorization, access-control, api, two-account
---
# HackerOne IDOR/BOLA Playbook — Insecure Direct Object Reference (IDOR / BOLA)

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 437 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-idor and evidence references.

## When to use
- When the target surface or candidate matches insecure direct object reference (idor / bola) (idor, bola, object-authorization, access-control, api, two-account); read similar case studies and apply the workflow.

## Workflow
1. Map object references across path/query/body/headers/GraphQL: numeric ids, UUIDs, slugs, org/tenant/account/user/order/invoice/file/comment/ticket ids and nested parent-child ids.
2. Capture own object ids from list/search/profile responses, API traffic and JS bundles; establish two controlled accounts (attacker and victim) or a safe adjacent test object.
3. Replay the same request with the attacker session against the victim object starting with read-only GET; compare status, length, content-type and field names (mask values).
4. Test write methods (PUT/PATCH/DELETE) only on objects owned by the controlled test account; verify unauthorized modification without touching real data.
5. Probe access-control variants: id substitution in body vs query, GraphQL global IDs, API version differences (v1/v2), hidden/deleted/zombie endpoints, batch endpoints, export/download/invoice/profile/settings.
6. Do not enumerate broadly; use IDs already observed in traffic or a controlled neighbour id and stop after proving the boundary failure.
7. Submit with skillId h1-idor with the exact endpoint, object id parameter, attacker/victim context and response diff.

## High-value patterns from disclosed reports
- IDOR in user profile/email/phone/settings, orders/invoices/addresses, files/attachments/downloads, comments/messages, bookings and payment methods.
- GraphQL node/global-id and mutation IDOR (delete/update any license, campaign, video, blog, post).
- IDOR leading to account takeover via email change, password reset, API token read, session/token disclosure, or secondary user invite.
- Hidden/zombie endpoints reachable in-app but absent from docs; API v1 vs v2 inconsistent checks.
- Tenant/organisation boundary gaps (org_id/account_id/workspace_id) and nested-resource authorization missing on child objects.
- Bulk/batch or pagination endpoints returning other users' objects; export JSON/CSV endpoints; write IDOR demonstrated safely on a controlled second object.

## Required evidence
- Exact endpoint, method and object id parameter (plus parent/nested ids).
- Two-account or controlled adjacent-object context: attacker role/session vs expected victim ownership.
- Response diff summary: status, content-type, field names/length, masked data samples only.
- Proof of unauthorized read/write and the expected ownership boundary; no bulk enumeration.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-idor and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Static-only id guess without a concrete reachable object endpoint and parameter.
- UI-only role gate with no server-side request evidence.
- Wildcard or unrelated endpoint not reachable by the tested session.
- Raw victim PII, bulk enumeration or modification of real user data.

## Top disclosed HackerOne reports (24 of 437)
- [801 upvotes, $15,000] [Delete anyone's content spotlight remotely.](https://hackerone.com/reports/1819832) — Snapchat · Insecure Direct Object Reference (IDOR)
- [797 upvotes, $10,500] [IDOR to add secondary users in www.paypal.com/businessmanage/users/api/v1/users](https://hackerone.com/reports/415081) — PayPal · Insecure Direct Object Reference (IDOR)
- [471 upvotes, $0] [How the Bug stole hacking](https://hackerone.com/reports/762510) — HackerOne · Insecure Direct Object Reference (IDOR)
- [395 upvotes, $0] [IDOR - Delete all Licenses and certifications from users account using CreateOrUpdateHackerCertification GraphQL query](https://hackerone.com/reports/2122671) — HackerOne · Insecure Direct Object Reference (IDOR)
- [387 upvotes, $0] [IDOR allow access to payments data of any user](https://hackerone.com/reports/751577) — Nord Security · Insecure Direct Object Reference (IDOR)
- [372 upvotes, $15,000] [IDOR allows user to access report details via reference.json endpoint](https://hackerone.com/reports/3862641) — HackerOne · Insecure Direct Object Reference (IDOR)
- [346 upvotes, $0] [Insecure Direct Object Reference (IDOR) - Delete Campaigns](https://hackerone.com/reports/1969141) — HackerOne · Insecure Direct Object Reference (IDOR)
- [340 upvotes, $0] [Attachment disclosure via summary report](https://hackerone.com/reports/2442008) — HackerOne · Insecure Direct Object Reference (IDOR)
- [276 upvotes, $10,000] [Arbitrary Read of Another Users private repository without Authorization](https://hackerone.com/reports/3124517) — GitHub · Insecure Direct Object Reference (IDOR)
- [267 upvotes, $5,000] [Deleting all DMs on RedditGifts.com](https://hackerone.com/reports/1213237) — Reddit · Insecure Direct Object Reference (IDOR)
- [266 upvotes, $1,500] [idor allows you to delete photos and album from a gallery](https://hackerone.com/reports/380410) — Pornhub · Insecure Direct Object Reference (IDOR)
- [266 upvotes, $0] [Insecure Direct Object Reference (IDOR) Allows Viewing Private Report Details via /bugs.json Endpoint](https://hackerone.com/reports/2487889) — HackerOne · Insecure Direct Object Reference (IDOR)
- [260 upvotes, $0] [Singapore - Account Takeover via IDOR](https://hackerone.com/reports/876300) — Starbucks · Insecure Direct Object Reference (IDOR)
- [254 upvotes, $20,000] [Steal private objects of other projects via project import](https://hackerone.com/reports/743953) — GitLab · Insecure Direct Object Reference (IDOR)
- [248 upvotes, $1,500] [IDOR allows any user to edit others videos](https://hackerone.com/reports/681473) — Pornhub · Insecure Direct Object Reference (IDOR)
- [244 upvotes, $0] [IDOR: Account Deletion via Session Misbinding – Attacker Can Delete Victim Account](https://hackerone.com/reports/3154983) — Mozilla · Insecure Direct Object Reference (IDOR)
- [233 upvotes, $0] [Insecure redirect rule results in bypassing ban redirect on certain pages](https://hackerone.com/reports/703058) — Roblox · Insecure Direct Object Reference (IDOR)
- [232 upvotes, $0] [An IDOR that can lead to enumeration of a user and disclosure of email and phone number within cashier](https://hackerone.com/reports/1966006) — Unikrn · Insecure Direct Object Reference (IDOR)
- [216 upvotes, $0] [IDOR delete any Tickets on ads.tiktok.com](https://hackerone.com/reports/1475520) — TikTok · Insecure Direct Object Reference (IDOR)
- [214 upvotes, $0] [I.D.O.R To Order,Book,Buy,reserve On YELP FOR FREE (UNAUTHORIZED USE OF OTHER USER'S CREDIT CARD)](https://hackerone.com/reports/391092) — Yelp · Insecure Direct Object Reference (IDOR)
- [210 upvotes, $0] [IDOR vulnerability in unreleased HackerOne Copilot feature](https://hackerone.com/reports/2218334) — HackerOne · Insecure Direct Object Reference (IDOR)
- [208 upvotes, $0] [IDOR allows an attacker to modify the links of any user](https://hackerone.com/reports/1661113) — Reddit · Insecure Direct Object Reference (IDOR)
- [202 upvotes, $0] [IDOR when editing users leads to Account Takeover without User Interaction at CrowdSignal](https://hackerone.com/reports/915114) — Automattic · Insecure Direct Object Reference (IDOR)
- [187 upvotes, $5,000] [IDOR on GraphQL queries BillingDocumentDownload and BillDetails](https://hackerone.com/reports/2207248) — Shopify · Insecure Direct Object Reference (IDOR)
- ... 413 more in reports.md (use skill_read {id:"h1-idor", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 437 report(s) mapped to this class
- Related WebAegis skill: hunt-idor-bola
- Related WebAegis skill: api-authz-deep-matrix
- Related WebAegis skill: h1-authorization
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
