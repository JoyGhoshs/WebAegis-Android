---
name: h1-file-reading
description: Disclosed-report playbook for path traversal/LFI/arbitrary file read: encoding bypasses, wrapper abuse and masked read-only marker proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api
tags: file-reading, path-traversal, lfi, local-file-inclusion, arbitrary-file-read, directory-traversal
---
# HackerOne File Reading Playbook — Path traversal, LFI and arbitrary file read

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 510 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-file-reading and evidence references.

## When to use
- When the target surface or candidate matches path traversal, lfi and arbitrary file read (file-reading, path-traversal, lfi, local-file-inclusion, arbitrary-file-read, directory-traversal); read similar case studies and apply the workflow.

## Workflow
1. Find file-related inputs: file/path/name/download/document/template/lang/log/image/export parameters, static file servers, archive extraction and import features.
2. Capture baseline valid request and response; test traversal payloads (../, encoded, double encoded, unicode, absolute paths, mixed separators) and null/extension tricks.
3. Confirm read of a benign system/app file whose content is echoed or inferable (error differences, length, content-type); mask sensitive values and avoid reading private user data.
4. Test wrapper/stream abuse (file://, php://filter, expect, zip/phar) only for read-only proof and within scope; do not execute code.
5. Inspect download/preview/export features and static servers for path normalization gaps and symlink/archive traversal.
6. Record exact endpoint/parameter, payload and response snippet/length difference proving the file read.
7. Submit with skillId h1-file-reading with endpoint, payload and masked read proof.

## High-value patterns from disclosed reports
- Classic and encoded traversal in download/image/static/template/document endpoints.
- PHP wrappers (php://filter, data://) and LFI-to-log/session/upload chains only when proven safely.
- Absolute path, drive/UNC and mixed separator bypass; extension append/null-byte bypass.
- Directory traversal in archive extraction (zip-slip) and import/export features.
- Static file server normalization/canonicalization mismatch and case-sensitivity bypasses.
- Local file inclusion in template/lang/theme selectors; error-based length/content differences; symlink traversal in upload/preview pipelines.

## Required evidence
- Exact endpoint/parameter and traversal payload.
- Observed response snippet (masked), length/content-type difference or error proof of file read.
- Path traversal/encoding bypass detail.
- Benign/marker file only; no sensitive user data or code execution.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-file-reading and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Reflected path name or 404 without actual file content/length difference.
- Reading public assets served by design with no boundary violation.
- Payload causing code execution or accessing sensitive user files.
- Scanner-only finding without a concrete request/response.

## Top disclosed HackerOne reports (24 of 510)
- [1503 upvotes, $20,000] [Arbitrary file read via the UploadsRewriter when moving and issue](https://hackerone.com/reports/827052) — GitLab · Path Traversal
- [371 upvotes, $0] [\[CVE-2022-44268\] Arbitrary Remote Leak via ImageMagick](https://hackerone.com/reports/1858574) — HackerOne · Remote File Inclusion
- [343 upvotes, $0] [SSRF & LFR via on city-mobil.ru](https://hackerone.com/reports/748123) — Mail.ru · Remote File Inclusion
- [330 upvotes, $500] [HTML-injection in PDF-export leads to LFI](https://hackerone.com/reports/809819) — Visma Public
- [329 upvotes, $29,000] [Arbitrary file read via the bulk imports UploadsPipeline](https://hackerone.com/reports/1439593) — GitLab · Path Traversal
- [264 upvotes, $0] [Full read SSRF in www.evernote.com that can leak aws metadata and local file inclusion](https://hackerone.com/reports/1189367) — Evernote · Server-Side Request Forgery (SSRF)
- [239 upvotes, $0] [Misuse of an authentication cookie combined with a path traversal on app.starbucks.com permitted access to restricted data](https://hackerone.com/reports/876295) — Starbucks · Path Traversal
- [196 upvotes, $5,000] [Keybase client (Windows 10): Write files anywhere in userland using relative path in "download attachement" feature](https://hackerone.com/reports/713006) — Keybase · Remote File Inclusion
- [194 upvotes, $16,000] [Arbitrary file read during project import](https://hackerone.com/reports/1132378) — GitLab · Path Traversal
- [178 upvotes, $2,000] [Worker container escape lead to arbitrary file reading in host machine \[again\]](https://hackerone.com/reports/697055) — Semmle · Privilege Escalation
- [176 upvotes, $5,000] [Burp Suite Professional: browser-powered crawl can write attacker-controlled files through file input handling](https://hackerone.com/reports/3712279) — PortSwigger Web Security · Path Traversal
- [175 upvotes, $0] [Path traversal in filename in LINE Mac client](https://hackerone.com/reports/727727) — LY Corporation · Path Traversal
- [173 upvotes, $6,000] [Mozilla VPN Clients: RCE via file write and path traversal](https://hackerone.com/reports/2995025) — Mozilla · Path Traversal
- [164 upvotes, $0] [RCE as Admin defeats WordPress hardening and file permissions](https://hackerone.com/reports/436928) — WordPress · Path Traversal
- [157 upvotes, $0] [XSS Reflected on reddit.com via url path](https://hackerone.com/reports/1051373) — Reddit · Cross-site Scripting (XSS) - Reflected
- [152 upvotes, $2,000] [Path traversal, SSTI and RCE on a MailRu acquisition](https://hackerone.com/reports/536130) — Mail.ru · Code Injection
- [146 upvotes, $0] [\[portswigger.net\] Path Traversal al /cms/audioitems](https://hackerone.com/reports/2424815) — PortSwigger Web Security · Path Traversal
- [142 upvotes, $12,000] [Path traversal, to RCE](https://hackerone.com/reports/733072) — GitLab · Command Injection - Generic
- [138 upvotes, $0] [Payload delivery via Social Media urls on H1 profile](https://hackerone.com/reports/2483422) — HackerOne · Remote File Inclusion
- [136 upvotes, $0] [Directory Traversal in uftpd 2.6-2.10](https://hackerone.com/reports/694141) — ██████
- [123 upvotes, $0] [Unauthenticated LFI revealing log information](https://hackerone.com/reports/272578) — Slack · Information Disclosure
- [119 upvotes, $0] [Wordpress unzip_file path traversal](https://hackerone.com/reports/205481) — WordPress · Violation of Secure Design Principles
- [117 upvotes, $0] [Path Traversal Vulnerability in Lila Project](https://hackerone.com/reports/3181066) — Lichess · Path Traversal: '.../...//'
- [115 upvotes, $0] [SQL injection in URL path leads to Database Access](https://hackerone.com/reports/2633959) — MTN Group · SQL Injection
- ... 486 more in reports.md (use skill_read {id:"h1-file-reading", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 510 report(s) mapped to this class
- Related WebAegis skill: file-upload-lfi-rce-ssti-safe
- Related WebAegis skill: h1-upload
- Related WebAegis skill: h1-info-disclosure
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
