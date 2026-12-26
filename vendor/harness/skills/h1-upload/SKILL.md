---
name: h1-upload
description: Disclosed-report playbook for file upload flaws: type/extension/MIME bypass, SVG/HTML/polyglot abuse, storage exposure and safe marker proof.
roles: coordinator, observer, assessor, validator, exploiter, developer, static-analyst
targets: web, api
tags: upload, file-upload, unrestricted-upload, mime-bypass, svg, polyglot, filename-injection
---
# HackerOne Upload Playbook — Unrestricted file upload and upload-based exploitation

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 178 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-upload and evidence references.

## When to use
- When the target surface or candidate matches unrestricted file upload and upload-based exploitation (upload, file-upload, unrestricted-upload, mime-bypass, svg, polyglot); read similar case studies and apply the workflow.

## Workflow
1. Locate upload surfaces: avatars, attachments, imports, document/image upload, archive extraction, profile media, support attachments and API multipart endpoints.
2. Inspect server validation: extension allowlist, content-type/MIME, magic bytes, image re-encoding, filename sanitization, size limits and storage path.
3. Test safe bypass classes one at a time: alternate extensions (.phtml/.jsp/.svg/.html), MIME/content-type spoofing, double extensions, null/unicode/RTLO filenames, polyglots and parser confusion.
4. Verify what happens to the uploaded file: public URL, content-disposition, rendered as HTML/SVG/XML, processed by parser, or stored on a public bucket; never upload real malware or destructive content.
5. Use harmless marker content (unique text/script marker) and confirm accessibility/execution/render in browser or response; test archive traversal only safely.
6. Document filename, content-type, request body, stored URL and observed behavior; mask any sensitive path.
7. Submit with skillId h1-upload with exact endpoint, bypass used and impact proof.

## High-value patterns from disclosed reports
- Extension/content-type/magic-byte bypass and double extensions; case/Unicode/RTLO trickery.
- SVG/HTML/XML upload rendered inline leading to stored XSS; polyglot images; parser-specific content execution.
- Filename path traversal/injection in storage/download; public bucket listing or predictable URLs.
- Image re-encoding bypass, thumbnailer/exif/metadata issues and zip-slip archive extraction.
- Upload to executable directories or server-side import pipelines (CSV/XML/YAML).
- Content-Disposition inline vs attachment differences and CSP-less serving; avatar/document import fetched by URL combined with SSRF.

## Required evidence
- Exact upload endpoint, field name and file metadata (filename, content-type, extension).
- Bypass detail and harmless marker content used.
- Stored URL/access proof or server processing behavior showing impact.
- No malware/destructive payloads; masked sensitive paths.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-upload and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Upload accepted but never served/processed and no impact.
- Client-side-only validation bypass with server rejecting the file.
- Real malware/webshells or destructive files.
- Generic missing allowlist comment without an accepted/proven upload.

## Top disclosed HackerOne reports (24 of 178)
- [824 upvotes, $0] [Remote Code Execution on www.semrush.com/my_reports on Logo upload](https://hackerone.com/reports/403417) — Semrush · Command Injection - Generic
- [688 upvotes, $0] [Webshell via File Upload on ecjobs.starbucks.com.cn](https://hackerone.com/reports/506646) — Starbucks · OS Command Injection
- [450 upvotes, $1,000] [Blind XSS on image upload](https://hackerone.com/reports/1010466) — CS Money · Cross-site Scripting (XSS) - Stored
- [404 upvotes, $3,000] [Unrestricted file upload on \[ambassador.mail.ru\]](https://hackerone.com/reports/854032) — Mail.ru · Code Injection
- [340 upvotes, $0] [\[ RCE \] Through stopping the redirect in /admin/* the attacker able to bypass Authentication And Upload Malicious File](https://hackerone.com/reports/683957) — Mail.ru · Improper Access Control - Generic
- [283 upvotes, $4,000] [Java (Maven): Actually fix the use of insecure protocol to download/upload artifacts](https://hackerone.com/reports/807440) — GitHub Security Lab
- [276 upvotes, $0] [SSRF leaking internal google cloud data through upload function \[SSH Keys, etc..\]](https://hackerone.com/reports/549882) — Vimeo · Server-Side Request Forgery (SSRF)
- [268 upvotes, $250] [Unrestricted file upload leads to Stored XSS](https://hackerone.com/reports/808862) — Visma Public · Unrestricted Upload of File with Dangerous Type
- [247 upvotes, $0] [Unrestricted File Upload Leads to RCE on mobile.starbucks.com.sg](https://hackerone.com/reports/1027822) — Starbucks · Improper Access Control - Generic
- [245 upvotes, $250] [Arbitrary File Upload to Stored XSS](https://hackerone.com/reports/808821) — Visma Public · Cross-site Scripting (XSS) - Stored
- [199 upvotes, $200] [Admin Management - Login Using Default Password - Leads to Image Upload Backdoor/Shell](https://hackerone.com/reports/699030) — Razer · Improper Access Control - Generic
- [162 upvotes, $2,727] [External SSRF and Local File Read via video upload due to vulnerable FFmpeg HLS processing](https://hackerone.com/reports/1062888) — TikTok · Server-Side Request Forgery (SSRF)
- [133 upvotes, $0] [Unrestricted file upload in www.semrush.com > /my_reports/api/v1/upload/image](https://hackerone.com/reports/748903) — Semrush · Violation of Secure Design Principles
- [124 upvotes, $0] [User can upload files even after closing his account](https://hackerone.com/reports/1020371) — Basecamp · Improper Authentication - Generic
- [121 upvotes, $0] [Any user could upload attachments to pentest scoping form they don't have access to](https://hackerone.com/reports/2450215) — HackerOne · Business Logic Errors
- [118 upvotes, $0] [Stored XSS in File Upload Leads to Privilege Escalation and Full Workspace Takeover](https://hackerone.com/reports/3115705) — Dust · Cross-site Scripting (XSS) - Stored
- [118 upvotes, $0] [Unrestricted File Upload on https://partner.tiktokshop.com/wsos_v2/oec_partner/upload](https://hackerone.com/reports/1890284) — TikTok · Unrestricted Upload of File with Dangerous Type
- [117 upvotes, $0] [Insecure file upload in xiaoai.mi.com Lead to Stored XSS](https://hackerone.com/reports/882733) — Xiaomi · Cross-site Scripting (XSS) - Stored
- [112 upvotes, $0] [XXE Injection through SVG image upload leads to SSRF](https://hackerone.com/reports/897244) — Zivver · XML External Entities (XXE)
- [101 upvotes, $1,500] [Tricking the "Create snippet" feature into displaying the wrong filetype can lead to RCE on Slack users](https://hackerone.com/reports/833080) — Slack · Unrestricted Upload of File with Dangerous Type
- [98 upvotes, $0] [\[insideok.ru\] Remote Command Execution via file upload.](https://hackerone.com/reports/666716) — ok.ru · Command Injection - Generic
- [96 upvotes, $0] [Disclosure of all uploads to Cloudinary via hardcoded api secret in Android app](https://hackerone.com/reports/351555) — Reverb.com
- [92 upvotes, $0] [Missing Access Control in MigrationFile allows attacker to upload files to any Migration](https://hackerone.com/reports/3506183) — GitHub · Insecure Direct Object Reference (IDOR)
- [90 upvotes, $0] [Unrestricted file upload leads to Stored XSS](https://hackerone.com/reports/880099) — GitLab · Cross-site Scripting (XSS) - Stored
- ... 154 more in reports.md (use skill_read {id:"h1-upload", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 178 report(s) mapped to this class
- Related WebAegis skill: file-upload-lfi-rce-ssti-safe
- Related WebAegis skill: h1-rce
- Related WebAegis skill: h1-xss
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
