---
name: h1-rce
description: Disclosed-report playbook for command/code injection, unsafe deserialization, eval and argument injection with harmless execution markers.
roles: coordinator, observer, assessor, validator, exploiter, developer, static-analyst
targets: web, api, native
tags: rce, command-injection, code-injection, deserialization, argument-injection, eval, os-command
---
# HackerOne RCE Playbook — Remote Code Execution, command/code injection and unsafe deserialization

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 887 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-rce and evidence references.

## When to use
- When the target surface or candidate matches remote code execution, command/code injection and unsafe deserialization (rce, command-injection, code-injection, deserialization, argument-injection, eval); read similar case studies and apply the workflow.

## Workflow
1. Trace untrusted input into interpreters: shell commands, git/system arguments, template/eval expressions, deserialization (Java/PHP/Python/YAML/Node), expression languages, image/PDF converters and import pipelines.
2. Start with harmless behavioral probes: time delay, arithmetic/marker echo, error differences or a controlled out-of-band callback; never use destructive commands.
3. Confirm execution with a unique marker in output/callback and capture the exact request, payload and response.
4. For deserialization, prove gadget reachability with a benign side effect/marker or DNS callback; keep payloads minimal and within the safe-harbor workflow if a PoC script is built.
5. Check argument injection (git, tar, curl, imagemagick, ffmpeg) and command separator/quoting contexts before assuming full shell.
6. Record affected component/version, sanitization gaps and the minimal reproducible request sequence; clean up temporary artifacts in the workspace.
7. Submit with skillId h1-rce with endpoint/artifact, payload summary, marker output/callback and impact.

## High-value patterns from disclosed reports
- OS command injection via shell metacharacters, newline injection, argument injection (--option, -o) and PATH/executable confusion.
- Code injection in eval/expression/script engines, workflow builders, formula/custom-code features and template contexts.
- Unsafe deserialization chains (Java gadget chains, PHP object injection, Python pickle/yaml.load, Node prototype/child_process).
- File conversion/ImageTragick/ffmpeg/curl/git import/export pipelines processing user-controlled URLs or filenames.
- SSRF-to-RCE via internal admin/worker endpoints or cloud metadata only within authorized scope; header/parameter injection into server-side log processors or shell wrappers.
- Second-order injection stored in DB/config then executed by a cron/worker; dependency/version-specific CVE RCEs confirmed against the detected version.

## Required evidence
- Exact endpoint/parameter or code path and the injection context.
- Harmless payload plus observed execution marker (echo output, time delta, callback log or error diff).
- Affected component/version and sanitization failure if relevant.
- No destructive actions; safe marker and reproducible request/PoC artifact.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-rce and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Scanner banner or template name without executed proof/marker.
- Time-based only result without baseline comparison or confirmation.
- Destructive payloads, reverse shells to non-authorized hosts, or data destruction.
- Speculative sink without a concrete reachable input.

## Top disclosed HackerOne reports (24 of 887)
- [1289 upvotes, $0] [RCE on Steam Client via buffer overflow in Server Info](https://hackerone.com/reports/470520) — Valve · Classic Buffer Overflow
- [1246 upvotes, $20,160] [Potential pre-auth RCE on Twitter VPN](https://hackerone.com/reports/591295) — X / xAI · OS Command Injection
- [1191 upvotes, $25,000] [Exposed Kubernetes API - RCE/Exposed Creds](https://hackerone.com/reports/455645) — Snapchat · OS Command Injection
- [946 upvotes, $30,000] [RCE via npm misconfig -- installing internal libraries from the public registry](https://hackerone.com/reports/925585) — PayPal · Code Injection
- [830 upvotes, $0] [H1514 Remote Code Execution on kitcrm using bulk customer update of Priority Products](https://hackerone.com/reports/422944) — Shopify · Command Injection - Generic
- [824 upvotes, $0] [Remote Code Execution on www.semrush.com/my_reports on Logo upload](https://hackerone.com/reports/403417) — Semrush · Command Injection - Generic
- [780 upvotes, $15,000] [Websites Can Run Arbitrary Code on Machines Running the 'PlayStation Now' Application](https://hackerone.com/reports/873614) — PlayStation · Code Injection
- [777 upvotes, $12,000] [Git flag injection - local file overwrite to remote code execution](https://hackerone.com/reports/658013) — GitLab · Command Injection - Generic
- [688 upvotes, $0] [Webshell via File Upload on ecjobs.starbucks.com.cn](https://hackerone.com/reports/506646) — Starbucks · OS Command Injection
- [676 upvotes, $2,000] [🐞 OS Command Injection at https://sea-web.gold.razer.com/lab/ws-lookup via IP parameter](https://hackerone.com/reports/821962) — Razer · OS Command Injection
- [607 upvotes, $20,000] [\[phpobject in cookie\] Remote shell/command execution](https://hackerone.com/reports/141956) — Pornhub · Code Injection
- [572 upvotes, $0] [RCE and Complete Server Takeover of http://www.█████.starbucks.com.sg/](https://hackerone.com/reports/502758) — Starbucks · Code Injection
- [553 upvotes, $0] [Privilege Escalation From user to SYSTEM via unauthenticated command execution](https://hackerone.com/reports/544928) — Ubiquiti Inc. · Command Injection - Generic
- [549 upvotes, $0] [BAD Code !](https://hackerone.com/reports/180074) — Paragon Initiative Enterprises · Command Injection - Generic
- [542 upvotes, $12,000] [Local files could be overwritten in GitLab, leading to remote command execution](https://hackerone.com/reports/587854) — GitLab · Command Injection - Generic
- [509 upvotes, $0] [Remote Code Execution in Slack desktop apps + bonus](https://hackerone.com/reports/783877) — Slack · Code Injection
- [508 upvotes, $20,000] [RCE when removing metadata with ExifTool](https://hackerone.com/reports/1154542) — GitLab · Code Injection
- [475 upvotes, $0] [SQL injection on contactws.contact-sys.com in TScenObject action ScenObjects leads to remote code execution](https://hackerone.com/reports/816254) — QIWI · Code Injection
- [427 upvotes, $20,000] [RCE via unsafe inline Kramdown options when rendering certain Wiki pages](https://hackerone.com/reports/1125425) — GitLab · Code Injection
- [420 upvotes, $0] [Panorama UI XSS leads to Remote Code Execution via Kick/Disconnect Message](https://hackerone.com/reports/631956) — Valve · Code Injection
- [417 upvotes, $5,000] [Remote code execution on Basecamp.com](https://hackerone.com/reports/365271) — Basecamp · Command Injection - Generic
- [409 upvotes, $0] [H1514 Server Side Template Injection in Return Magic email templates?](https://hackerone.com/reports/423541) — Shopify · Code Injection
- [404 upvotes, $3,000] [Unrestricted file upload on \[ambassador.mail.ru\]](https://hackerone.com/reports/854032) — Mail.ru · Code Injection
- [392 upvotes, $33,510] [Remote Command Execution via Github import](https://hackerone.com/reports/1679624) — GitLab · Command Injection - Generic
- ... 863 more in reports.md (use skill_read {id:"h1-rce", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 887 report(s) mapped to this class
- Related WebAegis skill: h1-ssti
- Related WebAegis skill: file-upload-lfi-rce-ssti-safe
- Related WebAegis skill: cve-safeharbor-validation
- Related WebAegis skill: bb-injection
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
