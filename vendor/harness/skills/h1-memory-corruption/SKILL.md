---
name: h1-memory-corruption
description: Disclosed-report playbook for memory-corruption/native bugs: crafted minimal inputs, ASAN/crash reproduction and affected-version evidence.
roles: coordinator, observer, assessor, validator, exploiter, developer, reviewer, static-analyst
targets: native, web, api
tags: memory-corruption, buffer-overflow, use-after-free, out-of-bounds, crash, native-parser, asan
---
# HackerOne Memory Safety Playbook — Memory corruption, crashes and native parser bugs

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 917 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-memory-corruption and evidence references.

## When to use
- When the target surface or candidate matches memory corruption, crashes and native parser bugs (memory-corruption, buffer-overflow, use-after-free, out-of-bounds, crash, native-parser); read similar case studies and apply the workflow.

## Workflow
1. Identify native code parsers/components reachable from scope: image/audio/video converters, archive libraries, protocol parsers, CLI tools, network services and FFI boundaries.
2. Determine exact product/version/build and retrieve source or symbols when public; cross-check known advisories and patches.
3. Craft the smallest input that triggers the bug class (overflow/UAF/OOB/null deref) and reproduce in the Kali sandbox with sanitizers (ASAN/UBSAN/valgrind) or a controlled crash harness.
4. Capture the sanitizer/crash output marker (stack trace/file:line/address) and confirm reproducibility; never weaponize to code execution or destructive impact.
5. Verify reachability through the target surface (upload/endpoint/parser) and whether the affected build matches the version.
6. Document input artifact path, version, crash/sanitizer evidence and minimal reproduction steps.
7. Submit with skillId h1-memory-corruption with the affected artifact/version and crash proof.

## High-value patterns from disclosed reports
- Heap/stack buffer overflow and OOB read/write in parsers (image/archive/document/protocol).
- Use-after-free/double-free/type confusion in session/deserialization/parser code.
- Null-pointer/stack-overflow/recursion crashes in malformed inputs.
- Integer overflow/underflow leading to allocation or bounds errors.
- Crafted malformed protocol/CLI arguments causing memory corruption.
- ASAN/UBSAN stack traces pinning exact file:line; version-matched known CVE reproduction via minimal PoC in safe sandbox; fuzzer-discovered minimal reproducer.

## Required evidence
- Minimal input artifact and exact parser/endpoint/version affected.
- Sanitizer/crash output marker (stack trace/file:line/bug class) and repeatability.
- Reachability path through the target and version match.
- Safe-harbor sandbox execution; no weaponization or destructive impact.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-memory-corruption and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Crash/DoS without memory safety evidence (use DoS playbook instead).
- Unreachable or version-mismatched component.
- Weaponized exploit or destructive payload.
- Scanner/fuzzer output without minimized reproducible evidence.

## Top disclosed HackerOne reports (24 of 917)
- [1289 upvotes, $0] [RCE on Steam Client via buffer overflow in Server Info](https://hackerone.com/reports/470520) — Valve · Classic Buffer Overflow
- [741 upvotes, $10,000] [Use-After-Free In IPV6_2292PKTOPTIONS leading To Arbitrary Kernel R/W Primitives](https://hackerone.com/reports/826026) — PlayStation · Use After Free
- [409 upvotes, $10,000] [touch.mail.ru / e.mail.ru memory content disclosure](https://hackerone.com/reports/513236) — Mail.ru
- [321 upvotes, $0] [Malformed .BMP file in Counter-Strike 1.6 may cause shellcode injection](https://hackerone.com/reports/397545) — Valve · Classic Buffer Overflow
- [309 upvotes, $3,645.9] [Heap overflow happen when receiving short length key from ssh server using ssh protocol 1](https://hackerone.com/reports/630462) — PuTTY (European Commission - DIGIT) · Heap Overflow
- [298 upvotes, $10,000] [SOCK_RAW sockets reachable from Webkit process allows triggering double free in IP6_EXTHDR_CHECK](https://hackerone.com/reports/943231) — PlayStation · Double Free
- [280 upvotes, $10,000] [size_t-to-int vulnerability in exFAT leads to memory corruption via malformed USB flash drives](https://hackerone.com/reports/1340942) — PlayStation · Incorrect Calculation of Buffer Size
- [268 upvotes, $10,000] [Malformed NAV file leads to buffer overflow and code execution in Left4Dead2.exe](https://hackerone.com/reports/542180) — Valve · Classic Buffer Overflow
- [236 upvotes, $10,000] [sys_fsc2h_ctrl kernel stack free](https://hackerone.com/reports/2900606) — PlayStation · Use After Free
- [229 upvotes, $3,000] [Unchecked weapon id in WeaponList message parser on client leads to RCE](https://hackerone.com/reports/513154) — Valve · Array Index Underflow
- [228 upvotes, $10,000] [Double fdrop on a socket through sys_netcontrol](https://hackerone.com/reports/3320669) — PlayStation · Double Free
- [219 upvotes, $7,500] [OOB reads in network message handlers leads to RCE](https://hackerone.com/reports/807772) — Valve · Out-of-bounds Read
- [209 upvotes, $9,000] [RCE on CS:GO client using unsanitized entity ID in EntityMsg message](https://hackerone.com/reports/584603) — Valve · Out-of-bounds Read
- [197 upvotes, $12,500] [Remote vulnerabilities in spp](https://hackerone.com/reports/2177925) — PlayStation · Classic Buffer Overflow
- [196 upvotes, $7,500] [Buffer overrun in Steam SILK voice decoder](https://hackerone.com/reports/1180252) — Valve · Classic Buffer Overflow
- [173 upvotes, $5,000] [\[Portal 2\] Remote Code Execution via voice packets](https://hackerone.com/reports/733267) — Valve · Classic Buffer Overflow
- [163 upvotes, $1,500] [\[Half-Life 1\] Malformed map name leads to memory corruption and code execution](https://hackerone.com/reports/402566) — Valve · Classic Buffer Overflow
- [154 upvotes, $0] [Malformed .BSP Access Violation in CS:GO can lead to Remote Code Execution](https://hackerone.com/reports/351014) — Valve · Classic Buffer Overflow
- [143 upvotes, $10,000] [Use-after-free in setsockopt IPV6_2292PKTOPTIONS (CVE-2020-7457)](https://hackerone.com/reports/1441103) — PlayStation · Use After Free
- [142 upvotes, $1,000] [Subdomain Takeover Via Insecure CloudFront Distribution cdn.grab.com](https://hackerone.com/reports/352869) — Grab · Array Index Underflow
- [125 upvotes, $0] [Race Conditions in Popular reports feature.](https://hackerone.com/reports/146845) — HackerOne · Memory Corruption - Generic
- [116 upvotes, $0] [Null Pointer Dereference by Crafted Response from AI Model](https://hackerone.com/reports/2958097) — Brave Software · NULL Pointer Dereference
- [109 upvotes, $7,500] [Specially Crafted Closed Captions File can lead to Remote Code Execution in CS:GO and other Source Games](https://hackerone.com/reports/463286) — Valve · Classic Buffer Overflow
- [106 upvotes, $1,120.81] [Access Violation Reading in libfaad_plugin](https://hackerone.com/reports/502816) — VLC (European Commission - DIGIT) · Integer Underflow
- ... 893 more in reports.md (use skill_read {id:"h1-memory-corruption", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 917 report(s) mapped to this class
- Related WebAegis skill: cve-safeharbor-validation
- Related WebAegis skill: h1-rce
- Related WebAegis skill: h1-upload
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
