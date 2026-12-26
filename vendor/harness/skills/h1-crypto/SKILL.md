---
name: h1-crypto
description: Disclosed-report playbook for crypto flaws: weak token generation, broken TLS/cert validation, cleartext storage/transport and masked proof.
roles: coordinator, observer, assessor, validator, exploiter, static-analyst
targets: web, api, mobile
tags: crypto, cryptographic-issues, tls, certificate-validation, cleartext, weak-random, hashing
---
# HackerOne Crypto Playbook — Cryptographic issues, TLS/certificates and insecure storage/transport

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Grounded in 428 disclosed HackerOne report(s) for this class (see reports.md) and the top case studies below. Use them as technique hypotheses, never as proof — prove every claim live on the authorized target with WebAegis tools.
- Call skill_validate before submit_candidate/submit_finding; cite skill:h1-crypto and evidence references.

## When to use
- When the target surface or candidate matches cryptographic issues, tls/certificates and insecure storage/transport (crypto, cryptographic-issues, tls, certificate-validation, cleartext, weak-random); read similar case studies and apply the workflow.

## Workflow
1. Identify cryptographic primitives and trust decisions: password hashing, token/session/OTP generation, encryption modes/IVs, signing, TLS/certificate validation, key storage and cleartext transport.
2. Inspect code/config where available (JS bundles, mobile binaries, responses, TLS setup) and test observable behavior (predictable tokens, reused IV/nonce, weak hashes, missing cert validation).
3. Prove weaknesses with minimal read-only tests: token pattern observation, cert validation bypass in an authorized test client, or caught cleartext traffic/log evidence; never decrypt or attack other users.
4. Assess exploitability and impact (account takeover prerequisite, data exposure, MitM in authorized setup) and avoid theoretical-only crypto observations.
5. Mask any secret/key material and never include real credentials in evidence.
6. Document exact artifact/file:line or endpoint, observed value pattern and impact.
7. Submit with skillId h1-crypto with concrete behavior/value proof.

## High-value patterns from disclosed reports
- Weak/predictable tokens (randomness, sequential, time-based) and password reset/OTP predictability.
- Weak password hashing/storage, hardcoded keys/credentials (verify context), encryption without authentication/reused IV/nonce.
- TLS/certificate validation disabled or hostname mismatch acceptance in mobile/API clients.
- Cleartext transmission of credentials/session tokens or sensitive data over HTTP.
- Weak JWT/signing crypto (see also auth/session skills) and algorithm confusion.
- Insecure key derivation/entropy and cryptographic nonce reuse; unencrypted sensitive mobile local storage/backups; MitM-feasible flows in authorized test setup with observed masked data.

## Required evidence
- Exact artifact/file:line, endpoint or client behavior demonstrating the crypto flaw.
- Masked value pattern or observed intercept/proof; no raw secrets/keys.
- Exploitability/impact statement (e.g., ATO prerequisite, data exposure).
- Authorized test setup only; no attacks on real users.

## Proof & validation
- Confirm the issue live with a minimal harmless marker/proof artifact; compare baseline vs exploit behavior.
- Use the matching WebAegis tools (http_request, browser_*, shell_run/tool_run, safe_harbor_prepare/poc_test where applicable).
- Call skill_validate with skillId h1-crypto and cite exact endpoint/path/marker evidence before submitting.

## Reject / suppress
- Theoretical weak algorithm/hygiene without an exploit path or observed behavior.
- Public/non-sensitive data transiting HTTP by design with no impact.
- Raw key/secret exposure in the report.
- MitM attempts against real users or unauthorized networks.

## Top disclosed HackerOne reports (24 of 428)
- [739 upvotes, $0] [JumpCloud API Key leaked via Open Github Repository.](https://hackerone.com/reports/716292) — Starbucks · Use of Hard-coded Credentials
- [313 upvotes, $0] [Reset any password](https://hackerone.com/reports/703972) — pixiv · Weak Password Recovery Mechanism for Forgotten Password
- [238 upvotes, $0] [Infromation Disclosure To Use of Hard-coded Cryptographic Key](https://hackerone.com/reports/2353237) — Reddit · Use of Hard-coded Cryptographic Key
- [191 upvotes, $0] [Key Reinstallation Attacks: Breaking WPA2 by forcing nonce reuse](https://hackerone.com/reports/286740) — Internet Bug Bounty · Reusing a Nonce, Key Pair in Encryption
- [170 upvotes, $2,000] [Slack DTLS uses a private key that is in the public domain, which may lead to SRTP stream hijack](https://hackerone.com/reports/531032) — Slack · Use of Hard-coded Cryptographic Key
- [133 upvotes, $0] [Account takeover due to misconfiguration](https://hackerone.com/reports/1114347) — Mattermost · Use of a Key Past its Expiration Date
- [129 upvotes, $0] [\[3DS\]\[SSL\] Improper certificate validation allows an attacker to perform MitM attacks](https://hackerone.com/reports/894922) — Nintendo · Improper Certificate Validation
- [123 upvotes, $0] [MySQL username and password leaked in developer.valvesoftware.com via source code dislosure](https://hackerone.com/reports/291057) — Valve · Password in Configuration File
- [111 upvotes, $1,337] [connect.8x8.com/api/v1: JWT Algorithm Confusion Vulnerability](https://hackerone.com/reports/3800870) — 8x8 · Improper Verification of Cryptographic Signature
- [102 upvotes, $0] [Insecure Zendesk SSO implementation by generating JWT client-side](https://hackerone.com/reports/638635) — Trint Ltd · Password in Configuration File
- [98 upvotes, $0] [Important information leaked on Github](https://hackerone.com/reports/649322) — Equifax-vdp · Use of Hard-coded Credentials
- [91 upvotes, $750] [Password and mail address stored unencrypted in memory - Rockstar Game Launcher](https://hackerone.com/reports/1128357) — Rockstar Games · Missing Encryption of Sensitive Data
- [86 upvotes, $250] [elections.k8s.io uses weak session secret key, may place elections at risk](https://hackerone.com/reports/1387366) — Kubernetes · Cryptographic Issues - Generic
- [81 upvotes, $0] [Invite tokens have Insufficient entropy in GHES Management Console](https://hackerone.com/reports/2197801) — GitHub · Use of Insufficiently Random Values
- [79 upvotes, $0] [Cookie steal through content Uri](https://hackerone.com/reports/876192) — Brave Software · Weak Password Recovery Mechanism for Forgotten Password
- [78 upvotes, $0] [SMTP interaction theft via MITM](https://hackerone.com/reports/953219) — PortSwigger Web Security · Cryptographic Issues - Generic
- [76 upvotes, $0] [Grammarly Keyboard for Android "Authorization Code with PKCE" flow implementation vulnerability that allows account takeover](https://hackerone.com/reports/824931) — Superhuman (formerly Grammarly) · Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)
- [74 upvotes, $0] [No length on password](https://hackerone.com/reports/1411363) — Imgur · Weak Password Recovery Mechanism for Forgotten Password
- [73 upvotes, $0] [SameSite restrictions are lifted, and SameSite:Strict cookie are being sent.](https://hackerone.com/reports/3253725) — Brave Software · Improper Certificate Validation
- [66 upvotes, $0] [HMAC signature verification omits endpoint and payload allowing request forgery on CoinMate API](https://hackerone.com/reports/3670955) — CoinMate.io · Missing Required Cryptographic Step
- [63 upvotes, $0] [Fail-Open in set_tlsext_servername_callback on pyopenssl via unhandled exceptions leads to security bypass](https://hackerone.com/reports/3558277) — Python Cryptographic Authority
- [58 upvotes, $0] [0 Click account takeover via timed requests to ███████forgot-password (single-packet attack)](https://hackerone.com/reports/2142109) — Mars · Use of a Broken or Risky Cryptographic Algorithm
- [57 upvotes, $0] [curl HSTS long file name clears contents](https://hackerone.com/reports/2279759) — Internet Bug Bounty · Missing Encryption of Sensitive Data
- [56 upvotes, $0] [Able to change password by entering wrong old password](https://hackerone.com/reports/738899) — Stripo Inc · Cryptographic Issues - Generic
- ... 404 more in reports.md (use skill_read {id:"h1-crypto", file:"reports.md", query:"..."} to search)

## Sources / attribution
- reddelexc/hackerone-reports (public HackerOne report metadata; cloned at kb/sources/hackerone-reports); 428 report(s) mapped to this class
- Related WebAegis skill: auth-session-jwt
- Related WebAegis skill: hunt-jwt-crypto
- Related WebAegis skill: api-secret-exposure-triage
- Related WebAegis skill: js-secrets-extraction
- Use only on authorized in-scope targets; report metadata is public, report contents are not copied.
