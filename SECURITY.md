# Security policy

WebAegis Mobile is in beta. Reports about weaknesses in the app itself are welcome.

## Supported versions

Security fixes are made on `main` and ship in the next build. Only the
[most recent release](https://github.com/JoyGhoshs/WebAegis-Android/releases) is supported,
so please check that the issue still occurs there before reporting it.

## Report a vulnerability

**Do not disclose vulnerability details in a public issue, discussion or pull request.**

[Report it privately through GitHub](https://github.com/JoyGhoshs/WebAegis-Android/security/advisories/new).
If that form is unavailable, open an
[issue](https://github.com/JoyGhoshs/WebAegis-Android/issues) that asks for a private
contact and contains no details about the vulnerability.

Please include:

- The app version, device model and Android version
- What an attacker could do, and what access they would need first
- Steps to reproduce, with a proof of concept if you have one
- Relevant logs, with target details, credentials and API keys removed

Reports are handled on a best-effort basis. Please allow reasonable time for a fix before
publishing details. Reporters are credited in the advisory unless they prefer not to be.

## Scope

**In scope**

- Bypassing the app password
- Access to the local interface or tool service by another app or a web page
- Exposure of credentials, API keys or assessment data
- A malicious target running code, escaping the assessment scope or manipulating the
  agents into unsafe actions
- Weaknesses in the build or release process

**Out of scope**

- Vulnerabilities in websites you assess with WebAegis: report those to their owners
- Flaws in bundled third-party tools: report those upstream, unless the way WebAegis uses
  the tool creates the problem
- Attacks that require a rooted or already compromised device
- Incorrect or missed findings: open a regular
  [issue](https://github.com/JoyGhoshs/WebAegis-Android/issues)

## Good to know

- The interface and tool service are intended to be reachable only from the device itself,
  on `127.0.0.1`.
- proot provides the Linux environment. It is **not a security boundary**: bundled tools
  run with the same Android permissions as the app.
- In the AI modes, assessment data is sent to the provider you configure. Offline mode does
  not use an AI provider.
- Beta APKs are debug-signed. Download them only from the
  [releases page](https://github.com/JoyGhoshs/WebAegis-Android/releases) and check the
  published SHA-256 checksum.

## Responsible use

Use WebAegis only on targets you own or have explicit written permission to test. When
researching a vulnerability in WebAegis, use your own devices, accounts and test targets.
