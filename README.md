<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.svg">
    <img src="docs/banner-light.svg" alt="WebAegis: autonomous web security assessment, entirely on Android" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/JoyGhoshs/WebAegis-Android/actions/workflows/release.yml"><img src="https://github.com/JoyGhoshs/WebAegis-Android/actions/workflows/release.yml/badge.svg" alt="Build status"></a>
  <a href="#contributing"><img src="https://img.shields.io/badge/status-beta-C79A10" alt="Status: beta"></a>
  <img src="https://img.shields.io/badge/Android-9%2B-1F5245" alt="Android 9 or newer">
  <img src="https://img.shields.io/badge/arch-arm64-1F5245" alt="arm64">
  <a href="#license"><img src="https://img.shields.io/badge/license-non--commercial-1F5245" alt="Non-commercial license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#bundled-tools">Bundled tools</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#license">License</a>
</p>

# WebAegis Mobile Beta

WebAegis Mobile assesses the security of web applications from an Android phone or
tablet. A single APK contains a Kali Linux userland, headless Chromium, more than 30
security tools and an agentic assessment engine. It needs no root, no Termux and no
additional downloads.

> [!IMPORTANT]
> **Authorized use only.** Assess only targets you own or have explicit written
> permission to test, including in-scope bug bounty programs. You are responsible for
> how you use this software.

> [!NOTE]
> **WebAegis Mobile is in beta.** Expect rough edges and changes between releases.
> Contributors are always welcome: see [Contributing](#contributing).

## Highlights

| | |
|---|---|
| **Runs on the device** | The userland, browser, tools and engine all execute on the phone or tablet itself. |
| **Verified findings** | A finding is reported as verified only after an executed proof. Everything else stays a candidate. |
| **Real browser coverage** | Headless Chromium crawls the target, including logged-in surfaces. |
| **AI is optional** | The deterministic engine works without an AI provider. Add one to enable agent-driven planning. |

## Install

**Requirements:** an arm64 device running Android 9 (API 28) or newer, with about 2.5 GB
of free storage. 6 GB of RAM or more is recommended.

1. Download the APK from the [releases page](https://github.com/JoyGhoshs/WebAegis-Android/releases).
   It is about 744 MB.
2. Open it to install. Android may ask you to allow installs from your browser or file
   manager.
3. Launch the app and wait for the one-time setup, which takes a few minutes.
4. Set an app password. **It cannot be recovered**, so keep it safe.

No account is required. Internal credentials are generated on the device at first run.

### Run your first assessment

1. Optional: add an OpenAI- or Anthropic-compatible provider in **Settings → AI models**
   for agent-driven scans.
2. Create an assessment and enter your target.
3. Confirm that you are authorized to test it, then run it.

## How it works

```mermaid
flowchart LR
    T([Target]) --> C[Browser crawl]
    C --> D[Analyzers<br/>and probes]
    D --> P[Browser<br/>proof checks]
    P --> A[Agent loop<br/><i>optional</i>]
    P --> R{Proof<br/>executed?}
    A --> R
    R -- Yes --> V([Verified])
    R -- No --> K([Candidate])
```

1. **Crawl.** Chromium maps the target, including logged-in surfaces.
2. **Analyze.** Deterministic analyzers and read-only access probes look for weaknesses.
3. **Prove.** Browser proof-of-concept checks test what was found.
4. **Reason.** With an AI provider configured, a Coordinator plans the work, Observer,
   Assessor and Validator agents carry it out, and a Judge triages the results.

### Architecture

The native app unlocks and starts a foreground service. The service launches the engine
inside a [proot](native/build-proot.sh) sandbox running the Kali root filesystem. The
interface is a local web app served on `127.0.0.1` and displayed in a WebView. Map
exports and report downloads are saved through the Android file picker.

## Bundled tools

| Area | Tools |
|---|---|
| Subdomains and DNS | subfinder, amass, dnsx, dnsrecon, dnsenum, fierce, dig, whois |
| Hosts and services | nmap, naabu, httpx, sslscan, testssl |
| Fingerprinting | whatweb, wafw00f |
| Crawling and discovery | katana, waybackurls, ffuf, gobuster, feroxbuster, dirsearch, wfuzz, arjun |
| Vulnerability testing | nuclei, nikto, sqlmap, dalfox, commix, wpscan, joomscan |
| CVE research and callbacks | vulnx, CVE2PoC, interactsh-client |

<details>
<summary><b>Android permissions</b></summary>
<br>

| Permission | Purpose |
|---|---|
| Internet and network state | Reach the target and any AI provider you configure. |
| Foreground service and wake lock | Keep a scan alive while it runs. |
| Ignore battery optimizations | Optional. Prevents long scans from being stopped when the screen is off. |

</details>

## Build from source

The repository includes the assessment engine and the Kali build inputs under
[`vendor/`](vendor/README.md). You need JDK 17, the Android SDK and NDK, Node.js, and
Docker with arm64 buildx. Toolchain paths are set in [`scripts/env.sh`](scripts/env.sh).

```sh
bash scripts/build-apk.sh
```

The script builds the proot loader, exports the Kali root filesystem, fetches the
interface fonts and assembles the APK at `out/webaegis-debug.apk`. It reuses any of the
first three that already exist.

The [release workflow](.github/workflows/release.yml) runs the same build and publishes
the APK with its SHA-256 checksum.

<details>
<summary><b>Repository layout</b></summary>
<br>

| Path | Contents |
|---|---|
| [`app/`](app) | Android app and local web interface |
| [`native/`](native) | proot loader build |
| [`rootfs/`](rootfs) | Kali root filesystem image and checks |
| [`scripts/`](scripts) | Toolchain, font and APK build scripts |
| [`vendor/`](vendor) | Assessment engine and Kali tool sources |

</details>

## Contributing

WebAegis Mobile is in beta, and contributors are always welcome to help improve it. Bug
reports, device compatibility results, fixes, features and documentation all help.

- **Report a bug or suggest an improvement:** open an
  [issue](https://github.com/JoyGhoshs/WebAegis-Android/issues). For bugs, include your
  device model, Android version, app version and the steps to reproduce. Remove target
  details and credentials from logs and screenshots.
- **Contribute a change:** fork the repository, create a branch and open a
  [pull request](https://github.com/JoyGhoshs/WebAegis-Android/pulls) that explains what
  changed and how you tested it. For larger changes, open an issue first to discuss the
  approach.
- **Report a vulnerability in WebAegis:** follow the [security policy](SECURITY.md)
  instead of opening a public issue.

## License

WebAegis Mobile is **free and source-available for non-commercial use only**. It is not
an OSI "open source" project.

It bundles knowledge-base content under CC BY-NC-SA 4.0, so it may not be used or
redistributed for commercial purposes, and any adaptation of that content must stay under
the same license. Bundled copyleft components (AGPL-3.0, GPL-3.0) and permissively
licensed components (MIT, Apache-2.0, OFL-1.1) keep their own licenses.

See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for full details and attributions.
