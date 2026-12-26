# WebAegis Mobile

<p align="center">
  <img src="docs/banner.png" alt="WebAegis - autonomous web security assessment on Android" width="100%">
</p>

<p align="center">
  <a href="https://github.com/JoyGhoshs/WebAegis-Android/actions/workflows/release.yml"><img src="https://github.com/JoyGhoshs/WebAegis-Android/actions/workflows/release.yml/badge.svg" alt="Build"></a>
  <img src="https://img.shields.io/badge/platform-Android%20arm64-1F5245" alt="Platform">
  <img src="https://img.shields.io/badge/min%20SDK-28%20(Android%209)-1F5245" alt="Min SDK">
  <img src="https://img.shields.io/badge/license-non--commercial-1F5245" alt="License">
</p>

<p align="center">
  <b>An autonomous web application security assessment tool that runs entirely on an Android device.</b><br>
  It bundles a full Kali Linux userland, a headless Chromium, 30+ security tools and an agentic<br>
  assessment engine inside a single APK. No root, no Termux, and no extra downloads.
</p>

> **Authorized use only.** Assess only targets you own or have explicit written
> permission to test (including in-scope bug bounty programs). You are responsible
> for how you use this software.

## Highlights

- **Runs fully on the device.** The Kali userland, browser, tools and agent engine all live inside the APK and execute on the phone or tablet itself.
- **No root, no Termux, no setup.** Install the APK and launch it; the environment unpacks once on first run.
- **Verified findings only.** A result is reported as verified only after an executed proof. Everything else stays a candidate, so the output does not cry wolf.
- **Real browser coverage.** Crawls the target with a headless Chromium, including logged-in surfaces.
- **Offline by default.** The deterministic engine works with no connectivity. Agent-driven planning is optional and uses an AI provider you configure.

## What it does

- Crawls a target with a real headless browser, including logged-in surfaces.
- Runs deterministic analyzers, read-only access probes and browser proof-of-concept
  checks, then an agent loop (Coordinator -> Observer / Assessor / Validator -> Judge).
- Reports a finding as verified only after an executed proof; everything else stays a
  candidate.
- Works fully offline for the deterministic engine. Online AI planning needs an
  OpenAI- or Anthropic-compatible provider, configured in Settings.

## Requirements

- Android 9 (API 28) or newer, arm64 device.
- About 2.5 GB free storage (the app is ~744 MB and unpacks its environment on first
  launch).
- 6 GB+ RAM recommended.

## Install

Download the APK from the [releases page](https://github.com/JoyGhoshs/WebAegis-Android/releases)
and install it (you may need to allow installation from your browser or file manager). On
first launch the app unpacks its environment once, which takes a few minutes, then asks you
to set an app password. No account and no configuration are required: the internal service
token and credentials are generated automatically on first run.

## First run

1. Wait for the one-time setup (System -> Kali tools -> Engine -> Workspace).
2. Set an app password. It cannot be recovered, so keep it safe.
3. Add an AI provider in Settings -> AI models if you want agent-driven scans. Offline
   scans work without one.
4. Create an assessment, confirm you are authorized, and run it.

## Permissions

- Internet and network state: reach the target and an AI provider you configure.
- Foreground service and wake lock: keep a scan alive while it runs.
- Ignore battery optimizations: optional, so long scans are not killed with the
  screen off.

## Build from source

This folder is self-contained: it carries the assessment engine and the Kali build
inputs under [`vendor/`](vendor/README.md), so it builds without any files from
outside it.

```sh
# Toolchain (JDK 17, Android SDK/NDK, Docker with arm64 buildx, Node) - see scripts/env.sh
bash scripts/build-apk.sh
```

The build:

1. Builds the proot loader (`native/build-proot.sh`).
2. Builds the Kali rootfs image and exports `out/rootfs.tar.gz`
   (`rootfs/build-rootfs.sh`, Docker context = this folder).
3. Fetches the UI fonts (`scripts/build-fonts.sh`).
4. Assembles the APK with the rootfs bundled as an asset.

The APK is written to `out/webaegis-debug.apk`.

A GitHub Actions workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml))
reproduces the full build and publishes a release with the APK and its checksum.

## Architecture

A native app unlocks and starts a foreground service, which launches the bundled
engine inside a self-built proot sandbox running the Kali rootfs. The UI is a local
web app served on `127.0.0.1` and shown in a WebView. Map exports and report
downloads are saved through the Android file picker.

## License

WebAegis Mobile is **free and source-available for non-commercial use only**. It
bundles knowledge-base content under CC BY-NC-SA 4.0, so it may not be used or
redistributed for commercial purposes, and any adaptation of that content must stay
under the same license. It is not an OSI "open source" project.

It also bundles copyleft components (AGPL-3.0, GPL-3.0) and permissively licensed
components (MIT, Apache-2.0, OFL-1.1), each of which keeps its own license. Full
details and attributions are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
