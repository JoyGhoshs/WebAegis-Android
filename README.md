# WebAegis Mobile

An autonomous web application security assessment tool that runs entirely on an
Android phone. It bundles a full Kali Linux userland, a headless Chromium, 30+
security tools and an agentic assessment engine inside a single APK — no root, no
Termux, and no extra downloads.

Developed by Abdur Rahman Maheer.

> **Authorized use only.** Assess only targets you own or have explicit written
> permission to test (including in-scope bug bounty programs). You are responsible
> for how you use this software.

## What it does

- Crawls a target with a real headless browser, including logged-in surfaces.
- Runs deterministic analyzers, read-only access probes and browser proof-of-concept
  checks, then an agent loop (Coordinator → Observer / Assessor / Validator → Judge).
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

Download the APK from the releases page and install it (you may need to allow
installation from your browser or file manager). On first launch the app unpacks its
environment once, which takes a few minutes, then asks you to set an app password.
No account and no configuration are required — the internal service token and
credentials are generated automatically on first run.

## First run

1. Wait for the one-time setup (System → Kali tools → Engine → Workspace).
2. Set an app password. It cannot be recovered, so keep it safe.
3. Add an AI provider in Settings → AI models if you want agent-driven scans. Offline
   scans work without one.
4. Create an assessment, confirm you are authorized, and run it.

## Permissions

- Internet and network state — reach the target and an AI provider you configure.
- Foreground service and wake lock — keep a scan alive while it runs.
- Ignore battery optimizations — optional, so long scans are not killed with the
  screen off.

## Build from source

This folder is self-contained: it carries the assessment engine and the Kali build
inputs under [`vendor/`](vendor/README.md), so it builds without any files from
outside it.

```
# Toolchain (JDK 17, Android SDK/NDK, Docker with arm64 buildx, Node) — see scripts/env.sh
bash scripts/build-apk.sh
```

The build:
1. Builds the proot loader (`native/build-proot.sh`).
2. Builds the Kali rootfs image and exports `out/rootfs.tar.gz`
   (`rootfs/build-rootfs.sh`, Docker context = this folder).
3. Fetches the UI fonts (`scripts/build-fonts.sh`).
4. Assembles the APK with the rootfs bundled as an asset.

The APK is written to `out/webaegis-debug.apk`.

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
