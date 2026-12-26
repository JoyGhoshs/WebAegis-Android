# Vendored sources

The Android app bundles a complete assessment backend inside its Kali rootfs. The
sources for that backend live here so this `android/` folder builds on its own,
without any files from outside it.

- `harness/` — the WebAegis assessment engine (Node.js). Copied from the upstream
  harness without `node_modules`, `data`, `.env` or version-control metadata. The
  `node_modules` are reinstalled from `harness/package-lock.json` during the Docker
  build, so they are intentionally absent here.
- `docker-kali/CVE2PoC/` — CVE-to-PoC lookup tool. GPLv3. See
  [../../THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) and the `LICENSE` file in
  that directory.
- `docker-kali/tools_server.py` — local HTTP bridge to the Kali tools.
- `docker-kali/wordlists/` — small bundled wordlists plus a fetch script for larger
  SecLists sets.

`sync.sh` refreshes these copies from the upstream working tree and is only usable
inside the full monorepo. In this published repository the copies here are the
source of truth.

The rootfs is built from [../rootfs/Dockerfile](../rootfs/Dockerfile) with this
`android/` folder as the build context.
