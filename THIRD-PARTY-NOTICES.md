# Third-party notices

WebAegis Mobile bundles third-party software and content inside its Kali rootfs and
app. Each item below is the property of its respective authors and is used under the
stated license. In-tree license and attribution files are authoritative where they
exist; this document is a summary and a provenance map.

> **Distribution terms.** WebAegis Mobile is distributed for **non-commercial use
> only**, because it bundles knowledge-base content under CC BY-NC-SA 4.0. It is
> free and source-available, but it is **not** an OSI "open source" project and may
> not be used or redistributed for commercial purposes. It also bundles copyleft
> components (AGPL-3.0, GPL-3.0) that retain their own licenses. See
> [Copyleft and non-commercial components](#copyleft-and-non-commercial-components).

## Programs bundled in the rootfs

| Component | License | Source | Notes |
|-----------|---------|--------|-------|
| CVE2PoC | GPL-3.0 | https://github.com/0liverFlow/CVE2PoC | `vendor/docker-kali/CVE2PoC/` with its `LICENSE`. Invoked as a separate process. |
| nuclei-templates | MIT | https://github.com/projectdiscovery/nuclei-templates | Fetched into the rootfs at build time. |
| waybackurls | MIT | https://github.com/tomnomnom/waybackurls | Built from source in the Docker build. |
| vulnx | MIT | https://github.com/projectdiscovery/vulnx | Release binary. |
| interactsh-client | MIT | https://github.com/projectdiscovery/interactsh | Release binary (checksum pinned). |
| Chromium | BSD-3-Clause and others | Kali `chromium` package | Headless browser for crawling and PoC proofs. |
| Kali tool suite | per-package | Kali `kali-rolling` apt repository | nmap, nuclei, sqlmap, ffuf, dalfox, katana, subfinder, amass, httpx, naabu, nikto, wpscan, and others. Each is installed from Kali and remains under its own upstream license. |
| Node.js, Python 3, fonts-liberation | per-package | Debian/Kali packages | Runtime. Liberation fonts are OFL-1.1. |

## Data, patterns and skills bundled in the harness

| Component | License | Source |
|-----------|---------|--------|
| gf patterns | MIT (c) 2020 Shiv Chouhan (1ndianl33t) | `vendor/harness/patterns/gf/LICENSE.md` |
| Wappalyzer fingerprints | MIT (c) 2021 ProjectDiscovery | `vendor/harness/patterns/wappalyzer/LICENSE.md` |
| API-Key-regex | No upstream license; curated/normalized, provenance retained | `vendor/harness/patterns/api-keys/ATTRIBUTION.md` (System00-Security/API-Key-regex) |
| Imported skill packs | MIT | `vendor/harness/skills/ATTRIBUTION.md` (transilienceai/communitytools, zhaoxuya520/reverse-skill, NoorQureshi/security-skills, Sequester-AG/bug-bounty-triage, m4vic/bug-hunting, NULL200OK/null200ok-bug-bounty-skill) |
| kali-pentest skills | Apache-2.0 | `vendor/harness/skills/ATTRIBUTION.md` (x-glacier/kali-pentest) |

## App

| Component | License | Source |
|-----------|---------|--------|
| IBM Plex Sans / Mono | OFL-1.1 (c) 2017 IBM Corp. | `app/src/main/assets/licenses/ibm-plex.txt` |

## Copyleft and non-commercial components

These are bundled in the harness knowledge base (`vendor/harness/kb/sources/`) and in
the rootfs, and ship inside the APK. They are kept and used in compliance with their
terms. Because of the CC BY-NC-SA 4.0 item, the project as a whole is distributed for
**non-commercial use only**.

| Component | License | How we comply |
|-----------|---------|---------------|
| `hacktricks` | CC BY-NC-SA 4.0 | Non-commercial distribution; attribution, license link and modification notice in `kb/sources/hacktricks/ATTRIBUTION.md`; adaptation kept under the same license. |
| `artex-skills` | AGPL-3.0 | Source is provided (Markdown); attribution in `kb/sources/artex-skills/ATTRIBUTION.md`; files remain under AGPL-3.0. WebAegis is an independent implementation and includes no ARTEX program code. |
| CVE2PoC | GPL-3.0 | `LICENSE` retained; invoked as a separate process (aggregation); corresponding source available upstream at the pinned version. |
| `bug-hunter` (Claude-BugHunter) | See its files | `kb/sources/bug-hunter/LICENSE`, `LICENSE-CONTENT`, `NOTICE` retained; attribution in `ATTRIBUTION.md`. |
| `howtohunt` | No explicit upstream license | Provenance retained in `kb/sources/howtohunt/ATTRIBUTION.md`; reference use only. |
| `hackerone-reports` | MIT (reddelexc) | Titles/links/metadata only, no report bodies; attribution in `kb/sources/hackerone-reports/ATTRIBUTION.md`. |
| `hackerone-h1` | WebAegis-authored | Methodology that references public links; copies no report content. |

Consequence: the project may be shared and modified for non-commercial purposes, and
any adaptation of the CC BY-NC-SA material must stay under CC BY-NC-SA 4.0. To ever
distribute commercially, the CC BY-NC-SA content (`hacktricks`) would have to be
removed first.
