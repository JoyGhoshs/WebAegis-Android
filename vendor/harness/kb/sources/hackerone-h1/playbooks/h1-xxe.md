# HackerOne XXE Playbook — XML External Entity injection (XXE)

Skill id: h1-xxe | report count: 69 | tags: xxe, xml-external-entity, xml-injection, soap, svg, blind-xxe, oob
Description: Disclosed-report playbook for XXE in XML/SOAP/SVG/DOCX/XLSX parsers: in-band, error-based, blind and OOB proof with minimal markers.

## Skill contract
- Authorized scope only; mask secrets and PII; no destructive operations.
- Case studies are hypotheses; prove every claim live with WebAegis tools and skill_validate before submission.

## Workflow
1. Locate XML consumers: SOAP/XML APIs, content-type application/xml or text/xml, SVG/XML/DOCX/XLSX/ODS/PDF imports, SAML assertions, RSS/feeds and any XML body hidden behind JSON/content-type overrides.
2. Send a baseline valid XML document and inspect parser errors, namespaces, DTD acceptance and reflected/parsed values.
3. Test in-band entity expansion with a unique harmless marker and local benign files (/etc/hostname or a known app file); mask any sensitive values.
4. If in-band output is suppressed, use error-based external DTD/parameter entities or a controlled OOB callback (collaborator/self-hosted canary) and record the callback.
5. Test parser-specific bypasses: XInclude, parameter entities, UTF-16/UTF-7 encoding, content-type confusion, SOAP wrapping and JSON-to-XML conversion paths.
6. Keep payloads read-only and minimal; never attempt destructive XXE or SSRF to sensitive internal services beyond an authorized benign canary.
7. Submit with skillId h1-xxe plus the exact endpoint, content-type, payload summary and observed marker/callback.

## High-value patterns from disclosed reports
- External DTD with parameter entities for blind file exfiltration or error-based leakage; XInclude fallback when DOCTYPE is blocked.
- SVG image uploads with external entities; XML inside multipart form fields; SOAP/XML-RPC endpoints accepting raw XML; SAML XXE combinations.
- OOXML (DOCX/XLSX/PPTX) and SVG import/thumbnail/preview pipelines where the parser runs server-side.
- Content-type confusion: JSON endpoint accepting XML when Content-Type or body is swapped.
- PHP libxml configurations (LIBXML_NOENT/DTDLOAD), Java XMLReader/JAXB and .NET XmlDocument variants.
- OOB DNS/HTTP callbacks as minimal proof when no output is reflected; error/stack differences revealing parser behavior.

## Required evidence
- Exact endpoint and request content-type/body with the XML payload.
- Proof marker: reflected entity value, error-based leak, parser output difference, or OOB callback log.
- Parser behavior and affected functionality/version if known.
- Masked values only; use benign files/canary domains for proof.

## Reject / suppress
- Endpoint did not accept or parse XML (plain 415/400 before parsing).
- DTD/entity expansion rejected with no alternative impact or parser difference shown.
- Only theoretical payload without an executed request/response or callback.
- Any attempt to read sensitive user data beyond a minimal benign marker.

## Top disclosed HackerOne reports (20 of 69)
- [319 upvotes, $0] [XXE at ecjobs.starbucks.com.cn/retail/hxpublic_v6/hxdynamicpage6.aspx](https://hackerone.com/reports/500515) — Starbucks · XML External Entities (XXE)
- [264 upvotes, $6,000] [XXE on pulse.mail.ru](https://hackerone.com/reports/505947) — Mail.ru · XML External Entities (XXE)
- [258 upvotes, $0] [XXE on sms-be-vip.twitter.com in SXMP Processor](https://hackerone.com/reports/248668) — X / xAI · XML External Entities (XXE)
- [218 upvotes, $0] [XXE on https://duckduckgo.com](https://hackerone.com/reports/483774) — DuckDuckGo · XML External Entities (XXE)
- [172 upvotes, $0] [Phone Call to XXE via Interactive Voice Response](https://hackerone.com/reports/395296) — ██████
- [159 upvotes, $0] [Partial bypass of #483774 with Blind XXE on https://duckduckgo.com](https://hackerone.com/reports/486732) — DuckDuckGo · XML External Entities (XXE)
- [147 upvotes, $0] [DMARC Not found for paragonie.com URGENT](https://hackerone.com/reports/179828) — Paragon Initiative Enterprises · XML External Entities (XXE)
- [138 upvotes, $2,500] [Multiple endpoints are vulnerable to XML External Entity injection (XXE)](https://hackerone.com/reports/72272) — Pornhub · Denial of Service
- [138 upvotes, $0] [XXE through injection of a payload in the XMP metadata of a JPEG file](https://hackerone.com/reports/836877) — Informatica · XML External Entities (XXE)
- [115 upvotes, $0] [XXE in Site Audit function exposing file and directory contents](https://hackerone.com/reports/312543) — Semrush · XML External Entities (XXE)
- [112 upvotes, $0] [XXE Injection through SVG image upload leads to SSRF](https://hackerone.com/reports/897244) — Zivver · XML External Entities (XXE)
- [97 upvotes, $0] [XXE in DoD website that may lead to RCE](https://hackerone.com/reports/227880) — U.S. Dept Of Defense · XML External Entities (XXE)
- [90 upvotes, $0] [\[RCE\] Unserialize to XXE - file disclosure on ams.upload.pornhub.com](https://hackerone.com/reports/142562) — Pornhub · Information Disclosure
- [86 upvotes, $2,000] [Blind XXE via Powerpoint files](https://hackerone.com/reports/334488) — Open-Xchange · XML External Entities (XXE)
- [79 upvotes, $1,500] [LFI and SSRF via XXE in emblem editor](https://hackerone.com/reports/347139) — Rockstar Games · XML External Entities (XXE)
- [70 upvotes, $0] [blind XXE in autodiscover parser](https://hackerone.com/reports/315837) — Mail.ru · XML External Entities (XXE)
- [56 upvotes, $500] [Blind OOB XXE At "http://ubermovement.com/"](https://hackerone.com/reports/154096) — Uber · Command Injection - Generic
- [54 upvotes, $0] [XXE на webdav.mail.ru - PROPFIND/PROPPATCH](https://hackerone.com/reports/758978) — Mail.ru · XML External Entities (XXE)
- [53 upvotes, $0] [XXE on ██████████ by bypassing WAF ████](https://hackerone.com/reports/433996) — QIWI · XML External Entities (XXE)
- [46 upvotes, $0] [RCE via Local File Read -> php unserialization-> XXE -> unpickling](https://hackerone.com/reports/415501) — h1-5411-CTF · Code Injection

Related WebAegis skills: bb-injection, file-upload-lfi-rce-ssti-safe
