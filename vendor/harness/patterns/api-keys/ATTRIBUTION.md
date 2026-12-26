Source: https://github.com/System00-Security/API-Key-regex

The regex set in `api-keys.json` was curated and normalized from the upstream repository's README
(which was inspected at commit time and contained a single README with grep -Po regex snippets).
No explicit LICENSE file was present in the upstream repository; this attribution is retained so
the provenance is clear and the patterns can be replaced if a license is later added.

Normalization performed in WebAegis:
- Removed `grep -Po` wrappers and shell quoting.
- Converted `(?i)` / `(?-i)` inline flags into JavaScript pattern flags.
- Excluded overly broad Base32 / partial Base64 patterns that would produce massive noise.
- Tightened a few patterns (word boundaries/minimum lengths) to reduce false positives.
- Values are masked before storage/display; raw signals are treated as leads for agent supervision, not findings.
