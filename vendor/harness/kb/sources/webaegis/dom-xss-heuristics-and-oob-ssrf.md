# DOM XSS Heuristic Accuracy Rules and Interactsh SSRF Proofs

Research basis: OWASP DOM-based XSS Prevention Cheat Sheet, PortSwigger Web Security Academy
DOM XSS source/sink taxonomy, and ProjectDiscovery Interactsh documentation (v1.4.1).

## Hardened JavaScript heuristic rules (reduce false positives)

- Taint sources are only attacker-controllable inputs: `location.search`, `location.hash`,
  `location.href`, `location.pathname`, bare `location`, `document.URL`, `document.documentURI`,
  `document.referrer`, `document.cookie`, `window.name`, `localStorage/sessionStorage.getItem`
  and URLSearchParams built from those inputs. `location.origin`, `protocol`, `host`, `hostname`,
  `port` and `ancestorOrigins` are NOT taint sources.
- Sanitizers stop taint flow: `DOMPurify.sanitize`, `sanitizeHtml`, `escapeHtml`, `htmlEscape`,
  `encodeURIComponent`, `encodeURI`, `filterXSS`, `he.encode`, `validator.escape`, `_.escape`,
  and `.replace(/[<>&"']/g, escaped)` chains. Numeric coercions (`parseInt`, `Number`, `Boolean`)
  are safe. `new URLSearchParams()` with no attacker source is not tainted.
- HTML sinks remain `innerHTML`, `outerHTML`, `srcdoc`, `insertAdjacentHTML`,
  `document.write/writeln`, jQuery HTML methods (`html`, `append`, `prepend`, `before`, `after`,
  `replaceWith`, `wrap*`, `parseHTML`, `$()` selector), inline event handlers, `eval`,
  `new Function`, and string timers. Safe APIs (`textContent`, `innerText`, `value`, setAttribute
  for ordinary attributes) are not reported as DOM XSS.
- postMessage origin validation must be an actual comparison or allowlist check
  (`event.origin !== ...`, `=== origin`, `allowedOrigins.includes(event.origin)`,
  `origin.startsWith(...)`), not merely reading `event.origin`. Handlers that only write
  `event.data` to `textContent` are not reported; handlers passing `event.data` into a dangerous
  HTML/JS/navigation sink without validation are high confidence.
- Prototype pollution requires deep merge/set receiving attacker-influenced input or JSON parsed
  from a tainted source; a constant `JSON.parse('{}')` is not enough.
- Regex fallback findings have low confidence and remain candidates until browser-proven.
- Static detections are always candidates until a matching browser/HTTP proof is executed.

## Interactsh OOB/SSRF verification

- `ssrf_test` starts the assessment OOB session on demand, sends a benign baseline, injects a
  unique Interactsh URL (with unique path token) into query/JSON/form/header/path parameters,
  polls for a matching interaction, and records the test under `scan.ssrfTests`.
- A finding is confirmed only when `submit_finding` receives `verified:true`, a concrete impact
  statement, and an `oob_test_id` whose test is `result=confirmed` with a matching interaction
  for the cited endpoint/path. A missing callback is `unconfirmed`; unavailable infrastructure
  is `infra_error` and never treated as a negative result.
- Supported payload forms include `{oob}`, `{https}`, `{host}`, `{dns}`, `{token}`. Payloads
  are untrusted data; do not target cloud metadata or private services unless explicitly
  authorized.
- OOB configuration is per scan (`config.oob`): enabled, server(s), self-hosted token, wait
  seconds, poll interval and payload pool. Public Interactsh servers are shared; self-hosted
  servers are recommended for production.
