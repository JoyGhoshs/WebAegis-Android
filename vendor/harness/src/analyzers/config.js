import { makeFinding, maskSecret } from '../findings.js';

function cmpVersion(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

const DEP_RULES = [
  {
    name: 'jQuery', type: 'jquery',
    detect: (url, content) => {
      const banner = content.match(/jQuery\s+v?(\d+\.\d+\.\d+)/i);
      if (banner) return banner[1];
      const file = url.match(/jquery[.-]?(\d+\.\d+\.\d+)/i);
      return file ? file[1] : null;
    },
    check: (v) => (cmpVersion(v, '3.5.0') < 0
      ? { severity: 'medium', confidence: 'high', title: `Outdated jQuery ${v} — known XSS gadgets (CVE-2020-11022 / CVE-2020-11023)`, summary: 'jQuery versions before 3.5.0 are affected by XSS vulnerabilities when HTML containing option elements or self-closing tags is passed to DOM manipulation methods such as html(), append() and $().', remediation: 'Upgrade to jQuery 3.5.0+ (latest 3.x) or remove jQuery; audit DOM sinks that pass user-controlled HTML to jQuery methods.' }
      : null),
    cwe: 'CWE-1104', refs: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11022', 'https://nvd.nist.gov/vuln/detail/CVE-2020-11023'],
  },
  {
    name: 'Lodash', type: 'lodash',
    detect: (url, content, name) => {
      if (!/lodash/i.test(url)) return null;
      const m = content.match(/lodash[^\n]{0,40}?(\d+\.\d+\.\d+)/i);
      return m ? m[1] : null;
    },
    nameHint: /lodash/i,
    check: (v) => (cmpVersion(v, '4.17.21') < 0
      ? { severity: 'medium', confidence: 'medium', title: `Outdated lodash ${v} — prototype pollution / command injection advisories`, summary: 'lodash versions before 4.17.21 are affected by prototype pollution (zipObjectDeep, defaultsDeep, etc.) and template/command-injection advisories. Client-side prototype pollution can enable XSS via gadgets.', remediation: 'Upgrade to lodash 4.17.21+ or use per-method packages/modern alternatives; block __proto__ keys during merges.' }
      : null),
    cwe: 'CWE-1321', refs: ['https://nvd.nist.gov/vuln/detail/CVE-2020-8203', 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337'],
  },
  {
    name: 'AngularJS', type: 'angularjs',
    detect: (url, content) => {
      if (!/angular(?:js)?(?:\.min)?\.js/i.test(url) && !/AngularJS v?1\.\d/.test(content)) return null;
      const m = content.match(/AngularJS v?(\d+\.\d+\.\d+)/i) || url.match(/angular(?:js)?[.-]?(\d+\.\d+\.\d+)/i);
      return m ? m[1] : '1.x';
    },
    check: (v) => (v.startsWith('1.')
      ? { severity: 'medium', confidence: 'medium', title: 'AngularJS 1.x is end-of-life — template injection / sandbox bypass risk', summary: 'AngularJS 1.x has been end-of-life since January 2022. AngularJS expression sandbox escapes and CSP bypasses allow client-side template injection to escalate to XSS when user input is interpolated into templates.', remediation: 'Migrate to a maintained framework. Until then, avoid user-controlled expressions, apply a strict CSP and upgrade to the final 1.8.x release.' }
      : null),
    cwe: 'CWE-1104', refs: ['https://docs.angularjs.org/misc/version-support-status', 'https://portswigger.net/web-security/cross-site-scripting/dom-based'],
  },
  {
    name: 'Bootstrap', type: 'bootstrap',
    detect: (url, content) => {
      const m = content.match(/Bootstrap\s+v?(\d+\.\d+\.\d+)/i);
      if (m) return m[1];
      const f = url.match(/bootstrap[.-]?(\d+\.\d+\.\d+)/i);
      return f ? f[1] : null;
    },
    check: (v) => {
      const vuln = (cmpVersion(v, '4.0.0') < 0 && cmpVersion(v, '3.4.1') < 0) || (cmpVersion(v, '4.0.0') >= 0 && cmpVersion(v, '4.3.1') < 0);
      return vuln
        ? { severity: 'medium', confidence: 'high', title: `Outdated Bootstrap ${v} — XSS in tooltip/popover data attributes (CVE-2019-8331)`, summary: 'Bootstrap before 3.4.1 (and 4.x before 4.3.1) is vulnerable to XSS in tooltip/popover and related plugins when attacker-controlled data attributes are present.', remediation: 'Upgrade Bootstrap to 3.4.1+/4.3.1+ or later and sanitize data-* attribute sources.' }
        : null;
    },
    cwe: 'CWE-1104', refs: ['https://nvd.nist.gov/vuln/detail/CVE-2019-8331'],
  },
  {
    name: 'Handlebars', type: 'handlebars',
    detect: (url, content) => {
      const m = content.match(/Handlebars v?(\d+\.\d+\.\d+)/i) || url.match(/handlebars[.-]?(\d+\.\d+\.\d+)/i);
      return m ? m[1] : null;
    },
    check: (v) => (cmpVersion(v, '4.7.7') < 0
      ? { severity: 'medium', confidence: 'medium', title: `Outdated Handlebars ${v} — prototype pollution / template injection issues`, summary: 'Handlebars before 4.7.7 has prototype pollution and template-injection advisories; client-side template compilation of untrusted templates can lead to XSS.', remediation: 'Upgrade Handlebars to 4.7.7+ and never compile attacker-controlled templates in the browser.' }
      : null),
    cwe: 'CWE-1104', refs: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23369'],
  },
  {
    name: 'Moment.js', type: 'moment',
    detect: (url, content) => {
      const m = content.match(/Moment\.js\s+(\d+\.\d+\.\d+)/i) || url.match(/moment[.-]?(\d+\.\d+\.\d+)/i);
      return m ? m[1] : null;
    },
    check: (v) => (cmpVersion(v, '2.29.4') < 0
      ? { severity: 'low', confidence: 'medium', title: `Outdated Moment.js ${v} — ReDoS advisory (CVE-2022-31129)`, summary: 'Moment.js before 2.29.4 is affected by a regular-expression denial-of-service issue when parsing long strings.', remediation: 'Upgrade to moment 2.29.4+ (or migrate to a modern date library) and do not parse untrusted date strings server-side.' }
      : null),
    cwe: 'CWE-1104', refs: ['https://nvd.nist.gov/vuln/detail/CVE-2022-31129'],
  },
];

export function isTokenLike(key, value) {
  const v = String(value || '');
  if (!v) return false;
  if (/^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}$/.test(v)) return 'jwt';
  if (/(token|auth|jwt|session|access|refresh|id[_-]?token|secret|bearer)/i.test(key) && v.length >= 20 && !/\s/.test(v)) return 'token';
  return '';
}

export function analyzeConfig(crawl, ctx = {}) {
  const findings = [];
  const target = ctx.target || crawl.target || '';
  let targetHost = ctx.targetHost || '';
  let targetOrigin = ctx.origin || '';
  if (!targetHost && target) { try { targetHost = new URL(target).host; targetOrigin = new URL(target).origin; } catch { } }
  const isHttps = /^https:/i.test(targetOrigin || target);
  const existing = ctx.existingFindings || [];
  const hasXss = existing.some((f) => f.category === 'xss');

  // ---------- CORS ----------
  const corsSeen = new Set();
  for (const entry of crawl.network || []) {
    const h = entry.responseHeaders || {};
    const acao = h['access-control-allow-origin'];
    const acac = String(h['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    if (!acao) continue;
    const reqOrigin = entry.requestHeaders?.origin || '';
    const kind = acao === '*' ? (acac ? 'wildcard-credentials' : 'wildcard') : (acac && acao !== targetOrigin ? 'reflect-credentials' : 'named');
    if (kind === 'wildcard-credentials' || kind === 'reflect-credentials') {
      let key = 'cors:' + kind + ':' + tryPath(entry.url);
      if (corsSeen.has(key)) continue;
      corsSeen.add(key);
      findings.push(makeFinding({
        type: 'cors-misconfig',
        title: kind === 'wildcard-credentials'
          ? `CORS: wildcard origin allowed with credentials on ${tryPath(entry.url)}`
          : `CORS: reflected origin allowed with credentials on ${tryPath(entry.url)}`,
        category: 'config',
        severity: 'high',
        confidence: 'high',
        cwe: 'CWE-942',
        cvssKey: 'cors',
        summary: kind === 'wildcard-credentials'
          ? `The endpoint ${entry.url} returns Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers generally block this combination for credentialed requests, but it indicates an overly permissive CORS implementation that may be exploitable with reflected origins or misconfigured proxies.`
          : `The endpoint ${entry.url} reflects an arbitrary Origin (${acao}) in Access-Control-Allow-Origin while allowing credentials. A malicious website can make authenticated cross-origin requests and read the responses.`,
        impact: 'An attacker-controlled website can read authenticated API responses (account data, tokens, PII) on behalf of a logged-in victim, and in some cases perform state-changing requests.',
        evidence: {
          file: entry.url, endpoint: entry.url, line: 0,
          snippet: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}\nOrigin sent: ${reqOrigin || '(not captured)'}`,
          key: key,
        },
        poc: `From a different origin, send a credentialed fetch to ${entry.url} using fetch(url, {credentials:'include'}) and inspect whether the response is readable. Confirm with a benign endpoint first and only use your own account.`,
        remediation: 'Use a strict allowlist of trusted origins for Access-Control-Allow-Origin, only enable Allow-Credentials where necessary, and never reflect arbitrary Origin headers.',
        references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing', 'https://cwe.mitre.org/data/definitions/942.html'],
        tags: ['cors', 'misconfig', 'browser-observed'],
        source: 'crawler',
      }));
    } else if (kind === 'wildcard') {
      const key = 'cors:wildcard';
      if (!corsSeen.has(key)) {
        corsSeen.add(key);
        findings.push(makeFinding({
          type: 'cors-wildcard',
          title: 'CORS allows wildcard origin (no credentials)',
          category: 'config',
          severity: 'info',
          confidence: 'high',
          cwe: 'CWE-942',
          cvssKey: 'headers',
          summary: 'A response observed during crawling returns Access-Control-Allow-Origin: *. Without Allow-Credentials this is often intentional for public APIs, but it means any site can read unauthenticated responses.',
          impact: 'Low on its own. If the endpoint also accepts credentialed or token-based requests from browsers, or returns sensitive data without authentication, impact increases.',
          evidence: { file: entry.url, endpoint: entry.url, snippet: `Access-Control-Allow-Origin: *`, key: 'cors:wildcard' },
          poc: 'Confirm whether the endpoint returns sensitive data without authentication; do not treat wildcard CORS alone as a vulnerability.',
          remediation: 'Restrict Access-Control-Allow-Origin to trusted origins when the endpoint is not intended to be public.',
          references: ['https://cwe.mitre.org/data/definitions/942.html'],
          tags: ['cors', 'info', 'browser-observed'],
          source: 'crawler',
        }));
      }
    }
  }

  // ---------- Source maps ----------
  const maps = (crawl.sourceMaps || []).filter((m) => m.exposed);
  for (const map of maps.slice(0, 6)) {
    findings.push(makeFinding({
      type: 'source-map-exposed',
      title: `Source map publicly accessible: ${tryPath(map.url)}`,
      category: 'config',
      severity: 'medium',
      confidence: 'high',
      cwe: 'CWE-540',
      cvssKey: 'source-map',
      summary: `The JavaScript bundle at ${map.scriptUrl} references a source map that is publicly served. The map exposes original source files${map.sourcesCount ? ` (${map.sourcesCount} source(s), including unminified sourcesContent)` : ''}.`,
      impact: 'Source maps reveal unminified application code, file paths, internal logic, hardcoded endpoints and sometimes secrets or comments — greatly accelerating further attacks. Secrets embedded in original sources are reported separately by the secrets analyzer.',
      evidence: {
        file: map.scriptUrl, endpoint: map.url, line: 0,
        snippet: `sourceMappingURL → ${map.url}\nstatus: ${map.status ?? 'accessible'}${map.sourcesCount ? `\nsources: ${map.sourcesCount}` : ''}`,
        key: `sourcemap:${tryPath(map.scriptUrl)}`,
      },
      poc: `Fetch ${map.url} and inspect the "sources" and "sourcesContent" fields with the browser open. Treat exposed original code as public.`,
      remediation: 'Do not deploy production source maps publicly. Upload them to a private error-monitoring service (e.g. restricted Sentry artifacts) or strip sourceMappingURL comments from production bundles.',
      references: ['https://cwe.mitre.org/data/definitions/540.html', 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Web_Page_Content_for_Information_Leakage'],
      tags: ['sourcemap', 'disclosure', 'browser-observed'],
      source: 'crawler',
    }));
  }

  // ---------- Storage tokens ----------
  const tokenSeen = new Set();
  const storageEntries = [];
  for (const area of ['localStorage', 'sessionStorage']) {
    for (const item of crawl.storage?.[area] || []) storageEntries.push({ area, ...item });
  }
  for (const item of storageEntries.slice(0, 200)) {
    if (tokenSeen.size >= 5) break;
    const kind = isTokenLike(item.key, item.value);
    if (!kind) continue;
    const storageName = item.area === 'localStorage' ? 'localStorage' : 'sessionStorage';
    const key = `storage:${item.area}:${item.key}`;
    if (tokenSeen.has(key)) continue;
    tokenSeen.add(key);
    const isJwt = kind === 'jwt';
    let decoded = '';
    if (isJwt) {
      try {
        const payload = JSON.parse(Buffer.from(item.value.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
        decoded = ` Claims: ${Object.keys(payload).slice(0, 8).join(', ')}${payload.role ? ` (role=${payload.role})` : ''}.`;
      } catch { }
    }
    findings.push(makeFinding({
      type: 'token-in-storage',
      title: `${isJwt ? 'JWT' : 'Auth-like token'} stored in ${storageName} (${item.key})`,
      category: 'auth',
      severity: hasXss ? 'high' : 'medium',
      confidence: 'high',
      cwe: 'CWE-922',
      cvssKey: 'storage',
      summary: `After page load, ${storageName} contains a ${isJwt ? 'JWT' : 'token-like value'} under the key '${item.key}'.${decoded} Tokens readable by JavaScript can be exfiltrated by any XSS or malicious third-party script.`,
      impact: hasXss
        ? 'Combined with the client-side injection finding in this scan, this is likely exploitable as account takeover: injected script can read the token and replay it against the API.'
        : 'If an XSS or malicious dependency runs on the origin, it can read and exfiltrate this token. On its own, token storage is a hardening issue; value increases when XSS exists.',
      evidence: {
        file: targetOrigin || item.url || target, line: 0,
        snippet: `${storageName}.getItem('${item.key}') = "${maskSecret(item.value)}"  (${item.value.length} chars)`,
        value: item.value, key,
      },
      poc: 'In the browser console on the target origin, inspect localStorage/sessionStorage and decode the token. Do not exfiltrate or reuse tokens from other users.',
      remediation: 'Prefer HttpOnly, Secure, SameSite cookies for session credentials. If tokens must live in browser storage, keep lifetimes short, scope them tightly, and eliminate XSS + third-party script risks; consider BFF pattern.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage', 'https://cwe.mitre.org/data/definitions/922.html'],
      tags: ['auth', 'storage', 'browser-observed', ...(hasXss ? ['escalation:xss'] : [])],
      source: 'crawler',
    }));
  }

  // ---------- Cookies ----------
  const cookieFindings = [];
  const hostBase = targetHost.replace(/:\d+$/, '').replace(/^www\./, '');
  for (const cookie of crawl.cookies || []) {
    const domain = String(cookie.domain || '').replace(/^\./, '');
    if (domain && hostBase && !hostBase.endsWith(domain) && !domain.endsWith(hostBase)) continue;
    const sessionLike = /(sess|sid|token|auth|jwt|remember|login|account)/i.test(cookie.name);
    if (isHttps && cookie.secure === false) {
      cookieFindings.push(makeFinding({
        type: 'cookie-missing-secure',
        title: `Cookie '${cookie.name}' is missing the Secure flag`,
        category: 'auth', severity: 'low', confidence: 'high', cwe: 'CWE-614', cvssKey: 'cookies',
        summary: `Cookie '${cookie.name}' observed on an HTTPS target can be transmitted over plain HTTP if a user ever visits the http:// origin.`,
        impact: 'A network attacker may be able to steal the cookie via a forced plaintext request.',
        evidence: { file: targetOrigin, line: 0, snippet: `Set-Cookie: ${cookie.name}=***; Secure=${cookie.secure}; HttpOnly=${cookie.httpOnly}; SameSite=${cookie.sameSite || 'unset'}`, key: `cookie-secure:${cookie.name}` },
        poc: 'Inspect the cookie attributes in browser DevTools. No active exploitation is required for this low-severity finding.',
        remediation: 'Set the Secure flag on all cookies and redirect HTTP to HTTPS with HSTS.',
        references: ['https://cwe.mitre.org/data/definitions/614.html', 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes'],
        tags: ['cookie', 'session'], source: 'crawler',
      }));
    }
    if (sessionLike && cookie.httpOnly === false) {
      cookieFindings.push(makeFinding({
        type: 'cookie-missing-httponly',
        title: `Session-like cookie '${cookie.name}' is readable by JavaScript`,
        category: 'auth', severity: hasXss ? 'high' : 'medium', confidence: 'high', cwe: 'CWE-1004', cvssKey: 'cookies',
        summary: `Cookie '${cookie.name}' appears to be a session/auth cookie, but it is set without HttpOnly, so any script running on the origin can read it.`,
        impact: hasXss ? 'Combined with the client-side injection finding in this scan, injected script can read this cookie and hijack sessions.' : 'Any XSS or malicious third-party script can steal the cookie via document.cookie.',
        evidence: { file: targetOrigin, line: 0, snippet: `Set-Cookie: ${cookie.name}=***; Secure=${cookie.secure}; HttpOnly=${cookie.httpOnly}; SameSite=${cookie.sameSite || 'unset'}`, key: `cookie-httponly:${cookie.name}` },
        poc: 'Check document.cookie on the target origin in DevTools; if the session cookie is present, it is script-readable.',
        remediation: 'Set HttpOnly on session cookies, along with Secure and an appropriate SameSite value.',
        references: ['https://cwe.mitre.org/data/definitions/1004.html', 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes'],
        tags: ['cookie', 'session'], source: 'crawler',
      }));
    }
  }
  findings.push(...cookieFindings.slice(0, 6));

  // ---------- Security headers ----------
  const headers = crawl.headers || {};
  const missing = [];
  if (!headers['content-security-policy']) missing.push('Content-Security-Policy');
  if (isHttps && !headers['strict-transport-security']) missing.push('Strict-Transport-Security');
  if (!headers['x-content-type-options']) missing.push('X-Content-Type-Options');
  if (!headers['x-frame-options'] && !/frame-ancestors/i.test(headers['content-security-policy'] || '')) missing.push('X-Frame-Options / CSP frame-ancestors');
  if (missing.length && (crawl.headers && Object.keys(crawl.headers).length)) {
    findings.push(makeFinding({
      type: 'missing-security-headers',
      title: `Missing recommended security headers: ${missing.join(', ')}`,
      category: 'config',
      severity: hasXss ? 'low' : 'info',
      confidence: 'high',
      cwe: 'CWE-693',
      cvssKey: 'headers',
      summary: `The main document response does not set: ${missing.join(', ')}. Missing CSP removes a major defence-in-depth layer against the client-side injection risks this harness looks for; the other headers are hardening measures.`,
      impact: hasXss ? 'With a client-side injection finding also present, the missing CSP removes the main browser-level mitigation, making exploitation easier.' : 'Usually informational on its own. Missing CSP can amplify any XSS/script-gadget issue, and missing frame protections can enable clickjacking.',
      evidence: { file: targetOrigin || target, line: 0, snippet: `Missing headers: ${missing.join(', ')}`, key: `headers:${missing.join(',')}` },
      poc: 'Check response headers with DevTools or curl. Header-only findings are normally informational unless chained with a concrete attack.',
      remediation: 'Add a restrictive Content-Security-Policy (nonce/hash-based, no unsafe-inline), frame-ancestors, X-Content-Type-Options: nosniff, HSTS on HTTPS, and X-Frame-Options as legacy fallback.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html', 'https://cwe.mitre.org/data/definitions/693.html'],
      tags: ['headers', 'defence-in-depth'],
      source: 'crawler',
    }));
  }

  // ---------- Vulnerable / EOL dependencies ----------
  const depSeen = new Set();
  for (const script of crawl.scripts || []) {
    const content = script.content || '';
    if (!content) continue;
    for (const rule of DEP_RULES) {
      if (rule.nameHint && !rule.nameHint.test(script.url)) continue;
      const version = rule.detect(script.url, content.slice(0, 4000));
      if (!version) continue;
      const key = `${rule.type}@${version}`;
      if (depSeen.has(key)) continue;
      depSeen.add(key);
      const hit = rule.check(version);
      if (!hit) continue;
      const firstLine = content.split('\n').find((l) => l.trim().length > 0) || '';
      findings.push(makeFinding({
        type: 'vulnerable-dependency',
        title: hit.title,
        category: 'supply-chain',
        severity: hit.severity,
        confidence: hit.confidence,
        cwe: rule.cwe,
        cvssKey: 'supply',
        summary: hit.summary,
        impact: 'Using a known-vulnerable library version expands the attack surface, especially where the vulnerable API is reachable from attacker-controlled input. Confirm reachability before reporting as a vulnerability outright.',
        evidence: { file: script.url, scriptId: script.id, line: 1, snippet: firstLine.trim().slice(0, 240), value: `${rule.name} ${version}`, key: `dep:${key}` },
        poc: `Confirm the loaded version in the browser (${rule.name} ${version}) and identify whether attacker-controlled data reaches the affected APIs. Reference the linked advisories.`,
        remediation: hit.remediation,
        references: rule.refs,
        tags: ['dependency', 'outdated', rule.type],
        source: 'static',
      }));
    }
  }

  return findings;
}

function tryPath(url) {
  try {
    const u = new URL(url);
    return u.pathname + (u.search || '');
  } catch {
    return String(url || '').slice(0, 80);
  }
}
