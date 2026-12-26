import { makeFinding, sha1, maskSecret } from '../findings.js';
import { analyzeGfUrls, GF_HINTS } from '../gf.js';

const PRIORITY_RANK = { high: 3, medium: 2, low: 1, info: 0 };

function lineAt(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

function snippetLine(content, index, radius = 0) {
  const lines = content.split('\n');
  const line = lineAt(content, index);
  const start = Math.max(0, line - 1 - radius);
  const end = Math.min(lines.length, line + radius);
  return lines.slice(start, end).map((l, i) => `${start + i + 1}| ${l.trim().slice(0, 320)}`).join('\n');
}

function makeLead({ kind, title, description, why, suggestedTest, evidence, priority = 'medium', confidence = 'medium', tags = [] }) {
  const id = `lead_${sha1([kind, evidence?.file || evidence?.endpoint || '', evidence?.line || 0, evidence?.key || title].join('|')).slice(0, 10)}`;
  return {
    id, kind, title, description, why, suggestedTest,
    evidence: {
      file: evidence?.file || evidence?.endpoint || '', line: evidence?.line || 0,
      snippet: evidence?.snippet || '', endpoint: evidence?.endpoint || '', key: evidence?.key || '',
    },
    priority, confidence, tags, source: 'static', createdAt: new Date().toISOString(),
  };
}

function pushLead(list, lead, maxPerKind = 8) {
  if (list.some((l) => l.id === lead.id)) return;
  if (list.filter((l) => l.kind === lead.kind).length >= maxPerKind) return;
  list.push(lead);
}

function findLineMatches(content, re, max = 5) {
  const out = [];
  const lines = content.split('\n');
  for (let i = 0; i < lines.length && out.length < max; i++) {
    if (re.test(lines[i])) out.push({ line: i + 1, text: lines[i].trim().slice(0, 300) });
  }
  return out;
}

function templateFromUrl(url) {
  try {
    const u = new URL(url);
    let path = u.pathname;
    let numeric = false;
    let kind = '';
    const m = path.match(/^(.*\/)(\d{1,12})(\/?)$/);
    if (m) { path = `${m[1]}{id}${m[3]}`; numeric = true; kind = 'path-id'; }
    else if (/\{[^}]*\}|\$\{[^}]*\}|:\w+/.test(path)) { path = path.replace(/\$\{[^}]*\}|\{[^}]*\}|:\w+/g, '{id}'); numeric = true; kind = 'template'; }
    let queryId = '';
    for (const [k, v] of u.searchParams) {
      if (/^(?:id|.*_id|userId|accountId|orderId|invoiceId|profileId|customerId|docId|fileId)$/i.test(k)) {
        queryId = k;
        if (/^\d{1,12}$/.test(v)) { numeric = true; kind = kind || 'query-id'; }
      }
    }
    let template = path;
    let params = queryId ? `?${queryId}={id}` : '';
    if (numeric) template = path + params;
    return { path, template, numeric, kind, queryId, routeKey: `${path}${params}` };
  } catch {
    return { path: String(url || ''), template: String(url || ''), numeric: false, kind: '', queryId: '', routeKey: String(url || '') };
  }
}

const HIGH_RISK_KEYS = /^(?:password|passwd|passwordHash|password_hash|secret|apiKey|api_key|apiSecret|api_secret|privateKey|private_key|ssn|socialSecurityNumber|social_security_number|creditCard|creditCardNumber|cardNumber|cvv|cvc|pin|bankAccount|bankAccountNumber|iban|taxId)$/i;
const MODERATE_RISK_KEYS = /^(?:internalNotes|internal_notes|billingEmail|billing_email|salary|ssnLast4|adminNotes|admin_notes|medicalNotes|medical_notes|payoutDetails|payout_details)$/i;

function collectKeys(obj, depth = 0, out = new Set()) {
  if (!obj || typeof obj !== 'object' || depth > 5) return out;
  if (Array.isArray(obj)) {
    for (const item of obj.slice(0, 5)) collectKeys(item, depth + 1, out);
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    out.add(k);
    if (v && typeof v === 'object') collectKeys(v, depth + 1, out);
  }
  return out;
}

function safeJson(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  try { return JSON.parse(text); } catch { return null; }
}

const ROLE_GATE_RE = /\b(?:user\.role|role|currentUser\.role|me\.role|userRole|account\.role|isAdmin|is_admin|hasRole)\s*(?:===?|!==?)\s*['"](?:admin|superadmin|super_admin|root|owner|staff)['"]|\bisAdmin\s*[=:]\s*true\b|\bhasRole\s*\(\s*['"](?:admin|owner|staff)/i;
const FEATURE_GATE_RE = /\b(?:plan|tier|subscription|entitlement|isPremium|isPro|isPaid|isSubscribed|me\.plan|user\.plan)\s*(?:===?|!==?)\s*['"](?:free|basic|pro|premium|enterprise|paid|trial)['"]|\b(?:paywall|upgrade_required|isPremium|featureFlag|enabledFeatures|entitlements)\b/i;
const PRICE_KEYS = new Set(['price', 'amount', 'total', 'subtotal', 'discount', 'coupon', 'couponCode', 'coupon_code', 'credits', 'balance', 'fee', 'tax', 'quantity', 'qty', 'unitPrice', 'unit_price', 'shipping', 'cost', 'rate', 'payout']);
const MASS_KEYS = new Set(['role', 'roles', 'isAdmin', 'is_admin', 'isVerified', 'is_verified', 'verified', 'plan', 'tier', 'subscription', 'credits', 'balance', 'permissions', 'approved', 'status', 'userId', 'user_id', 'accountId', 'account_id', 'ownerId', 'owner_id', 'tenantId', 'tenant_id', 'isPaid', 'is_paid']);
const SENSITIVE_PATH_RE = /(?:^|\/|-|_)(?:admin|internal|debug|actuator|swagger|openapi|backup|export|metrics|console|\.env|\.git|private|staging|dev)(?:\/|-|_|$|\?)/i;
const DESTRUCTIVE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function analyzeWebLogic(crawl, ctx = {}) {
  const findings = [];
  const leads = [];
  const scripts = crawl.scripts || [];
  const pages = crawl.pages || [];
  const endpoints = crawl.endpoints || [];
  const forms = crawl.forms || [];
  const apiSamples = crawl.apiSamples || [];
  const authStatus = crawl.authStatus || { configured: false, ok: false };
  const appMap = {
    technologies: [], roleGuards: [], featureGates: [], loginForms: [], resetFlows: [],
    privilegedRoutes: [], objectEndpoints: [], sensitiveResponses: [], requestPayloads: [],
  };

  // ----- 1. Client-side role gates / feature gates / JWT trust / debug flags (scripts) -----
  const gateKeys = new Set();
  for (const script of scripts) {
    const content = script.content || '';
    if (!content) continue;
    for (const m of findLineMatches(content, ROLE_GATE_RE, 4)) {
      const key = `rolegate:${m.line}`;
      if (gateKeys.has(key)) continue;
      gateKeys.add(key);
      appMap.roleGuards.push({ file: script.url, line: m.line, snippet: m.text });
      pushLead(leads, makeLead({
        kind: 'authz-client-gate',
        title: 'Client-side role/admin gate — verify server-side authorization',
        description: `Client code branches on a privileged role ("admin"/"owner"/"staff") around line ${m.line}. Hiding UI or routes in JavaScript is not an authorization control; the matching server endpoints must enforce the same rule.`,
        why: 'If the server trusts the UI or misses a role check, a low-privileged account can call the admin/export endpoints directly (privilege escalation / BFLA).',
        suggestedTest: 'Request every admin/export/privileged endpoint discovered in this scan with a low-privileged account and without auth. Compare responses; look for missing function-level authorization.',
        evidence: { file: script.url, line: m.line, snippet: snippetLine(content, content.indexOf(m.text) >= 0 ? content.indexOf(m.text) : 0), key },
        priority: 'high', confidence: 'medium', tags: ['access-control', 'client-side-guard'],
      }), 6);
    }
    for (const m of findLineMatches(content, FEATURE_GATE_RE, 4)) {
      const key = `featuregate:${m.line}`;
      if (gateKeys.has(key)) continue;
      gateKeys.add(key);
      appMap.featureGates.push({ file: script.url, line: m.line, snippet: m.text });
      pushLead(leads, makeLead({
        kind: 'feature-gate-bypass',
        title: 'Client-side plan/feature gate — test feature & paywall bypass',
        description: `A premium/plan/feature check is performed in client-side JavaScript (line ${m.line}). If the server does not independently validate the entitlement, a free-tier user can unlock paid features by calling the same APIs or manipulating client state.`,
        why: 'Feature/paywall bypass with real monetary or access impact is a common, impactful bug-bounty finding (business logic + broken function-level authorization).',
        suggestedTest: 'Using the lowest-tier account, call the premium/feature APIs directly (or flip the client flag in DevTools). If the server returns premium data/actions, the gate is bypassable.',
        evidence: { file: script.url, line: m.line, snippet: snippetLine(content, content.indexOf(m.text) >= 0 ? content.indexOf(m.text) : 0), key },
        priority: 'high', confidence: 'medium', tags: ['logic', 'feature-bypass', 'paywall'],
      }), 5);
    }
    // Client-side JWT decoding/trust
    const jwtRe = /jwt-decode|jwtDecode|parseJwt|decodeJwt|JSON\.parse\(\s*atob\(|atob\([^)]{0,60}\.split\(['"]\.['"]/;
    const jwtMatches = findLineMatches(content, jwtRe, 2);
    for (const m of jwtMatches) {
      pushLead(leads, makeLead({
        kind: 'client-jwt-trust',
        title: 'Client decodes/trusts JWT claims — verify server-side verification',
        description: `Client-side code decodes JWT claims directly (line ${m.line}). Claims read on the client (role, plan, id) must never be trusted by the server without signature and claim validation.`,
        why: 'If the backend trusts unsigned claims, alg confusion, missing signature checks or stale role claims could enable privilege escalation.',
        suggestedTest: 'Decode the token, modify role/plan claims, re-encode without a valid signature (or with alg=none) and replay to authenticated APIs. Also check token expiry handling server-side.',
        evidence: { file: script.url, line: m.line, snippet: snippetLine(content, m.line - 1), key: `jwtclient:${script.id}:${m.line}` },
        priority: 'medium', confidence: 'low', tags: ['auth', 'jwt'],
      }), 3);
    }
    // Debug flags
    for (const m of findLineMatches(content, /window\.__DEBUG__|\bdevMode\b|\bDEBUG\s*[:=]\s*true\b|[?&]debug=1|\bX-Debug\b/i, 2)) {
      pushLead(leads, makeLead({
        kind: 'debug-surface',
        title: 'Debug flag or developer surface referenced in client code',
        description: `Client code references a debug/dev flag (line ${m.line}). Test whether debug query params, headers or feature flags unlock verbose errors, impersonation or hidden endpoints.`,
        why: 'Debug surfaces sometimes bypass authentication or leak internals (stack traces, config, admin actions).',
        suggestedTest: 'Try the referenced debug parameter/header on key endpoints and compare responses; check for impersonation, role overrides or internal data exposure.',
        evidence: { file: script.url, line: m.line, snippet: snippetLine(content, m.line - 1), key: `debug:${script.id}:${m.line}` },
        priority: 'low', confidence: 'low', tags: ['debug'],
      }), 2);
    }
    // Request payload tampering (price/plan/role fields in outgoing JSON bodies)
    const payloadRe = /(?:body:\s*JSON\.stringify\(\s*|\.send\(\s*JSON\.stringify\(\s*|axios\.(?:post|put|patch)\([^,)]{0,160},\s*)(\{[\s\S]{0,500}?\})/g;
    let pm;
    let pg = 0;
    while ((pm = payloadRe.exec(content)) !== null && pg++ < 40) {
      const objText = pm[1];
      const keys = [...objText.matchAll(/([A-Za-z_$][\w$]*)\s*:/g)].map((x) => x[1]);
      const win = content.slice(Math.max(0, pm.index - 480), Math.min(content.length, pm.index + pm[0].length + 160));
      const urlHint = (win.match(/['"`](\/[A-Za-z0-9_\-./{}$]*)/) || [])[1] || '';
      const moneyCtx = /upgrade|checkout|pay(?:ment)?|order|cart|billing|purchase|subscribe|refund|transfer|withdraw|wallet|credit|invoice|booking|reservation/i.test(win);
      const line = lineAt(content, pm.index);
      const priceFields = keys.filter((k) => PRICE_KEYS.has(k));
      const massFields = keys.filter((k) => MASS_KEYS.has(k));
      appMap.requestPayloads.push({ file: script.url, line, urlHint, fields: keys.slice(0, 20) });
      if (priceFields.length && (moneyCtx || urlHint)) {
        pushLead(leads, makeLead({
          kind: 'price-tampering',
          title: `Client-supplied payment/business fields in request (${priceFields.join(', ')})`,
          description: `A request body built in client JavaScript sends client-controlled fields: ${priceFields.join(', ')}${urlHint ? ` to ${urlHint}` : ''}. If the server accepts price/amount/discount/plan values without recomputing them from trusted state, an attacker can underpay or unlock features.`,
          why: 'Price/quantity/discount tampering directly enables financial loss or paid-feature bypass — high-impact business logic findings.',
          suggestedTest: 'Intercept the request and change the client-controlled fields (price=0, quantity negative, coupon stacking, plan=enterprise) using your own account. Confirm whether the server honours the modified values.',
          evidence: { file: script.url, line, snippet: snippetLine(content, pm.index), endpoint: urlHint, key: `price:${script.id}:${line}:${priceFields.join(',')}` },
          priority: 'high', confidence: 'medium', tags: ['logic', 'price-tampering', 'mass-assignment'],
        }), 5);
      }
      if (massFields.length && urlHint) {
        pushLead(leads, makeLead({
          kind: 'mass-assignment',
          title: `Sensitive fields accepted from client payload (${massFields.join(', ')})`,
          description: `Client-side request sends sensitive state fields: ${massFields.join(', ')} to ${urlHint}. Test whether the server binds them without an allowlist (mass assignment / parameter tampering).`,
          why: 'Mass assignment of role/plan/verified/balance fields can yield privilege escalation, feature bypass or credit manipulation.',
          suggestedTest: 'Replay the request with extra privileged fields (role=admin, plan=enterprise, isVerified=true, credits=999999) and inspect whether they persist.',
          evidence: { file: script.url, line, snippet: snippetLine(content, pm.index), endpoint: urlHint, key: `mass:${script.id}:${line}:${massFields.join(',')}` },
          priority: 'high', confidence: 'medium', tags: ['logic', 'mass-assignment'],
        }), 5);
      }
    }
    // Hardcoded credentials in client code
    let credMatch = content.match(/(?:username|user|email|login)\s*[:=]\s*['"]([^'"\s]{2,60})['"][\s\S]{0,120}?(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"\s]{4,80})['"]/i);
    if (!credMatch) credMatch = content.match(/(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"\s]{4,80})['"][\s\S]{0,120}?(?:username|user|email|login)\s*[:=]\s*['"]([^'"\s]{2,60})['"]/i);
    if (credMatch) {
      const isForward = /username|user|email|login/i.test(credMatch[0].slice(0, 12));
      const user = isForward ? credMatch[1] : credMatch[2];
      const pass = isForward ? credMatch[2] : credMatch[1];
      if (pass && !/^(?:password|changeme|your[_-]|<.*>|\*+|x+)$/i.test(pass) && user.length <= 60) {
        const key = `hardcreds:${sha1(user + ':' + pass).slice(0, 12)}`;
        if (!gateKeys.has(key)) {
          gateKeys.add(key);
          const idx = content.indexOf(credMatch[0]);
          const line = lineAt(content, Math.max(0, idx));
          findings.push(makeFinding({
            type: 'hardcoded-credentials', title: 'Hardcoded credentials found in client-side code', category: 'auth',
            severity: 'high', confidence: 'medium', cwe: 'CWE-798', cvssKey: 'secrets',
            summary: `A username/identifier and password pair is embedded in client-side JavaScript (user '${user}'). Anyone can read the bundle and attempt these credentials against the login endpoint or related system.`,
            impact: 'If the credentials are valid on any environment, an attacker can authenticate (possibly with elevated privileges) without authorization. Validation is required before reporting severity.',
            validation: { state: 'observed', method: 'code-observation', note: 'Credential pair observed directly in delivered client code; live validity is not tested.' },
            evidence: { file: script.url, line, snippet: `${line}| const credentials = { username: '${user}', password: '${maskSecret(pass)}' }  // value masked`, value: `${user}:${pass}`, key },
            poc: 'Attempt authentication only with these credentials against the in-scope login endpoint using a controlled session. Do not attempt reuse on other services.',
            remediation: 'Remove credentials from client artifacts, rotate the password immediately, and audit where the account has access.',
            references: ['https://cwe.mitre.org/data/definitions/798.html'],
            tags: ['auth', 'hardcoded-credentials', 'needs-verification'], source: 'static',
          }));
        }
      }
    }
  }

  // ----- 2. Forms: login / reset / hidden sensitive fields -----
  for (const form of forms) {
    const actionPath = (() => { try { return new URL(form.action).pathname + new URL(form.action).search; } catch { return String(form.action || ''); } })();
    const inputNames = (form.inputs || []).map((i) => i.name).filter(Boolean);
    if (form.hasPassword) {
      appMap.loginForms.push({ action: form.action, method: form.method, fields: inputNames, pageUrl: form.pageUrl });
      pushLead(leads, makeLead({
        kind: 'login-form',
        title: `Authentication form discovered at ${actionPath || form.pageUrl}`,
        description: `A form on ${form.pageUrl || 'the target'} submits to ${form.action || '(current page)'} via ${form.method} with field(s): ${inputNames.join(', ') || '(unnamed)'}.`,
        why: 'Login endpoints are the primary target for auth bypass, default credentials, user enumeration, rate-limit gaps and injection. Authenticated crawling lets the harness map the protected surface behind this form.',
        suggestedTest: 'Test default/weak credentials, username enumeration (different error messages/timings), rate limiting/lockout, SQL/NoSQL injection in username, and whether the session token is rotated after login.',
        evidence: { file: form.pageUrl || form.action, endpoint: form.action, line: 0, snippet: `${form.method} ${form.action}\nfields: ${inputNames.join(', ')}`, key: `loginform:${form.action}` },
        priority: 'medium', confidence: 'high', tags: ['auth', 'login-form'],
      }), 4);
    }
    if (/(reset|forgot|recover|password|otp|verify|2fa|mfa)/i.test(actionPath + ' ' + form.pageUrl)) {
      if (!form.hasPassword) {
        appMap.resetFlows.push({ action: form.action, method: form.method, fields: inputNames });
        pushLead(leads, makeLead({
          kind: 'account-recovery-flow',
          title: `Account recovery / verification flow at ${actionPath || form.action}`,
          description: `A recovery/verification form was found (${form.action || form.pageUrl}) with fields: ${inputNames.join(', ') || '(none)'}.`,
          why: 'Password reset and OTP flows commonly suffer from host-header poisoning, token leakage via Referer, token reuse/entropy issues, user enumeration and missing rate limits.',
          suggestedTest: 'Request a reset for your own account; inspect token length/entropy, whether it can be reused, whether the Host header changes the reset link, and whether responses enumerate users.',
          evidence: { file: form.pageUrl || form.action, endpoint: form.action, line: 0, snippet: `${form.method} ${form.action}\nfields: ${inputNames.join(', ')}`, key: `resetform:${form.action}` },
          priority: 'medium', confidence: 'medium', tags: ['auth', 'password-reset'],
        }), 3);
      }
    }
    const hiddenSensitive = (form.inputs || []).filter((i) => i.hidden && /^(?:role|admin|isAdmin|is_admin|price|amount|total|discount|plan|tier|userId|user_id|accountId|account_id|ownerId|owner_id|approved|credits|balance)$/i.test(i.name || ''));
    if (hiddenSensitive.length) {
      pushLead(leads, makeLead({
        kind: 'hidden-field-tampering',
        title: `Sensitive hidden form fields: ${hiddenSensitive.map((i) => i.name).join(', ')}`,
        description: `A form at ${form.pageUrl || form.action} carries hidden fields typically used for authorization or pricing (${hiddenSensitive.map((i) => i.name).join(', ')}).`,
        why: 'Hidden fields are fully client-controlled; if the server trusts them, an attacker can tamper privileges/prices.',
        suggestedTest: 'Submit the form with modified values (role=admin, price=0, ownerId=otherUser) and verify server-side effects with your own account.',
        evidence: { file: form.pageUrl || form.action, line: 0, snippet: `hidden inputs: ${hiddenSensitive.map((i) => i.name).join(', ')}`, key: `hidden:${form.action}:${hiddenSensitive.map((i) => i.name).join(',')}` },
        priority: 'high', confidence: 'medium', tags: ['logic', 'parameter-tampering'],
      }), 4);
    }
  }

  // ----- 3. Pages HTML: sensitive API path mentions + reset/oauth references -----
  for (const page of pages) {
    const html = page.html || '';
    if (!html) continue;
    const apiMentions = new Set();
    const re = /["'`](\/(?:api|internal|admin|debug|graphql|rest)[A-Za-z0-9_\-./{}:]*)/g;
    let m;
    let guard = 0;
    while ((m = re.exec(html)) !== null && guard++ < 80) {
      const path = m[1];
      if (path !== '/api' && SENSITIVE_PATH_RE.test(path)) apiMentions.add(path);
    }
    for (const path of [...apiMentions].slice(0, 8)) {
      let resolved = path;
      try { resolved = new URL(path, page.finalUrl || page.url).href; } catch { /* keep */ }
      pushLead(leads, makeLead({
        kind: 'privileged-route',
        title: `Sensitive API route referenced in page source: ${path}`,
        description: `The HTML source of ${page.url} references the sensitive route ${path} (admin/internal/export/debug style).`,
        why: 'Privileged routes exposed to the client should be verified for missing authentication or role checks; clients often leak admin/export capabilities.',
        suggestedTest: 'Request the route without authentication and with a low-privileged account. Check status codes, response data and whether authorization differs from the UI.',
        evidence: { file: page.finalUrl || page.url, endpoint: resolved, line: 0, snippet: `page source references: ${path}`, key: `privroute:${path}` },
        priority: 'high', confidence: 'medium', tags: ['access-control', 'privileged-route'],
      }), 8);
    }
    if (/response_type=token|redirect_uri=|client_id=/i.test(html) && /oauth|oidc|authorize|login/i.test(html)) {
      pushLead(leads, makeLead({
        kind: 'oauth-flow',
        title: 'OAuth/OIDC parameters referenced in client code',
        description: 'OAuth parameters (client_id / redirect_uri / response_type) appear in page or script content. Test redirect URI validation, state/PKCE usage and token handling.',
        why: 'OAuth misconfiguration can lead to account takeover via redirect URI bypass, missing state (CSRF/account linking), or implicit-flow token leakage.',
        suggestedTest: 'Inspect the authorization request: try redirect_uri manipulation (prefix/suffix/subdomain/path traversal), missing or reusable state, and whether tokens leak via fragment/Referer.',
        evidence: { file: page.finalUrl || page.url, line: 0, snippet: 'oauth parameters present', key: `oauth:${page.url}` },
        priority: 'medium', confidence: 'low', tags: ['auth', 'oauth'],
      }), 2);
    }
  }

  // ----- 4. Privileged & parameterized endpoints -----
  const seenEndpointKeys = new Set();
  for (const ep of endpoints) {
    const pathWithQuery = (() => { try { const u = new URL(ep.url); return u.pathname + (u.search || ''); } catch { return ep.path || ep.raw || ''; } })();
    const method = String(ep.method || 'GET').toUpperCase();
    const src = ep.sources?.[0] || {};
    if (['websocket', 'storage', 'external'].includes(ep.kind)) continue;
    if (SENSITIVE_PATH_RE.test(pathWithQuery) && !/\.(?:js|css|map|png|jpe?g|svg|ico|woff2?)(?:$|\?)/i.test(pathWithQuery)) {
      const key = `priv:${method}:${pathWithQuery}`;
      if (!seenEndpointKeys.has(key) && !leads.some((l) => l.kind === 'privileged-route' && l.evidence.key === `privroute:${pathWithQuery}`)) {
        seenEndpointKeys.add(key);
        appMap.privilegedRoutes.push({ method, url: ep.url, path: pathWithQuery });
        pushLead(leads, makeLead({
          kind: 'privileged-route',
          title: `Privileged route in client code: ${method} ${pathWithQuery}`,
          description: `The bundle references a sensitive route ${method} ${pathWithQuery}${src.file ? ` (${src.file}:${src.line || 0})` : ''}.`,
          why: 'Admin/export/internal routes referenced by front-end code should be tested for broken function-level authorization (unauthenticated and low-privileged access).',
          suggestedTest: 'Call the endpoint with no auth, a normal user, and (if available) an admin user. Look for missing role checks, excessive data and state changes.',
          evidence: { file: src.file || ep.url, line: src.line || 0, endpoint: ep.url, snippet: `endpoint: ${method} ${ep.raw || pathWithQuery}`, key: `priv:${method}:${pathWithQuery}` },
          priority: 'high', confidence: 'medium', tags: ['access-control', 'privileged-route'],
        }), 8);
      }
    }
    // Object-id endpoints
    const t = templateFromUrl(ep.url);
    const looksObject = t.numeric || ep.tags?.includes('parameterized') || ep.tags?.includes('numeric-id');
    if (looksObject && !t.numeric) {
      // template like /users/{id} not detected by numeric regex: normalize visible placeholders
      if (/\{[^}]*\}|\$\{\}|:\w+/.test(t.path)) { t.template = t.path.replace(/\$\{[^}]*\}|\{[^}]*\}|:\w+/g, '{id}'); t.numeric = true; }
    }
    if (t.numeric && ep.kind !== 'graphql') {
      const key = `idor:${method}:${t.template}`;
      if (!seenEndpointKeys.has(key)) {
        seenEndpointKeys.add(key);
        appMap.objectEndpoints.push({ method, url: ep.url, template: t.template, source: 'endpoint' });
        pushLead(leads, makeLead({
          kind: 'idor-candidate',
          title: `Object endpoint candidate: ${method} ${t.template}`,
          description: `Endpoint ${method} ${t.template} takes an object identifier${src.file ? ` (referenced at ${src.file}:${src.line || 0})` : ''}. Test whether the server verifies that the authenticated user owns the requested object.`,
          why: 'Sequential/numeric or template object IDs are the classic IDOR/BOLA surface; if ownership is not checked, one account can read or modify another account\'s data.',
          suggestedTest: 'With two accounts you control, request the same endpoint using the other account\'s identifier (and adjacent IDs). If authenticated crawl with read-only probes is enabled and a numeric object GET is observed, the harness tests one neighbouring id automatically.',
          evidence: { file: src.file || ep.url, line: src.line || 0, endpoint: ep.url, snippet: `${method} ${ep.raw || t.path}`, key },
          priority: 'high', confidence: 'medium', tags: ['access-control', 'idor', 'bola'],
        }), 8);
      }
    }
  }

  // Object endpoints + sensitive data exposure from observed API responses
  const exposureTemplates = new Set();
  for (const sample of apiSamples) {
    if (!sample.sameOrigin) continue;
    const u = (() => { try { return new URL(sample.url); } catch { return null; } })();
    if (!u) continue;
    const t = templateFromUrl(sample.url);
    const isJson = /json/i.test(sample.contentType || '') || /^[\s]*[{[]/.test(sample.responsePreview || '');
    const obj = safeJson(sample.responsePreview);
    const method = String(sample.method || 'GET').toUpperCase();

    if (method === 'GET' && isJson && obj && t.numeric && t.template) {
      const key = `idor:${method}:${t.template}`;
      if (!seenEndpointKeys.has(key)) {
        seenEndpointKeys.add(key);
        appMap.objectEndpoints.push({ method, url: sample.url, template: t.template, source: 'api-sample' });
        pushLead(leads, makeLead({
          kind: 'idor-candidate',
          title: `Observed authenticated object request: ${method} ${t.template}`,
          description: `The authenticated crawl observed ${method} ${t.template} returning JSON (HTTP ${sample.status}). The object identifier is supplied by the client and may not be ownership-checked.`,
          why: 'This endpoint is already being called with a real object id in your session. Replaying it with another id is the fastest way to prove IDOR/BOLA.',
          suggestedTest: 'Change the identifier in this request to a neighbouring/other account id. With credentials + read-only probes enabled, the harness performs one safe neighbouring-id GET automatically; otherwise verify manually with two accounts.',
          evidence: { file: sample.url, endpoint: sample.url, line: 0, snippet: `${sample.method} ${t.path} -> HTTP ${sample.status} (${sample.contentType})`, key },
          priority: 'high', confidence: 'medium', tags: ['access-control', 'idor', 'bola', 'observed'],
        }), 8);
      }
    }

    if (isJson && obj && typeof obj === 'object') {
      const keys = [...collectKeys(obj)];
      const high = keys.filter((k) => HIGH_RISK_KEYS.test(k));
      const moderate = keys.filter((k) => MODERATE_RISK_KEYS.test(k));
      const flagged = high.length ? high : moderate;
      if (flagged.length) {
        const exposureKey = `exposure:${t.path}`;
        if (!exposureTemplates.has(exposureKey)) {
          exposureTemplates.add(exposureKey);
          const severity = high.length ? 'high' : 'medium';
          appMap.sensitiveResponses.push({ url: sample.url, fields: flagged, severity });
          findings.push(makeFinding({
            type: 'excessive-data-exposure',
            title: `API response exposes sensitive fields (${flagged.slice(0, 4).join(', ')}) from ${t.path}`,
            category: 'api', severity, confidence: 'high', cwe: 'CWE-200',
            cvss: high.length
              ? { score: 7.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' }
              : { score: 5.3, vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N' },
            summary: `An API response observed during the authenticated crawl (${sample.method} ${t.path}, HTTP ${sample.status}) includes sensitive field names that the UI does not need: ${flagged.join(', ')}. Excessive data exposure lets any client of the endpoint read more than intended, including internal notes or billing attributes.`,
            impact: 'Downstream consumers, logged-in low-privileged users or anyone with a leaked/shared response can read sensitive business or personal fields. Combined with broken object-level authorization this amplifies data exposure.',
            evidence: {
              file: sample.url, endpoint: sample.url, line: 0,
              snippet: `Observed response (${sample.contentType || 'json'}, HTTP ${sample.status}) contains sensitive fields:\n  ${flagged.join(', ')}\nField names only — values are withheld from the report.`, key: exposureKey,
            },
            poc: 'Inspect the response of this endpoint in your authenticated session and in DevTools. Confirm whether the fields are needed by the UI and whether lower-privileged roles or other object ids receive them too.',
            remediation: 'Return only fields the client needs (response DTOs / field allowlists), strip internal notes and billing attributes from user-facing responses, and apply per-field authorization.',
            references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/03-Testing_for_Excessive_Data_Exposure', 'https://cwe.mitre.org/data/definitions/200.html'],
            tags: ['api', 'excessive-data', 'browser-observed', 'privacy'], source: 'crawler',
          }));
        }
      }
    }
  }

  // ----- 4b. Registration, file upload, API documentation & traffic-flow leads -----
  const REG_RE = /\/(?:register|registration|signup|sign-up|sign_up|join|create[-_]?account|new[-_]?account|register\.jsp|register\.php|register\.do|register\.aspx|signup\.html|register\.html)(?:[/?#.]|$)/i;
  const regTargets = new Map();
  for (const f of forms) {
    const blob = `${f.action || ''} ${f.pageUrl || ''}`;
    const isReg = REG_RE.test(blob) || (f.pageUrl || '').match(REG_RE);
    if (isReg) {
      const url = f.action || f.pageUrl || '';
      if (url) regTargets.set(url, { action: f.action || '', method: f.method || 'POST', fields: (f.inputs || []).map((i) => i.name).filter(Boolean), pageUrl: f.pageUrl || '' });
    }
  }
  for (const u of [...(pages || []).map((p) => p.url), ...(pages || []).flatMap((p) => [...String(p.html || '').matchAll(/href\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]))].slice(0, 800)) {
    try {
      const abs = new URL(u, (pages[0] && (pages[0].finalUrl || pages[0].url)) || 'http://localhost').href;
      if (REG_RE.test(new URL(abs).pathname + new URL(abs).search)) regTargets.set(abs, { action: abs, method: 'GET', fields: [], pageUrl: '' });
    } catch { /* skip */ }
  }
  for (const ep of endpoints) {
    if (REG_RE.test(ep.url || '') || REG_RE.test(ep.raw || '')) regTargets.set(ep.url, { action: ep.url, method: String(ep.method || 'POST').toUpperCase(), fields: [], pageUrl: '' });
  }
  for (const s of scripts.slice(0, 60)) {
    for (const m of String(s.content || '').matchAll(/["'`](\/(?:api\/[A-Za-z0-9_\-/]*)?(?:register|signup|sign-up|sign_up|join|create-account|create_account|new-account)[A-Za-z0-9_\-/]*)["'`]/gi)) {
      try { const abs = new URL(m[1], (pages[0] && (pages[0].finalUrl || pages[0].url)) || 'http://localhost').href; regTargets.set(abs, { action: abs, method: 'POST', fields: [], pageUrl: s.url || '' }); } catch { /* skip */ }
    }
  }
  appMap.registrationFlows = [];
  for (const [url, reg] of [...regTargets.entries()].slice(0, 4)) {
    const pathOnly = (() => { try { return new URL(url).pathname + new URL(url).search; } catch { return url; } })();
    appMap.registrationFlows.push({ ...reg, url });
    pushLead(leads, makeLead({
      kind: 'registration-flow',
      title: `Registration / account creation flow at ${pathOnly || url}`,
      description: `A signup/registration surface was found (${url})${reg.fields.length ? ` with fields: ${reg.fields.join(', ')}` : ''}. No authenticated session is active${authStatus.ok ? ' (credentials are available)' : ''}.`,
      why: 'When no credentials exist, registration is how the assessment reaches the authenticated surface. Registration endpoints also accept attacker-controlled fields (role/plan/verified/isAdmin/invite codes) and often have email-verification bypass, user enumeration, weak OTP/invite tokens and account-takeover flaws.',
      suggestedTest: 'Create one or two test accounts through this flow (unique disposable email via temp_mail if verification is required). Capture every signup and verification request in the traffic flow; inspect for mass assignment (role=admin, plan=enterprise, isVerified=true), invite/OTP weaknesses, email verification bypass, enumeration. Then log in and test the authenticated surface (IDOR/BOLA, BFLA, business logic, XSS) with the created accounts.',
      evidence: { file: reg.pageUrl || url, endpoint: url, line: 0, snippet: `${reg.method} ${url}${reg.fields.length ? `\nfields: ${reg.fields.join(', ')}` : ''}`, key: `register:${url}` },
      priority: authStatus.ok ? 'medium' : 'high', confidence: 'high', tags: ['auth', 'registration', 'account-creation'],
    }), 10);
  }
  const uploadForms = forms.filter((f) => (f.inputs || []).some((i) => String(i.type || '').toLowerCase() === 'file'));
  appMap.fileUploadForms = uploadForms.map((f) => ({ action: f.action, method: f.method, pageUrl: f.pageUrl, fields: (f.inputs || []).map((i) => i.name) }));
  for (const f of uploadForms.slice(0, 3)) {
    const action = f.action || f.pageUrl || '';
    pushLead(leads, makeLead({
      kind: 'file-upload',
      title: `File upload surface at ${action}`,
      description: `A form accepts file uploads (${f.method || 'POST'} ${f.action || f.pageUrl}). Test server-side validation and storage handling.`,
      why: 'Unrestricted uploads can lead to stored XSS, path traversal, overwrite of application files, content-type bypass and remote code execution depending on storage/serving.',
      suggestedTest: 'Upload a harmless test file (e.g. text file with unique marker); inspect response/URL and network traffic; test extension/content-type bypass, SVG/HTML stored XSS, filename path traversal and where the file is served from. Do not upload webshells to production.',
      evidence: { file: f.pageUrl || action, endpoint: action, line: 0, snippet: `file input fields: ${(f.inputs || []).filter((i) => String(i.type || '').toLowerCase() === 'file').map((i) => i.name).join(', ')}`, key: `upload:${action}` },
      priority: 'high', confidence: 'medium', tags: ['logic', 'file-upload'],
    }), 6);
  }
  const docSet = new Set();
  for (const p of [...(pages || []).map((x) => x.finalUrl || x.url), ...(endpoints || []).map((e) => e.url), ...(pages || []).flatMap((p) => [...String(p.html || '').matchAll(/(?:href|src|url)\s*[=:]\s*["']([^"']*(?:swagger|openapi|api-docs|redoc)[^"']*)["']/gi)].map((m) => m[1]))]) {
    try {
      const abs = new URL(p, (pages[0] && (pages[0].finalUrl || pages[0].url)) || 'http://localhost').href;
      if (/swagger|openapi|api-docs|redoc/i.test(abs)) docSet.add(abs);
    } catch { /* skip */ }
  }
  for (const docUrl of [...docSet].slice(0, 4)) {
    const pathOnly = (() => { try { return new URL(docUrl).pathname; } catch { return docUrl; } })();
    pushLead(leads, makeLead({
      kind: 'api-docs',
      title: `API documentation exposed: ${pathOnly}`,
      description: `API documentation/spec endpoint was referenced or discovered: ${docUrl}. It exposes endpoint paths, parameters, request models and authentication requirements.`,
      why: 'Exposed API specs map the entire attack surface and often reveal privileged/admin operations, hidden parameters, mass-assignment fields and unauthenticated endpoints.',
      suggestedTest: 'Fetch the full OpenAPI/Swagger spec (properties.json/swagger.json). Enumerate every path and model; test each endpoint unauthenticated and with a low-privileged account for authorization gaps, mass assignment, injection, excessive data exposure and business-logic abuse. Check sample credentials documented in the spec.',
      evidence: { file: docUrl, endpoint: docUrl, line: 0, snippet: `API documentation discovered at ${docUrl}`, key: `apidocs:${docUrl}` },
      priority: 'high', confidence: 'high', tags: ['api', 'api-docs', 'attack-surface'],
    }), 7);
  }

  const gfUrls = [...new Set([
    ...(endpoints || []).map((e) => e.url),
    ...(forms || []).map((f) => f.action),
    ...(apiSamples || []).map((s) => s.url),
    ...(pages || []).map((p) => p.finalUrl || p.url),
    ...(pages || []).flatMap((p) => [...String(p.html || '').matchAll(/href\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1])),
  ].map((u) => { try { return new URL(u, (pages[0] && (pages[0].finalUrl || pages[0].url)) || 'http://localhost').href; } catch { return String(u || ''); } }).filter((u) => /^https?:\/\//i.test(u)))];
  const gf = analyzeGfUrls(gfUrls);
  appMap.gfMatches = Object.fromEntries(Object.entries(gf.categories).map(([cat, info]) => [cat, { count: info.count, samples: info.samples.slice(0, 5) }]));
  for (const ep of endpoints || []) {
    const cats = gf.byUrl[ep.url];
    if (cats?.length) ep.gfCategories = [...new Set(cats)];
  }
  const GF_HIGH = new Set(['sqli', 'xss', 'ssrf', 'lfi', 'rce', 'ssti', 'redirect', 'idor', 'debug_logic', 'img-traversal']);
  for (const [cat, info] of Object.entries(gf.categories)) {
    pushLead(leads, makeLead({
      kind: `gf-${cat}`,
      title: `GF-pattern attack surface (${cat}): ${info.count} matching URL/parameter candidate(s)`,
      description: `GF-Patterns rules for '${cat}' matched ${info.count} captured URL(s) from endpoints, forms, pages or API traffic. Examples: ${info.samples.slice(0, 3).join(' | ')}`,
      why: GF_HINTS[cat] || 'Pattern-matched URLs/parameters are higher-probability inputs for this vulnerability class and should be prioritized for live manipulation tests.',
      suggestedTest: GF_HINTS[cat] || 'Test the matched inputs for this vulnerability class and submit verified findings with exact endpoint/path evidence.',
      evidence: { file: info.samples[0], endpoint: info.samples[0], line: 0, snippet: `GF category=${cat}; matches=${info.samples.slice(0, 5).join(', ')}`, key: `gf:${cat}` },
      priority: GF_HIGH.has(cat) ? 'high' : 'medium', confidence: 'medium', tags: ['gf', cat],
    }), 2);
  }

  // ----- 5. Auth/session status summary & technologies -----
  const headers = crawl.headers || {};
  if (headers.server) appMap.technologies.push({ name: `Server: ${String(headers.server).slice(0, 60)}`, source: 'header' });
  if (headers['x-powered-by']) appMap.technologies.push({ name: `X-Powered-By: ${String(headers['x-powered-by']).slice(0, 60)}`, source: 'header' });
  for (const script of scripts.slice(0, 60)) {
    const head = (script.content || '').slice(0, 600);
    const lib = head.match(/(jQuery v?[\d.]+|React|AngularJS? v?[\d.]*|Vue\.js v?[\d.]*|Bootstrap v?[\d.]+|Handlebars v?[\d.]+|Next\.js|Nuxt|webpack)/i);
    if (lib && !appMap.technologies.some((t) => t.name.toLowerCase().includes(lib[1].split(' ')[0].toLowerCase()))) {
      appMap.technologies.push({ name: lib[1].slice(0, 40), source: script.url });
    }
  }
  appMap.auth = {
    configured: Boolean(authStatus.configured), authenticated: Boolean(authStatus.ok), mode: authStatus.mode || 'none',
    loginUrl: authStatus.loginUrl || '', note: authStatus.note || '',
  };
  appMap.counts = {
    forms: forms.length, loginForms: appMap.loginForms.length, apiSamples: apiSamples.length,
    leads: leads.length, privilegedRoutes: appMap.privilegedRoutes.length, objectEndpoints: appMap.objectEndpoints.length,
    roleGuards: appMap.roleGuards.length, featureGates: appMap.featureGates.length,
    registrationFlows: appMap.registrationFlows.length, fileUploads: appMap.fileUploadForms.length,
  };

  // Finalize leads: dedupe, sort by priority, cap
  const deduped = [];
  for (const l of leads) if (!deduped.some((x) => x.id === l.id)) deduped.push(l);
  deduped.sort((a, b) => (PRIORITY_RANK[b.priority] || 0) - (PRIORITY_RANK[a.priority] || 0));
  const finalLeads = deduped.slice(0, 18);
  appMap.counts.leads = finalLeads.length;

  return { findings, leads: finalLeads, appMap };
}
