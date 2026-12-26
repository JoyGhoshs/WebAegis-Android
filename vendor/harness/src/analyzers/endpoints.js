import { makeFinding, sha1 } from '../findings.js';

const STATIC_EXT = /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|eot|otf|mp4|webm|ogg|mp3|wav|flac|pdf|zip|gz|tar|7z|rar|xlsx?|docx?|pptx?)(?:[?#].*)?$/i;

const INTERESTING_RE = /(admin|internal|debug|staging|dev|test|private|backup|actuator|swagger|openapi|graphql|introspect|token|secret|config|\.env|\.git|metrics|health|export|import|upload|download|billing|payment|invoice|order|account|auth|login|password|reset|otp|verify|invite|role|permission|feature|flag|webhook|callback|redirect|proxy|fetch|template|render|execute|shell|sql|search|users?|profile|me\b|session|keys?|logs?|reports?|data)/i;

const STORAGE_RE = /(s3[.-][a-z0-9-]+\.amazonaws\.com|s3\.amazonaws\.com|\.s3\.amazonaws\.com|storage\.googleapis\.com|firebasestorage\.googleapis\.com|firebaseio\.com|firebaseapp\.com|blob\.core\.windows\.net|digitaloceanspaces\.com|r2\.dev|supabase\.co\/storage)/i;

const ABS_URL_RE = /https?:\/\/[^\s"'`<>)\\]+/g;
const WS_URL_RE = /wss?:\/\/[^\s"'`<>)\\]+/g;
const QUOTED_PATH_RE = /['"`](\/(?!\/)[A-Za-z0-9_\-./{}$:%?=&+,;@!~*]{1,180})['"`]/g;

function lineAt(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

function cleanUrl(url) {
  return url.replace(/[),.;:!?\]}'"]+$/g, '');
}

function normalizePath(raw) {
  return raw.replace(/\$\{[^}]*\}/g, '${}').replace(/\$\{[^}]*/g, '${}');
}

function classify(rawUrl, absolute, targetHost) {
  const lower = rawUrl.toLowerCase();
  if (STORAGE_RE.test(lower)) return 'storage';
  if (/^wss?:\/\//i.test(lower)) return 'websocket';
  if (/(^|\/)(graphql|gql)(\/|$|\?)/.test(lower)) return 'graphql';
  if (absolute) {
    let host = '';
    try { host = new URL(rawUrl).host; } catch { host = ''; }
    if (targetHost && host && host !== targetHost) return 'external';
  }
  if (/(^|\/)(api|rest|rpc)(\/|$|\?)/.test(lower) || /^\/v\d+(\/|$)/.test(lower)) return 'api';
  return 'path';
}

function guessMethod(content, index) {
  const before = content.slice(Math.max(0, index - 240), index);
  const after = content.slice(index, index + 260);
  let m = before.match(/\.(get|post|put|patch|delete|head|options)\s*\(\s*$/i);
  if (m) return m[1].toUpperCase();
  m = before.match(/axios\.(get|post|put|patch|delete)\s*\(\s*$/i);
  if (m) return m[1].toUpperCase();
  m = before.match(/method\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]/i);
  if (m) return m[1].toUpperCase();
  m = after.match(/^[^)]{0,200}?method\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]/i);
  if (m) return m[1].toUpperCase();
  return 'GET';
}

function isNoisePath(raw) {
  if (!raw || raw.length < 2) return true;
  if (raw.startsWith('//')) return true;
  if (raw === '/' || raw === '/*') return true;
  if (/\s/.test(raw)) return true;
  if (STATIC_EXT.test(raw)) return true;
  if (/^\/(?:assets?|static|images?|img|fonts?|media|styles?|scripts?|js|css|chunks?|_next|_nuxt|cdn)\//i.test(raw)) return true;
  if (/^\/\d+(?:\.\d+)*$/.test(raw)) return true;
  if (/^\/(?:undefined|null|true|false|NaN)$/.test(raw)) return true;
  if (/^\/(?:[a-z]+-){2,}/i.test(raw) && raw.length > 60) return true;
  return false;
}

export function extractEndpoints(scripts, ctx = {}) {
  const endpoints = [];
  const byKey = new Map();
  let targetHost = ctx.targetHost || '';
  if (!targetHost && ctx.origin) {
    try { targetHost = new URL(ctx.origin).host; } catch { }
  }
  const origin = ctx.origin || '';

  const add = (raw, script, index, forceKind) => {
    if (!raw) return;
    const cleaned = cleanUrl(raw);
    if (!cleaned || cleaned.length > 500) return;
    const isAbsolute = /^https?:\/\//i.test(cleaned) || /^wss?:\/\//i.test(cleaned);
    const isWs = /^wss?:\/\//i.test(cleaned);
    if (!isAbsolute && !cleaned.startsWith('/')) return;

    let resolved = cleaned;
    if (!isAbsolute) {
      const base = origin || targetHost ? `https://${targetHost || 'example.invalid'}` : 'https://example.invalid';
      try { resolved = new URL(cleaned, origin || base).href; } catch { resolved = cleaned; }
    } else {
      try { resolved = new URL(cleaned).href; } catch { return; }
    }

    let kind = forceKind || classify(cleaned, isAbsolute, targetHost);
    if (isWs) kind = 'websocket';
    const method = kind === 'websocket' ? 'WS' : guessMethod(script.content || '', index);
    const normalized = normalizePath(cleaned);
    const parsedPath = (() => { try { return new URL(resolved).pathname; } catch { return normalized; } })();
    const key = `${method}|${kind}|${normalized}`;
    if (byKey.has(key)) {
      const existing = byKey.get(key);
      if (existing.sources.length < 4) existing.sources.push({ scriptId: script.id, file: script.url, line: lineAt(script.content || '', index) });
      return;
    }
    const interesting = INTERESTING_RE.test(cleaned) || INTERESTING_RE.test(parsedPath);
    const tags = [];
    if (interesting) tags.push('interesting');
    if (/\/(?:admin|internal|debug|actuator|swagger|\.env|\.git|backup)/i.test(parsedPath)) tags.push('sensitive');
    if (kind === 'storage') tags.push('cloud-storage');
    if (kind === 'graphql') tags.push('graphql');
    if (/\/v\d+\//.test(parsedPath)) tags.push('versioned-api');
    if (/\{[^}]*\}|\$\{\}|:id\b|\/:\w+/.test(normalized)) tags.push('parameterized');
    if (/\/\d{2,}(?:\/|$)/.test(parsedPath)) tags.push('numeric-id');

    const entry = {
      id: `ep_${sha1(key).slice(0, 10)}`,
      raw: cleaned,
      url: resolved,
      normalized,
      method,
      kind,
      host: (() => { try { return new URL(resolved).host; } catch { return ''; } })(),
      path: parsedPath,
      interesting,
      tags,
      sources: [{ scriptId: script.id, file: script.url, line: lineAt(script.content || '', index) }],
    };
    byKey.set(key, entry);
    endpoints.push(entry);
  };

  for (const script of scripts) {
    const content = script.content || '';
    if (!content) continue;
    let m;

    const absRe = new RegExp(ABS_URL_RE.source, 'g');
    let guard = 0;
    while ((m = absRe.exec(content)) !== null && guard++ < 4000) add(m[0], script, m.index);

    const wsRe = new RegExp(WS_URL_RE.source, 'g');
    guard = 0;
    while ((m = wsRe.exec(content)) !== null && guard++ < 1000) {
      if (/^wss?:\/\//i.test(m[0])) add(m[0], script, m.index, 'websocket');
    }

    const pathRe = new RegExp(QUOTED_PATH_RE.source, 'g');
    guard = 0;
    while ((m = pathRe.exec(content)) !== null && guard++ < 6000) {
      const raw = m[1];
      if (isNoisePath(raw)) continue;
      if (raw.startsWith('/api') || raw.startsWith('/v') || /graphql|gql|\.json|config|rest|rpc|auth|login|token|admin|user|order|invoice|payment|\.env|\.git|internal|debug|swagger|openapi|actuator|export|upload|backup|webhook/i.test(raw) || raw.includes('${')) {
        add(raw, script, m.index);
      }
    }

    if (endpoints.length > 2000) break;
  }

  return endpoints;
}

export function analyzeEndpoints(scripts, ctx = {}) {
  const endpoints = extractEndpoints(scripts, ctx);
  const findings = [];

  const graphql = endpoints.filter((e) => e.kind === 'graphql');
  const graphqlIntrospection = scripts.find((s) => /__schema|__type\s*\(|IntrospectionQuery/i.test(s.content || ''));
  if (graphqlIntrospection) {
    const content = graphqlIntrospection.content || '';
    const idx = content.search(/__schema|__type\s*\(|IntrospectionQuery/i);
    const line = lineAt(content, Math.max(0, idx));
    const lines = content.split('\n');
    findings.push(makeFinding({
      type: 'graphql-introspection',
      title: 'GraphQL introspection query present in client code',
      category: 'api',
      severity: 'low',
      confidence: 'medium',
      cwe: 'CWE-200',
      cvssKey: 'graphql',
      summary: 'The client bundle references GraphQL introspection (__schema / __type). If introspection is enabled for unauthenticated or low-privileged users, the full schema becomes enumerable, exposing hidden mutations and fields.',
      impact: 'Schema disclosure accelerates discovery of sensitive queries/mutations, IDOR-prone object types, and deprecated fields. Impact depends on whether introspection is actually enabled.',
      evidence: {
        file: graphqlIntrospection.url, scriptId: graphqlIntrospection.id, line,
        snippet: lines.slice(Math.max(0, line - 2), line + 2).map((l, i) => `${Math.max(0, line - 2) + i + 1}| ${l.trim().slice(0, 300)}`).join('\n'),
        endpoint: graphql[0]?.url || '',
        key: 'graphql-introspection',
      },
      poc: `Send an introspection query such as { __schema { queryType { name } mutationType { name } types { name } } } to ${graphql[0]?.url || 'the GraphQL endpoint'} using an unauthenticated/low-privileged session. Do not exploit mutations beyond scope.`,
      remediation: 'Disable introspection in production for untrusted users, restrict GraphQL to authenticated contexts, and enforce field-level authorization.',
      references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL'],
      tags: ['graphql', 'introspection', 'api'],
      source: 'static',
    }));
  }

  const sensitiveBuckets = endpoints.filter((e) => e.kind === 'storage' && /(backup|private|internal|staging|dev|secret|export|upload|data|prod|db)/i.test(e.url) && !/\.(png|jpe?g|gif|svg|css|js|woff2?)(\?|$)/i.test(e.url));
  for (const ep of sensitiveBuckets.slice(0, 6)) {
    const src = ep.sources[0] || {};
    const script = scripts.find((s) => s.id === src.scriptId);
    const lines = (script?.content || '').split('\n');
    findings.push(makeFinding({
      type: 'cloud-storage-reference',
      title: `Cloud storage reference to '${shortHost(ep.url)}'`,
      category: 'config',
      severity: 'low',
      confidence: 'low',
      cwe: 'CWE-200',
      cvssKey: 'source-map',
      summary: 'Client-side code references a cloud storage bucket whose name suggests non-public or internal data. Public buckets are a common source of data exposure.',
      impact: 'If the bucket permits anonymous listing/read, an attacker could download sensitive data. The name alone is only a lead; access must be verified.',
      evidence: {
        file: src.file || ep.url, scriptId: src.scriptId, line: src.line || 0,
        snippet: (lines[(src.line || 1) - 1] || '').trim().slice(0, 300),
        endpoint: ep.url, key: `bucket:${ep.host}`,
      },
      poc: `Check whether ${ep.url} allows anonymous listing or object reads (GET bucket root / a known object path). Do not brute-force object names.`,
      remediation: 'Enforce bucket policies that deny public access; use signed URLs scoped to specific objects and short TTLs for client uploads/downloads.',
      references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/09-Testing_for_Cloud_Storage'],
      tags: ['cloud', 'storage', 'bucket'],
      source: 'static',
    }));
  }

  return { endpoints, findings };
}

function shortHost(url) {
  try {
    const u = new URL(url);
    return (u.host + (u.pathname !== '/' ? u.pathname.replace(/\/$/, '') : '')).slice(0, 72);
  } catch {
    return String(url).slice(0, 72);
  }
}
