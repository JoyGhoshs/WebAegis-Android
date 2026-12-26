#!/usr/bin/env node
// Fetch a curated subset of HackTricks markdown pages (web / auth / access control / logic / API)
// into kb/sources/hacktricks. Use --full in scripts/ingest-kb.mjs flow to clone everything instead.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'kb', 'sources', 'hacktricks');
const API = 'https://api.github.com/repos/HackTricks-wiki/hacktricks/git/trees/master?recursive=1';
const RAW = 'https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/';

const WANT = /(authentication|authorization|access-control|idor|bola|bfla|xss|csrf|cors|ssrf|sql-injection|nosql|sqli|xxe|ssti|command-injection|file-inclusion|lfi|rfi|rce|open-redirect|mass-assignment|prototype-pollution|race-condition|business-logic|oauth|oidc|jwt|saml|sso|password-reset|mfa|2fa|otp|jwt|graphql|api|websocket|upload|deserialization|ldap|xpath|injection|login|session|cookie|web-cache|subdomain|bypass|rate-limit|account|admin|debug|actuator|swagger|openapi|firebase|cloud|metadata|postmessage|dom|dangling|clickjacking|waf|hidden|parameter|idor|totp|sso|websocket|crlf|email|reset|2fa|race)/i;
const SKIP = /(images?|\/img\/|\.png|\.jpg|\.jpeg|\.gif|\.svg|\.webp|\.zip|\.pdf|\.exe|\.so|\.dll|translations?)/i;
const MAX_FILES = 130;

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  console.log('Fetching HackTricks tree…');
  const res = await fetch(API, { headers: { 'user-agent': 'webaegis-kb' } });
  if (!res.ok) throw new Error(`GitHub tree request failed: ${res.status}`);
  const tree = await res.json();
  const files = (tree.tree || [])
    .filter((n) => n.type === 'blob' && /\.md$/i.test(n.path))
    .filter((n) => /^src\/(pentesting-web|network-services-pentesting|macos-hardening|linux-hardening)\//.test(n.path) || /^src\/(README|SUMMARY)\.md$/.test(n.path))
    .filter((n) => WANT.test(n.path) && !SKIP.test(n.path));
  // Prefer web/auth/access-control/logic files, then others, cap total.
  const rank = (p) => (/pentesting-web/.test(p) ? 0 : (/authentication|authorization|idor|access|oauth|jwt|session/.test(p) ? 1 : 2));
  files.sort((a, b) => rank(a.path) - rank(b.path) || a.path.localeCompare(b.path));
  const picked = files.slice(0, MAX_FILES);
  console.log(`Selected ${picked.length} HackTricks pages`);
  let ok = 0;
  const conc = 6;
  let idx = 0;
  const worker = async () => {
    while (idx < picked.length) {
      const f = picked[idx++];
      const dest = path.join(OUT, f.path.replace(/^src\//, ''));
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      try {
        const r = await fetch(RAW + f.path.split('/').map(encodeURIComponent).join('/'), { headers: { 'user-agent': 'webaegis-kb' } });
        if (!r.ok) continue;
        const text = await r.text();
        if (text.length > 100) { fs.writeFileSync(dest, text.slice(0, 80000)); ok++; }
      } catch { /* skip */ }
    }
  };
  await Promise.all(Array.from({ length: conc }, () => worker()));
  console.log(`Downloaded ${ok} HackTricks pages into kb/sources/hacktricks`);
}

main().catch((e) => { console.error(e.message); process.exit(1); });
