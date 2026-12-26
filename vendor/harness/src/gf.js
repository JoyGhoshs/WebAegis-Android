import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const GF_DIR = path.resolve(__dirname, '..', 'patterns', 'gf');

export const GF_HINTS = {
  sqli: 'Test the matched URL parameters for SQL injection: single/double quote error or timing probes, boolean logic pairs, DB-specific payload variants; use http_request/shell, compare baseline vs payload status/length/time; escalate only with benign proof and avoid dumping data.',
  xss: 'Test matched inputs for reflected/stored/DOM XSS using harmless markers or document.title/DOM changes in the browser; submit verified:true with exact URL/path when reflection or execution is proven.',
  ssrf: 'Test URL/host/redirect-style parameters for SSRF using controlled in-scope/benign targets, DNS/callback canaries only where authorized; check response differences and internal metadata access.',
  lfi: 'Test file/path parameters for local file inclusion/path traversal with harmless traversal probes and compare baseline responses; avoid reading sensitive host files; cite proof only.',
  rce: 'Test command-injection style parameters with harmless time/echo probes; never run destructive commands; confirm execution with safe output differences.',
  ssti: 'Test template-style parameters with harmless arithmetic markers in the template language; compare rendered vs literal output.',
  redirect: 'Test redirect/return/next/url parameters for open redirect using an allowed canary host; verify Location/redirect behaviour with http_request (redirects are observed manually).',
  idor: 'Test id/object/user/account parameters by comparing your own object with one adjacent/controlled object using the authenticated session; report BOLA/IDOR only when another object is returned (field names only).',
  debug_logic: 'Inspect matched debug/logic parameters for exposed debug state, feature flags, role/plan controls or SQL/logic hints; test manipulation live with a controlled account.',
  'img-traversal': 'Test matched image/resource path parameters for traversal or unintended file access using benign path probes.',
  interestingparams: 'Prioritize matched parameter names for tampering, injection, IDOR, mass assignment, type confusion and business-logic tests; replay with manipulated values via http_request.',
  interestingEXT: 'Investigate matched backup/config/source/archive extensions for exposed sensitive files; verify with one safe GET and report exposure impact.',
  interestingsubs: 'Use matched subdomain-like values for scoped asset discovery; confirm in-scope hosts before testing and feed discovered URLs to gf_filter and the agents.',
  jsvar: 'Review matched JavaScript variables for secrets, tokens, endpoints, debug flags and client-controlled values.',
};

let cached = null;

function compilePatterns() {
  if (cached) return cached;
  const cats = {};
  try {
    const files = fs.readdirSync(GF_DIR).filter((f) => f.endsWith('.json'));
    for (const file of files) {
      const id = file.replace(/\.json$/i, '');
      let raw;
      try { raw = JSON.parse(fs.readFileSync(path.join(GF_DIR, file), 'utf8')); } catch { continue; }
      const list = Array.isArray(raw?.patterns) ? raw.patterns : [];
      const flags = String(raw?.flags || '').includes('i') ? 'i' : '';
      const compiled = [];
      for (const pat of list) {
        if (typeof pat !== 'string' || !pat || pat.length > 800) continue;
        try { compiled.push(new RegExp(pat, flags || 'i')); } catch { /* skip invalid */ }
      }
      if (compiled.length) cats[id] = compiled;
    }
  } catch { /* no patterns */ }
  cached = cats;
  return cats;
}

export function listGfCategories() {
  return Object.keys(compilePatterns());
}

export function filterGfLines(lines, category = '') {
  const cats = compilePatterns();
  const wanted = category ? [category] : Object.keys(cats);
  const input = (Array.isArray(lines) ? lines : String(lines || '').split('\n')).map((s) => String(s || '').trim()).filter(Boolean).slice(0, 2000);
  const grouped = {};
  for (const cat of wanted) {
    const patterns = cats[cat];
    if (!patterns) continue;
    const matched = [];
    for (const line of input) {
      for (const re of patterns) {
        if (re.test(line)) {
          matched.push(line.slice(0, 500));
          break;
        }
      }
      if (matched.length >= 100) break;
    }
    if (matched.length) grouped[cat] = matched;
  }
  return grouped;
}

export function analyzeGfUrls(urls = []) {
  const cats = compilePatterns();
  const list = [...new Set((Array.isArray(urls) ? urls : [urls]).map((u) => String(u || '').trim()).filter((u) => /^https?:\/\//i.test(u)))].slice(0, 1500);
  const categories = {};
  const byUrl = {};
  for (const cat of Object.keys(cats)) {
    const patterns = cats[cat];
    const samples = [];
    let count = 0;
    for (const url of list) {
      let hit = false;
      for (const re of patterns) {
        if (re.test(url)) { hit = true; break; }
      }
      if (!hit) continue;
      count++;
      if (samples.length < 8) samples.push(url.slice(0, 400));
      if (!byUrl[url]) byUrl[url] = [];
      byUrl[url].push(cat);
    }
    if (count) categories[cat] = { count, samples };
  }
  return { totalUrls: list.length, categories, byUrl };
}

export function formatGfResults(grouped) {
  const lines = [];
  const entries = Object.entries(grouped || {});
  if (!entries.length) return 'No lines matched the selected GF-Patterns.';
  for (const [cat, matches] of entries) {
    lines.push(`### ${cat} (${matches.length})`);
    for (const m of matches.slice(0, 20)) lines.push(`- ${m}`);
    lines.push(`Hint: ${GF_HINTS[cat] || 'Test matched inputs for this vulnerability class.'}`);
  }
  return lines.join('\n');
}
