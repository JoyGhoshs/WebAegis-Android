#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { Store } from './store.js';
import { createScanRecord, executeScan } from './engine.js';
import { normalizeProvider, PROVIDER_PRESETS, testProvider } from './providers.js';
import { buildMarkdown, buildJsonReport } from './report.js';
import { findBrowser } from './crawl.js';

function usage() {
  console.log(`WebAegis CLI — headless-browser web application assessment

Usage:
  node src/cli.js <target-url> --authorized [options]

Authorization:
  --authorized              Required. Confirms you are allowed to test the target.

Scan options:
  --mode <offline|solo|swarm>   offline = deterministic analyzers + heuristic agents (default)
                                solo    = one LLM reviewer, swarm = 5 specialists + synthesis
  --provider <openai|anthropic> Wire schema for --mode solo/swarm (default: openai)
  --base-url <url>              Custom provider base URL (defaults to the provider's public API)
  --model <name>                Model id (defaults per provider or env)
  --api-key <key>               API key (or use OPENAI_API_KEY / ANTHROPIC_API_KEY / WEBAEGIS_API_KEY)
  --header "K: V"               Extra provider header (repeatable)
  --max-pages <n>               Pages to crawl (default 8)
  --max-depth <n>               Link depth (default 2)
  --max-steps <n>               Max tool steps per agent (default 8)
  --concurrency <n>             Swarm concurrency (default 3)
  --no-browser                  Skip headless browser, use static HTTP fetch
  --no-source-maps              Do not fetch source maps
  --deep / --no-deep            Deep crawl with UI interaction + SPA route discovery (default: on)
  --max-interactions <n>        Max UI interactions per page (default 8)
  --active-tools / --no-active-tools  Allow active Kali sandbox scanners (nuclei/ffuf/dalfox/sqlmap/nikto/katana; default: on)
  --max-tool-runs <n>           Max Kali tool executions per scan (default 8)
  --max-shell-runs <n>          Max shell/tool_install commands per scan (0 = unlimited, default 60)
  --max-browser-actions <n>     Max agent browser actions per scan (default 80)
  --max-requests <n>            Max agent http_request calls per scan (default 80)
  --probe-limit <n>             Max read-only http_get probes per scan (default 30)
  --instruction <text>          Custom instructions appended to every agent prompt
  --instruction-file <file>     Read custom instructions from a file
  --kb-search <query>           Search the built-in knowledge base (HowToHunt + HackTricks + WebAegis + HackerOne h1-* playbooks/reports) and exit
  --kb-read <id|path>           Read a knowledge-base document by chunk id or source-relative path and exit
  --kb-query <text>             With --kb-read: filter lines by substring (optional)
  --web-search <query>          Keyless internet search (Bing/DuckDuckGo) and print results, then exit
  --fetch <url>                 Fetch a web page as readable text (keyless) and print it, then exit
  --list-prompts                Print the managed agent prompts (defaults + overrides), then exit
  --include <regex>             Scope include pattern (repeatable)
  --exclude <regex>             Scope exclude pattern (repeatable)

Authenticated crawling (optional; lets the swarm review the logged-in surface):
  --login-url <url|path>        Login endpoint (e.g. /api/login or /demo/login)
  --login-mode <api-json|api-form|browser-form>  How to authenticate (default api-json)
  --username <name>             Username/email for login
  --password <pass>             Password (or env WEBAEGIS_PASSWORD)
  --username-field <name>       JSON/form field name for username (default: username)
  --password-field <name>       JSON/form field name for password (default: password)
  --token-field <path>          JSON path in login response holding a Bearer token (e.g. token / data.access_token)
  --success-url <substr>        URL substring / selector verification for browser-form login
  --username-selector <css>     Browser-form username field selector (default: input[name=username] etc.)
  --password-selector <css>     Browser-form password field selector (default: input[type=password])
  --submit-selector <css>       Browser-form submit button selector
  --auth-header "K: V"          Extra header for all requests (repeatable; e.g. Authorization: Bearer …)
  --cookie "k=v; k2=v2"         Cookie header value for authenticated requests
  --allow-probes                Enable bounded read-only same-origin GET probes (max 12) for
                                authorization-boundary verification (requires authenticated session)

Output:
  --out <file>                  Write Markdown report to file (default: stdout unless --json)
  --json                        Print JSON report instead of Markdown
  --test-provider               Only test the provider configuration and exit

Examples:
  node src/cli.js https://target.example --authorized --out report.md
  node src/cli.js https://target.example --authorized --mode swarm --provider anthropic \\
       --model claude-sonnet-4-5 --api-key $ANTHROPIC_API_KEY --out report.md
  node src/cli.js http://127.0.0.1:7788/demo/ --authorized --mode offline --out demo-report.md
`);
}

function parseArgs(argv) {
  const args = { headers: {}, authHeaders: {}, include: [], exclude: [] };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    switch (a) {
      case '-h': case '--help': args.help = true; break;
      case '--authorized': args.authorized = true; break;
      case '--mode': args.mode = next(); break;
      case '--provider': args.provider = next(); break;
      case '--base-url': args.baseUrl = next(); break;
      case '--model': args.model = next(); break;
      case '--api-key': args.apiKey = next(); break;
      case '--header': {
        const h = next() || '';
        const idx = h.indexOf(':');
        if (idx > 0) args.headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
        break;
      }
      case '--max-pages': args.maxPages = Number(next()); break;
      case '--max-depth': args.maxDepth = Number(next()); break;
      case '--max-steps': args.maxSteps = Number(next()); break;
      case '--concurrency': args.concurrency = Number(next()); break;
      case '--no-browser': args.useBrowser = false; break;
      case '--no-source-maps': args.sourceMaps = false; break;
      case '--deep': args.deepScan = true; break;
      case '--no-deep': args.deepScan = false; break;
      case '--max-interactions': args.maxInteractions = Number(next()); break;
      case '--active-tools': args.activeTools = true; break;
      case '--no-active-tools': args.activeTools = false; break;
      case '--max-tool-runs': args.maxToolRuns = Number(next()); break;
      case '--max-shell-runs': args.maxShellRuns = Number(next()); break;
      case '--max-browser-actions': args.maxBrowserActions = Number(next()); break;
      case '--max-requests': args.maxRequests = Number(next()); break;
      case '--probe-limit': args.probeLimit = Number(next()); break;
      case '--instruction': args.instruction = next(); break;
      case '--instruction-file': args.instructionFile = next(); break;
      case '--kb-search': args.kbSearch = next(); break;
      case '--kb-read': args.kbRead = next(); break;
      case '--kb-query': args.kbQuery = next(); break;
      case '--web-search': args.webSearch = next(); break;
      case '--fetch': args.fetch = next(); break;
      case '--list-prompts': args.listPrompts = true; break;
      case '--include': args.include.push(next()); break;
      case '--exclude': args.exclude.push(next()); break;
      case '--login-url': args.loginUrl = next(); break;
      case '--login-mode': args.loginMode = next(); break;
      case '--username': args.username = next(); break;
      case '--password': args.password = next(); break;
      case '--username-field': args.usernameField = next(); break;
      case '--password-field': args.passwordField = next(); break;
      case '--token-field': args.tokenField = next(); break;
      case '--success-url': args.successUrl = next(); break;
      case '--username-selector': args.usernameSelector = next(); break;
      case '--password-selector': args.passwordSelector = next(); break;
      case '--submit-selector': args.submitSelector = next(); break;
      case '--cookie': args.cookie = next(); break;
      case '--allow-probes': args.allowProbes = true; break;
      case '--auth-header': {
        const h = next() || '';
        const idx = h.indexOf(':');
        if (idx > 0) args.authHeaders[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
        break;
      }
      case '--out': args.out = next(); break;
      case '--json': args.json = true; break;
      case '--test-provider': args.testProvider = true; break;
      default:
        if (a.startsWith('--')) { console.error(`Unknown option: ${a}`); process.exit(2); }
        positional.push(a);
    }
  }
  args.target = positional[0];
  return args;
}

const args = parseArgs(process.argv.slice(2));
if (args.kbSearch) {
  const { kbSearch, formatKbResults } = await import('./kb.js');
  const results = kbSearch(args.kbSearch, { topK: 6 });
  console.log(formatKbResults(results));
  process.exit(0);
}
if (args.kbRead) {
  const { kbRead, formatKbRead } = await import('./kb.js');
  const target = String(args.kbRead);
  const res = /^\d+$/.test(target)
    ? kbRead({ id: Number(target), query: args.kbQuery || '' })
    : kbRead({ path: target, query: args.kbQuery || '' });
  if (res?.error) { console.error(res.error); process.exit(1); }
  console.log(formatKbRead(res));
  process.exit(0);
}
if (args.webSearch) {
  const { webSearch, formatSearchResults } = await import('./websearch.js');
  const res = await webSearch(args.webSearch, { limit: 8 });
  console.log(`Engine: ${res.engine} | query: ${res.query}`);
  console.log(formatSearchResults(res) || `No results.${res.errors?.length ? ` (${res.errors.join('; ')})` : ''}`);
  process.exit(res.results.length ? 0 : 1);
}
if (args.fetch) {
  const { webFetch, formatFetchResult } = await import('./websearch.js');
  try {
    const res = await webFetch(args.fetch, { maxChars: 12000 });
    console.log(formatFetchResult(res));
    process.exit(0);
  } catch (e) { console.error(`Fetch failed: ${e.message}`); process.exit(1); }
}
if (args.listPrompts) {
  const { promptCatalog } = await import('./swarm.js');
  const cat = promptCatalog();
  for (const k of cat.keys) {
    console.log(`\n===== ${k.name} [${k.id}] ${k.isCustom ? '(CUSTOM)' : '(built-in)'} =====`);
    console.log(k.custom && k.custom.trim() ? k.custom : (k.default || '(no default — appended to every prompt)'));
  }
  process.exit(0);
}
if (args.help || (!args.target && !args.testProvider)) { usage(); process.exit(args.help ? 0 : 2); }

const wire = args.provider === 'anthropic' ? 'anthropic' : 'openai';
const preset = PROVIDER_PRESETS.find((p) => p.wire === wire) || PROVIDER_PRESETS[0];
const apiKey = args.apiKey || process.env.WEBAEGIS_API_KEY || (wire === 'anthropic' ? process.env.ANTHROPIC_API_KEY : process.env.OPENAI_API_KEY) || '';
const providerRaw = {
  wire,
  baseUrl: args.baseUrl || (args.apiKey || process.env.WEBAEGIS_API_KEY || process.env[wire === 'anthropic' ? 'ANTHROPIC_API_KEY' : 'OPENAI_API_KEY'] ? preset.baseUrl : (wire === 'anthropic' ? 'https://api.anthropic.com/v1' : 'https://api.openai.com/v1')),
  model: args.model || preset.model,
  apiKey,
  headers: args.headers,
};

if (args.testProvider) {
  const res = await testProvider(providerRaw);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
}

if (!args.authorized) {
  console.error('Refusing to scan without authorization. Re-run with --authorized only if you are permitted to test this target.');
  process.exit(2);
}
if (!args.target) { usage(); process.exit(2); }

const mode = ['offline', 'solo', 'swarm'].includes(args.mode) ? args.mode : 'offline';
const loginMode = ['api-json', 'api-form', 'browser-form'].includes(args.loginMode) ? args.loginMode : (args.loginUrl ? 'api-json' : 'none');
if (loginMode !== 'none' && !args.loginUrl) {
  console.error('Authentication requested but --login-url is missing.');
  process.exit(2);
}
const authConfig = {
  mode: loginMode,
  loginUrl: args.loginUrl || '',
  username: args.username || '',
  password: args.password || process.env.WEBAEGIS_PASSWORD || '',
  usernameField: args.usernameField || 'username',
  passwordField: args.passwordField || 'password',
  tokenField: args.tokenField || '',
  successUrlIncludes: args.successUrl || '',
  usernameSelector: args.usernameSelector || '',
  passwordSelector: args.passwordSelector || '',
  submitSelector: args.submitSelector || '',
  cookies: args.cookie || '',
  headers: args.authHeaders || {},
  allowProbes: Boolean(args.allowProbes),
};
if (loginMode !== 'none' && !authConfig.username && !authConfig.password) {
  console.error('Authentication requested but --username/--password are missing.');
  process.exit(2);
}
if (authConfig.allowProbes && loginMode === 'none' && !authConfig.cookies && !Object.keys(authConfig.headers).length) {
  console.error('--allow-probes needs credentials: configure --login-url/--username/--password or --cookie/--auth-header.');
  process.exit(2);
}
const store = new Store();
const scan = createScanRecord({
  target: args.target,
  authorized: true,
  mode,
  auth: authConfig,
  provider: mode === 'offline' ? { wire: 'openai', baseUrl: '', model: '', apiKey: '' } : normalizeProvider(providerRaw),
  useBrowser: args.useBrowser !== false,
  headless: true,
  sourceMaps: args.sourceMaps !== false,
  blockAssets: true,
  maxPages: args.maxPages || 20,
  maxDepth: args.maxDepth ?? 3,
  maxScripts: 120,
  timeoutMs: 25000,
  pageDelayMs: 150,
  scopeInclude: args.include,
  scopeExclude: args.exclude,
  swarmConcurrency: args.concurrency || 3,
  maxSteps: args.maxSteps || 10,
  maxLlmCalls: 48,
  deepScan: args.deepScan !== false,
  maxInteractions: args.maxInteractions ?? 12,
  activeTools: args.activeTools !== false,
  maxToolRuns: args.maxToolRuns ?? 8,
  maxShellRuns: args.maxShellRuns ?? 60,
  maxBrowserActions: args.maxBrowserActions ?? 80,
  maxRequests: args.maxRequests ?? 80,
  probeLimit: args.probeLimit ?? 30,
  customInstructions: (() => {
    let text = args.instruction || '';
    if (args.instructionFile) {
      try { text += (text ? '\n\n' : '') + fs.readFileSync(args.instructionFile, 'utf8'); } catch (e) { console.error(`Could not read instruction file: ${e.message}`); process.exit(2); }
    }
    return text.slice(0, 6000);
  })(),
});
store.create(scan);
store.subscribe(scan.id, { write: () => {} });
store.emit = () => {};

const color = { info: '\x1b[36m', warn: '\x1b[33m', error: '\x1b[31m' };
let lastStage = '';
const controller = new AbortController();
process.on('SIGINT', () => { console.error('\nCancelling…'); controller.abort(); });
const origEmit = store.emit.bind(store);
store.emit = (id, type, payload) => {
  origEmit(id, type, payload);
  if (type === 'log') {
    const c = color[payload.level] || '\x1b[90m';
    console.error(`${c}[${payload.level}]\x1b[0m ${payload.message}`);
  } else if (type === 'stage' && payload.stage !== lastStage) {
    lastStage = payload.stage;
    console.error(`\x1b[35m▸ stage: ${payload.stage} (${payload.progress}%)\x1b[0m`);
  } else if (type === 'agent' && payload.status === 'done') {
    console.error(`\x1b[32m✓ agent ${payload.name} done\x1b[0m — ${String(payload.summary || '').slice(0, 140)}`);
  }
};

if (args.useBrowser !== false && !findBrowser()) {
  console.error('No local Chrome/Chromium detected — using static HTTP crawler.');
}

await executeScan(scan, { store, signal: controller.signal });

if (scan.status === 'error') {
  console.error(`\nScan failed: ${scan.error}`);
  process.exit(1);
}

const output = args.json ? JSON.stringify(buildJsonReport(scan), null, 2) : buildMarkdown(scan);
if (args.out) {
  fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
  fs.writeFileSync(args.out, output);
  console.error(`\nReport written to ${path.resolve(args.out)}`);
  console.error(`Findings: ${scan.findings.length} — ${JSON.stringify(scan.stats?.bySeverity || {})}`);
} else {
  process.stdout.write(output + '\n');
}
