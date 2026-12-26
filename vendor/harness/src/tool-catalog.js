// Tool definitions for the Kali sandbox. Builders construct argv arrays only (no shell).
// Every option is typed/enumerated; targets are pinned to the authorized scan scope by ToolRunner.

const COMMON = {
  timeoutMs: 45000, targetType: 'url',
};

export const WORDLIST_PATHS = {
  common: '/opt/wordlists/common.txt',
  api: '/opt/wordlists/api.txt',
  subdomains: '/opt/wordlists/subdomains.txt',
  params: '/opt/wordlists/params.txt',
  backup: '/opt/wordlists/backup.txt',
  'seclists-content': '/opt/wordlists/upstream/content.txt',
  'seclists-api': '/opt/wordlists/upstream/api.txt',
  'seclists-dns': '/opt/wordlists/upstream/dns.txt',
  'seclists-params': '/opt/wordlists/upstream/params.txt',
};

const PATH_WORDLISTS = ['common', 'api', 'backup', 'seclists-content', 'seclists-api'];
const DNS_WORDLISTS = ['subdomains', 'seclists-dns'];
const PARAM_WORDLISTS = ['params', 'seclists-params'];

export function wordlistPath(name) {
  return WORDLIST_PATHS[name] || `/opt/wordlists/${String(name || 'common')}.txt`;
}

export const TOOL_CATALOG = [
  {
    id: 'whatweb', title: 'WhatWeb fingerprint', category: 'recon', risk: 'safe', binary: 'whatweb', timeoutMs: 40000, targetType: 'url',
    description: 'Identify web technologies, frameworks, CMS, headers and versions.',
    options: { aggression: { type: 'enum', values: ['1', '3'], default: '1', description: '1 = passive/stealthy, 3 = aggressive' } },
    build: ({ target, options }) => [target, '--no-errors', '-a', options.aggression],
  },
  {
    id: 'nmap', title: 'Nmap port & service scan', category: 'recon', risk: 'safe', binary: 'nmap', timeoutMs: 60000, targetType: 'host',
    description: 'TCP connect scan of the target host (top ports / web ports / light service detection).',
    options: {
      profile: { type: 'enum', values: ['top100', 'web', 'service'], default: 'web', description: 'top100 = --top-ports 100; web = common web ports; service = web ports + -sV' },
    },
    build: ({ target, options }) => {
      const base = ['-Pn', '-sT', '-T3', '--max-retries', '1', '-n'];
      if (options.profile === 'top100') return [...base, '--top-ports', '100', target];
      if (options.profile === 'service') return [...base, '-sV', '--version-light', '-p', '80,443,8000,8080,8443,8888', target];
      return [...base, '-p', '80,443,3000,5000,8000,8080,8443,8888', target];
    },
  },
  {
    id: 'dig', title: 'DNS lookup', category: 'recon', risk: 'safe', binary: 'dig', timeoutMs: 15000, targetType: 'host',
    description: 'Query DNS records for the target host (A, AAAA, CNAME, MX, TXT, NS).',
    options: { type: { type: 'enum', values: ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS'], default: 'A' } },
    build: ({ target, options }) => [target, options.type, '+short', '+time=3', '+tries=1'],
  },
  {
    id: 'nuclei', title: 'Nuclei template scan', category: 'vuln-scan', risk: 'active', binary: 'nuclei', timeoutMs: 110000, targetType: 'url',
    description: 'Run low-rate Nuclei templates against the target for known CVEs, exposures, misconfigurations and tech detection. Uses safe, non-intrusive rate limits and no interactsh.',
    options: {
      severity: { type: 'enum', values: ['info', 'low', 'medium', 'high', 'critical', 'info,low,medium,high,critical', 'low,medium,high,critical', 'medium,high,critical'], default: 'info,low,medium,high,critical' },
      tags: { type: 'enum', values: ['', 'tech,exposure,misconfig', 'cves', 'xss', 'sqli', 'ssrf', 'lfi', 'cors', 'headers', 'exposure', 'misconfig'], default: '' },
    },
    build: ({ target, options }) => {
      const args = ['-u', target, '-silent', '-no-interactsh', '-disable-update-check', '-t', '/opt/nuclei-templates', '-severity', options.severity, '-rl', '5', '-c', '5', '-timeout', '8', '-retries', '1'];
      if (options.tags) args.push('-tags', options.tags);
      return args;
    },
  },
  {
    id: 'katana', title: 'Katana active crawl', category: 'recon', risk: 'active', binary: 'katana', altBinary: 'katana', timeoutMs: 90000, targetType: 'url',
    description: 'Active crawl with Katana: JS endpoint extraction, jsluice parsing, form/XHR extraction, known-file and path-climb discovery at low rate.',
    options: { depth: { type: 'int', min: 1, max: 3, default: 2 }, known_files: { type: 'enum', values: ['off', 'all', 'robotstxt', 'sitemapxml'], default: 'all' } },
    build: ({ target, options }) => {
      const args = ['-u', target, '-d', options.depth, '-jc', '-jsl', '-fx', '-xhr', '-j', '-ob', '-or', '-pc', '-silent', '-no-color', '-rl', '5', '-c', '5', '-timeout', '8', '-fsu'];
      if (options.known_files !== 'off' && Number(options.depth) >= 3) args.push('-kf', options.known_files);
      return args;
    },
  },
  {
    id: 'waybackurls', title: 'Wayback URL harvesting', category: 'recon', risk: 'safe', binary: 'waybackurls', timeoutMs: 50000, targetType: 'host',
    description: 'Passive historical URL collection from the Wayback Machine/CDX for the in-scope host. Feed results into gf_filter and endpoint triage.',
    options: { include_subs: { type: 'enum', values: ['no', 'yes'], default: 'no' } },
    build: ({ target, options }) => (options.include_subs === 'yes' ? ['-subs', target] : [target]),
  },
  {
    id: 'vulnx', title: 'vulnx vulnerability intelligence', category: 'vuln-intel', risk: 'safe', binary: 'vulnx', timeoutMs: 60000, targetType: 'text',
    description: 'Query ProjectDiscovery vulnx (SecurityContext CVE data) for vulnerability classification, severity, CVSS/EPSS/KEV visibility and details by CVE id or keyword/product. Does not touch the target.',
    options: { limit: { type: 'int', min: 1, max: 50, default: 10 } },
    build: ({ target, options }) => {
      if (/^CVE-\d{4}-\d{4,}$/i.test(target)) return ['id', target.toUpperCase(), '--json'];
      return ['search', target, '--limit', options.limit, '--json', '--silent'];
    },
  },
  {
    id: 'ffuf', title: 'ffuf content discovery', category: 'content', risk: 'active', binary: 'ffuf', timeoutMs: 80000, targetType: 'url',
    description: 'Low-rate directory/path discovery with ARTEX curated or pinned SecLists wordlists. Target may contain FUZZ (e.g. /FUZZ) or FUZZ is appended to the URL path. Try wordlist=common first, then seclists-content for deeper coverage.',
    options: {
      wordlist: { type: 'enum', values: PATH_WORDLISTS, default: 'common', description: 'common/api = ARTEX curated; seclists-content/seclists-api = ARTEX-pinned merged SecLists small tier. Use wordlist_list for inventory.' },
      method: { type: 'enum', values: ['GET', 'HEAD'], default: 'GET' },
    },
    build: ({ target, options }) => {
      let u = target;
      if (!/FUZZ/.test(u)) {
        try { const url = new URL(u); url.pathname = url.pathname.replace(/\/?$/, '/FUZZ'); u = url.href; } catch { u = u.replace(/\/?$/, '/FUZZ'); }
      }
      return ['-u', u, '-w', wordlistPath(options.wordlist), '-mc', '200,204,301,302,307,401,403', '-t', '8', '-rate', '5', '-timeout', '6', '-s', '-noninteractive', '-X', options.method];
    },
  },
  {
    id: 'ffuf_vhost', title: 'ffuf vhost / subdomain host-header discovery', category: 'content', risk: 'active', binary: 'ffuf', timeoutMs: 80000, targetType: 'url',
    description: 'Low-rate vhost discovery by fuzzing the Host header on the in-scope target with ARTEX curated subdomain or pinned SecLists DNS wordlists. Finds alternate virtual hosts served by the same target address; verify hits with http_request/browser using the matching Host header or resolved host.',
    options: {
      wordlist: { type: 'enum', values: DNS_WORDLISTS, default: 'subdomains', description: 'subdomains = ARTEX curated (453); seclists-dns = ARTEX-pinned SecLists/Others merged small tier (5000).' },
    },
    build: ({ target, options }) => {
      const u = new URL(target);
      const base = `${u.protocol}//${u.host}/`;
      const hostPart = `${u.hostname}${u.port ? ':' + u.port : ''}`;
      return ['-u', base, '-H', `Host: FUZZ.${hostPart}`, '-w', wordlistPath(options.wordlist), '-mc', '200,204,301,302,307,401,403', '-t', '8', '-rate', '5', '-timeout', '6', '-s', '-noninteractive'];
    },
  },
  {
    id: 'ffuf_params', title: 'ffuf parameter discovery', category: 'content', risk: 'active', binary: 'ffuf', timeoutMs: 80000, targetType: 'url',
    description: 'Low-rate GET parameter-name discovery on a target URL using ARTEX curated params or pinned SecLists parameter wordlists. Use arjun for method/GET+POST mixing; verify candidates with http_request.',
    options: {
      wordlist: { type: 'enum', values: PARAM_WORDLISTS, default: 'params', description: 'params = ARTEX curated (949); seclists-params = ARTEX-pinned SecLists burp-parameter-names (6453).' },
    },
    build: ({ target, options }) => {
      let u = target.replace(/#.*$/, '');
      if (!/FUZZ/.test(u)) u += (u.includes('?') ? '&' : '?') + 'FUZZ=test';
      return ['-u', u, '-w', wordlistPath(options.wordlist), '-mc', '200,204,301,302,307,401,403', '-t', '8', '-rate', '5', '-timeout', '6', '-s', '-noninteractive'];
    },
  },
  {
    id: 'nikto', title: 'Nikto web server scan', category: 'vuln-scan', risk: 'active', binary: 'nikto', timeoutMs: 90000, targetType: 'url',
    description: 'Nikto server misconfiguration and known-file scan with a short time limit.',
    options: { tuning: { type: 'enum', values: ['123b', '1', '2', '3', 'x'], default: '123b' } },
    build: ({ target, options }) => ['-h', target, '-nointeractive', '-maxtime', '45s', '-Tuning', options.tuning, '-useragent', 'WebAegis-authorized-review'],
  },
  {
    id: 'dalfox', title: 'Dalfox XSS scan', category: 'vuln-scan', risk: 'active', binary: 'dalfox', timeoutMs: 90000, targetType: 'url',
    description: 'Scan a URL for reflected/DOM XSS with dalfox (non-blind, no out-of-band callbacks).',
    options: { worker: { type: 'int', min: 1, max: 5, default: 2 }, delay: { type: 'int', min: 100, max: 1000, default: 300 } },
    build: ({ target, options }) => ['url', target, '--no-spinner', '--silence', '--skip-bav', '--worker', options.worker, '--delay', options.delay, '--timeout', '8', '--no-color'],
  },
  {
    id: 'sqlmap', title: 'sqlmap (conservative detection)', category: 'vuln-scan', risk: 'active', binary: 'sqlmap', timeoutMs: 110000, targetType: 'url',
    description: 'Conservative SQL injection detection (risk 1, level 1, batch, smart, low threads). No dumping, no OS shell, no data exfiltration.',
    options: {
      param: { type: 'string', pattern: '^[A-Za-z0-9_.\\[\\]-]{1,30}$', default: '', description: 'Optional parameter name to test' },
      level: { type: 'int', min: 1, max: 1, default: 1 },
    },
    build: ({ target, options }) => {
      const args = ['-u', target, '--batch', '--smart', '--level', String(options.level), '--risk', '1', '--threads', '1', '--timeout', '10', '--retries', '0', '--flush-session', '--output-dir', '/tmp/sqlmap', '--answers', 'follow=N', '--disable-coloring'];
      if (options.param) args.push('-p', options.param);
      return args;
    },
  },
  {
    id: 'whois', title: 'Whois lookup', category: 'recon', risk: 'safe', binary: 'whois', timeoutMs: 25000, targetType: 'host',
    description: 'Registration and ownership records for the target domain or IP.',
    options: {},
    build: ({ target }) => [target],
  },
  {
    id: 'subfinder', title: 'Subfinder subdomain enumeration', category: 'recon', risk: 'active', binary: 'subfinder', timeoutMs: 60000, targetType: 'host',
    description: 'Passive subdomain enumeration using public sources.',
    options: {},
    build: ({ target }) => ['-d', target, '-silent', '-nocolor', '-timeout', '5', '-max-time', '1'],
  },
  {
    id: 'amass', title: 'Amass passive enumeration', category: 'recon', risk: 'active', binary: 'amass', timeoutMs: 70000, targetType: 'host',
    description: 'Passive asset and subdomain enumeration with OWASP Amass.',
    options: {},
    build: ({ target }) => ['enum', '-passive', '-d', target, '-timeout', '1'],
  },
  {
    id: 'dnsx', title: 'dnsx DNS toolkit', category: 'recon', risk: 'active', binary: 'dnsx', timeoutMs: 30000, targetType: 'host',
    description: 'Resolve DNS records for the target host with ProjectDiscovery dnsx.',
    options: { record: { type: 'enum', values: ['a', 'aaaa', 'cname', 'mx', 'txt', 'ns'], default: 'a' } },
    build: ({ target, options }) => ['-d', target, `-${options.record}`, '-resp', '-silent', '-timeout', '5', '-retries', '1'],
  },
  {
    id: 'http_probe', title: 'HTTP probe (ProjectDiscovery httpx)', category: 'recon', risk: 'active', binary: 'pd-httpx', altBinary: 'httpx-toolkit', timeoutMs: 55000, targetType: 'url',
    description: 'HTTP header and fingerprint probe: status, title, server, technologies, redirect location, CDN, IP and CNAME. Renamed from httpx to avoid collision with the Python httpx package.',
    options: { mode: { type: 'enum', values: ['basic', 'full'], default: 'full' } },
    build: ({ target, options }) => {
      const args = ['-u', target, '-silent', '-no-color', '-timeout', '8', '-retries', '1', '-rl', '5', '-sc', '-title', '-follow-redirects', '-location', '-cdn', '-ip', '-cname'];
      if (options.mode === 'full') args.push('-td', '-server', '-tls-grab');
      return args;
    },
  },
  {
    id: 'naabu', title: 'Naabu port scan', category: 'recon', risk: 'active', binary: 'naabu', timeoutMs: 65000, targetType: 'host',
    description: 'Fast TCP port discovery with ProjectDiscovery naabu.',
    options: { profile: { type: 'enum', values: ['web', 'top100'], default: 'web' } },
    build: ({ target, options }) => {
      const args = ['-host', target, '-silent', '-no-color', '-rate', '100'];
      if (options.profile === 'top100') args.push('-top-ports', '100');
      else args.push('-p', '80,443,3000,5000,8000,8080,8443,8888');
      return args;
    },
  },
  {
    id: 'dnsrecon', title: 'DNSRecon enumeration', category: 'recon', risk: 'active', binary: 'dnsrecon', timeoutMs: 55000, targetType: 'host',
    description: 'Standard DNS enumeration: NS, MX, A, TXT, SRV and zone records.',
    options: {},
    build: ({ target }) => ['-d', target, '-t', 'std'],
  },
  {
    id: 'dnsenum', title: 'DNSenum enumeration', category: 'recon', risk: 'active', binary: 'dnsenum', timeoutMs: 50000, targetType: 'host',
    description: 'DNS record and subdomain enumeration without reverse lookups.',
    options: {},
    build: ({ target }) => ['--noreverse', '--threads', '2', target],
  },
  {
    id: 'fierce', title: 'Fierce DNS discovery', category: 'recon', risk: 'active', binary: 'fierce', timeoutMs: 45000, targetType: 'host',
    description: 'Locate non-contiguous IP space and hostnames via DNS.',
    options: {},
    build: ({ target }) => ['--domain', target],
  },
  {
    id: 'gobuster', title: 'Gobuster content discovery', category: 'content', risk: 'active', binary: 'gobuster', timeoutMs: 85000, targetType: 'url',
    description: 'Low-rate directory and file discovery with ARTEX curated or pinned SecLists wordlists. Try common first, then seclists-content for deeper coverage.',
    options: { wordlist: { type: 'enum', values: PATH_WORDLISTS, default: 'common' } },
    build: ({ target, options }) => ['dir', '-u', target, '-w', wordlistPath(options.wordlist), '-t', '8', '-q', '--timeout', '8s', '--no-error', '-s', '200,204,301,302,307,401,403'],
  },
  {
    id: 'feroxbuster', title: 'Feroxbuster content discovery', category: 'content', risk: 'active', binary: 'feroxbuster', timeoutMs: 85000, targetType: 'url',
    description: 'Recursive content discovery with ARTEX curated or pinned SecLists wordlists and a low request rate. Try common first, then seclists-content.',
    options: { wordlist: { type: 'enum', values: PATH_WORDLISTS, default: 'common' } },
    build: ({ target, options }) => ['-u', target, '-w', wordlistPath(options.wordlist), '-t', '8', '-r', '--rate-limit', '10', '--timeout', '8', '--silent', '--no-state'],
  },
  {
    id: 'dirsearch', title: 'dirsearch content discovery', category: 'content', risk: 'active', binary: 'dirsearch', timeoutMs: 85000, targetType: 'url',
    description: 'Web path scanner with ARTEX curated or pinned SecLists wordlists. Try common first, then seclists-content.',
    options: { wordlist: { type: 'enum', values: PATH_WORDLISTS, default: 'common' } },
    build: ({ target, options }) => ['-u', target, '-w', wordlistPath(options.wordlist), '--threads', '8', '--timeout', '8', '--format', 'plain', '-q'],
  },
  {
    id: 'wfuzz', title: 'Wfuzz content discovery', category: 'content', risk: 'active', binary: 'wfuzz', timeoutMs: 85000, targetType: 'url',
    description: 'Fuzz paths with ARTEX curated or pinned SecLists wordlists and hide 404/400 responses. Try common first, then seclists-content.',
    options: { wordlist: { type: 'enum', values: PATH_WORDLISTS, default: 'common' } },
    build: ({ target, options }) => {
      let u = target;
      if (!/FUZZ/.test(u)) {
        try { const url = new URL(u); url.pathname = url.pathname.replace(/\/?$/, '/FUZZ'); u = url.href; } catch { u = u.replace(/\/?$/, '/FUZZ'); }
      }
      return ['-w', wordlistPath(options.wordlist), '--hc', '404,400', '-t', '8', '-q', u];
    },
  },
  {
    id: 'arjun', title: 'Arjun parameter discovery', category: 'content', risk: 'active', binary: 'arjun', timeoutMs: 75000, targetType: 'url',
    description: 'Discover hidden GET/POST parameters on the target URL.',
    options: {},
    build: ({ target }) => ['-u', target, '-t', '8', '-m', 'GET,POST', '-q'],
  },
  {
    id: 'wpscan', title: 'WPScan WordPress audit', category: 'vuln-scan', risk: 'active', binary: 'wpscan', timeoutMs: 95000, targetType: 'url',
    description: 'Enumerate WordPress plugins, themes and users (WPScan vulnerability data requires a token).',
    options: { enumerate: { type: 'enum', values: ['vp,vt,u', 'p,t,u', 'u'], default: 'vp,vt,u' } },
    build: ({ target, options }) => ['--url', target, '--no-banner', '--disable-tls-checks', '--random-user-agent', '--enumerate', options.enumerate, '--max-threads', '4', '--request-timeout', '10', '--connect-timeout', '10', '--format', 'cli-no-color'],
  },
  {
    id: 'wafw00f', title: 'WAF detection', category: 'recon', risk: 'active', binary: 'wafw00f', timeoutMs: 40000, targetType: 'url',
    description: 'Identify web application firewalls protecting the target.',
    options: {},
    build: ({ target }) => ['-a', target],
  },
  {
    id: 'commix', title: 'Commix command injection scan', category: 'vuln-scan', risk: 'active', binary: 'commix', timeoutMs: 85000, targetType: 'url',
    description: 'Conservative command-injection detection (batch, level 1).',
    options: {},
    build: ({ target }) => ['--url', target, '--batch', '--level', '1'],
  },
  {
    id: 'sslscan', title: 'SSLScan TLS configuration', category: 'tls', risk: 'active', binary: 'sslscan', timeoutMs: 50000, targetType: 'host',
    description: 'TLS protocol, cipher and certificate analysis.',
    options: {},
    build: ({ target }) => ['--no-colour', target],
  },
  {
    id: 'testssl', title: 'testssl.sh TLS audit', category: 'tls', risk: 'active', binary: 'testssl', altBinary: 'testssl.sh', timeoutMs: 100000, targetType: 'url',
    description: 'TLS/SSL configuration and vulnerability audit with medium+ severity output.',
    options: {},
    build: ({ target }) => ['--quiet', '--color', '0', '--severity', 'MEDIUM', target],
  },
  {
    id: 'joomscan', title: 'JoomScan Joomla audit', category: 'vuln-scan', risk: 'active', binary: 'joomscan', timeoutMs: 85000, targetType: 'url',
    description: 'Joomla component, version and misconfiguration enumeration.',
    options: {},
    build: ({ target }) => ['-u', target, '--no-ban'],
  },
];
