import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { ToolRunner } from '../src/tools.js';
import { TOOL_CATALOG } from '../src/tool-catalog.js';

async function startKaliMock(available = ['whatweb', 'nmap', 'nuclei', 'ffuf', 'dig', 'dalfox', 'sqlmap', 'nikto']) {
  const requests = [];
  const srv = http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, available, allowed: [] }));
    }
    if (req.method === 'POST' && req.url === '/run') {
      let raw = '';
      for await (const c of req) raw += c;
      const body = JSON.parse(raw || '{}');
      requests.push({ headers: req.headers, body });
      if (req.headers['x-webaegis-token'] && req.headers['x-webaegis-token'] !== 'test-token') {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: 'unauthorized' }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, exitCode: 0, timedOut: false, durationMs: 42, output: `ran ${body.binary} ${body.args.join(' ')}` }));
    }
    res.writeHead(404); res.end('{}');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { srv, requests, url: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => srv.close(r)) };
}

test('tool runner: configuration, scope pinning, active-tool policy, option validation, budget and audit', async () => {
  const kali = await startKaliMock();
  try {
    const baseOpts = { target: 'https://app.example.com/', origin: 'https://app.example.com', baseUrl: kali.url, token: 'test-token', activeTools: true, maxToolRuns: 3 };

    const off = new ToolRunner({ target: 'https://app.example.com/', baseUrl: '', token: '' });
    assert.equal(off.configured, false);
    await assert.rejects(() => off.run({ tool: 'whatweb', target: 'https://app.example.com/', reason: 'x' }), /not configured/i);
    assert.equal((await off.health()).configured, false);

    const r = new ToolRunner(baseOpts);
    const health = await r.health();
    assert.equal(health.ok, true);
    assert.ok(health.available.includes('nuclei'));
    const catalog = await r.catalogStatus();
    assert.equal(catalog.find((t) => t.id === 'nuclei').available, true);
    assert.equal(catalog.find((t) => t.id === 'nuclei').allowedByPolicy, true);
    assert.ok(catalog.find((t) => t.id === 'whatweb').allowedByPolicy);

    // whatweb (safe) builds structured argv and returns output
    const w = await r.run({ tool: 'whatweb', target: 'https://app.example.com/app', options: {}, reason: 'fingerprint' });
    assert.equal(w.ok, true);
    assert.equal(w.tool, 'whatweb');
    assert.match(w.argvPreview, /whatweb/);
    const req1 = kali.requests[0];
    assert.equal(req1.headers['x-webaegis-token'], 'test-token');
    assert.equal(req1.body.binary, 'whatweb');
    assert.ok(req1.body.args.includes('https://app.example.com/app'));
    assert.ok(req1.body.args.includes('-a') && req1.body.args.includes('1'));

    // out-of-scope target refused before any request
    const before = kali.requests.length;
    await assert.rejects(() => r.run({ tool: 'whatweb', target: 'https://evil.example/', reason: 'x' }), /outside the scan scope/i);
    await assert.rejects(() => r.run({ tool: 'nmap', target: 'evil.example', reason: 'x' }), /outside the scan scope/i);
    assert.equal(kali.requests.length, before, 'no network call for out-of-scope targets');

    // destructive-looking URL refused
    await assert.rejects(() => r.run({ tool: 'whatweb', target: 'https://app.example.com/logout', reason: 'x' }), /state-changing/i);

    // active scanner + structured options
    const n = await r.run({ tool: 'nuclei', target: 'https://app.example.com/', options: { severity: 'medium,high,critical', tags: 'exposure' }, reason: 'known exposures' });
    assert.equal(n.ok, true);
    const nReq = kali.requests[kali.requests.length - 1];
    assert.equal(nReq.body.binary, 'nuclei');
    assert.ok(nReq.body.args.includes('-severity') && nReq.body.args.includes('medium,high,critical'));
    assert.ok(nReq.body.args.includes('-tags') && nReq.body.args.includes('exposure'));
    assert.ok(nReq.body.args.includes('-no-interactsh'));
    await assert.rejects(() => r.run({ tool: 'nuclei', target: 'https://app.example.com/', options: { severity: 'bogus' }, reason: 'x' }), /Invalid option severity/i);
    await assert.rejects(() => r.run({ tool: 'sqlmap', target: 'https://app.example.com/?id=1', options: { param: 'id; rm -rf /' }, reason: 'x' }), /Invalid option param/i);

    // unknown tool
    await assert.rejects(() => r.run({ tool: 'curl-evil', target: 'https://app.example.com/', reason: 'x' }), /Unknown tool/i);

    // host tool nmap
    await r.run({ tool: 'nmap', target: 'https://app.example.com/whoami', options: { profile: 'web' }, reason: 'ports' });
    const nmapReq = kali.requests[kali.requests.length - 1];
    assert.equal(nmapReq.body.binary, 'nmap');
    assert.ok(nmapReq.body.args.includes('-sT'), 'connect scan (no raw socket capability needed)');
    assert.ok(nmapReq.body.args.includes('app.example.com'));

    // budget exhausted after 3 runs
    await assert.rejects(() => r.run({ tool: 'whatweb', target: 'https://app.example.com/', reason: 'again' }), /budget exhausted/i);

    // active tools disabled by policy
    const safe = new ToolRunner({ ...baseOpts, activeTools: false, maxToolRuns: 2 });
    await assert.rejects(() => safe.run({ tool: 'nuclei', target: 'https://app.example.com/', reason: 'x' }), /active scanner and is disabled/i);
    const safeOk = await safe.run({ tool: 'dig', target: 'app.example.com', options: { type: 'TXT' }, reason: 'dns' });
    assert.equal(safeOk.ok, true);

    // scopeInclude widens scope explicitly; scopeExclude wins
    const wide = new ToolRunner({ ...baseOpts, scopeInclude: ['^https://api\\.app\\.example\\.com/'], maxToolRuns: 2 });
    const api = await wide.run({ tool: 'whatweb', target: 'https://api.app.example.com/v1', reason: 'in include scope' });
    assert.equal(api.ok, true);
    await assert.rejects(() => wide.run({ tool: 'whatweb', target: 'https://other.example.com/', reason: 'x' }), /outside the scan scope/i);
    const excluded = new ToolRunner({ ...baseOpts, scopeInclude: ['example\\.com'], scopeExclude: ['api\\.'], maxToolRuns: 2 });
    await assert.rejects(() => excluded.run({ tool: 'whatweb', target: 'https://api.app.example.com/', reason: 'x' }), /outside the scan scope/i);

    // unavailable binary reported clearly
    const partial = await startKaliMock(['whatweb']);
    try {
      const pr = new ToolRunner({ ...baseOpts, baseUrl: partial.url });
      await assert.rejects(() => pr.run({ tool: 'nuclei', target: 'https://app.example.com/', reason: 'x' }), /not installed in the Kali container/i);
      const cat = await pr.catalogStatus();
      assert.equal(cat.find((t) => t.id === 'nuclei').available, false);
      assert.equal(cat.find((t) => t.id === 'whatweb').available, true);
    } finally { await partial.close(); }

    // catalog integrity
    assert.ok(TOOL_CATALOG.length >= 8);
    assert.ok(TOOL_CATALOG.every((t) => t.id && t.binary && typeof t.build === 'function' && ['safe', 'active'].includes(t.risk)));
    assert.ok(TOOL_CATALOG.filter((t) => t.risk === 'active').length >= 4);
    assert.match(r.catalogPromptText(), /nuclei \(active-allowed/);
  } finally { await kali.close(); }
});

test('every catalog tool builder produces a valid argv array', () => {
  assert.ok(TOOL_CATALOG.length >= 25);
  for (const t of TOOL_CATALOG) {
    const opts = {};
    for (const [k, spec] of Object.entries(t.options || {})) {
      const raw = spec.default !== undefined ? spec.default : (spec.type === 'enum' ? spec.values[0] : spec.type === 'int' ? spec.min : '');
      opts[k] = String(raw);
    }
    const target = t.targetType === 'host' ? 'example.com' : 'https://example.com/';
    const argv = t.build({ target, options: opts });
    assert.ok(Array.isArray(argv) && argv.length > 0 && argv.length <= 24, `${t.id} argv invalid`);
    assert.ok(argv.every((a) => typeof a === 'string' && a.length <= 500 && !/[\r\n\0]/.test(a)), `${t.id} arg invalid`);
  }
});

test('tool runner health failures are reported without throwing', async () => {
  const dead = new ToolRunner({ target: 'https://app.example.com/', baseUrl: 'http://127.0.0.1:1', token: 'x' });
  const h = await dead.health();
  assert.equal(h.configured, true);
  assert.equal(h.ok, false);
  assert.ok(h.error);
  await assert.rejects(() => dead.run({ tool: 'whatweb', target: 'https://app.example.com/', reason: 'x' }), /unreachable/i);
});
