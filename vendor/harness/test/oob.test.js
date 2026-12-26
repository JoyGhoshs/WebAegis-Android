import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { OobManager } from '../src/oob.js';
import { createToolContext } from '../src/agent-tools.js';

class FakeChild extends EventEmitter {
  constructor(payloadFile) {
    super();
    this.stdout = new EventEmitter();
    this.stderr = new EventEmitter();
    this.killed = false;
    this.payloadFile = payloadFile;
    setTimeout(() => { try { fs.writeFileSync(payloadFile, 'abc123def.oast.pro\n', 'utf8'); } catch { } }, 5);
  }
  kill(sig) {
    if (this.killed) return true;
    this.killed = true;
    this.emit('exit', 0, sig || 'SIGINT');
    return true;
  }
}

test('Interactsh OOB manager + ssrf_test confirms matching callback and gates proof', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webaegis-oob-'));
  let child = null;
  const spawnImpl = (bin, args) => {
    const i = args.indexOf('-psf');
    child = new FakeChild(args[i + 1]);
    return child;
  };
  const scan = { id: 'oob_test_scan', target: 'https://target.test/', config: { target: 'https://target.test/', oob: { enabled: true, maxPayloads: 1, waitSeconds: 3 } }, findings: [], requests: [], probes: [], ssrfTests: [], oob: { tests: [], interactions: [] } };
  const mgr = new OobManager({ scan, spawnImpl, dataDir, config: { enabled: true, maxPayloads: 1, waitSeconds: 3 }, binaryPath: 'fake-interactsh', log: () => {}, emit: () => {} });
  try {
    const started = await mgr.start();
    assert.equal(started.status, 'ready');
    assert.equal(mgr.payloads.length, 1);
    let added = null;
    const httpRequest = async (req) => {
      if (String(req.url).includes('abc123def.oast.pro')) {
        const injected = new URL(req.url).searchParams.get('url') || '';
        const token = injected.split('/').pop();
        child.stdout.emit('data', Buffer.from(JSON.stringify({
          protocol: 'http', 'full-id': 'abc123def.oast.pro', 'remote-address': '203.0.113.9',
          timestamp: '2026-01-01T00:00:00Z',
          'raw-request': `GET /${token} HTTP/1.1\nHost: abc123def.oast.pro\nUser-Agent: test`,
          'raw-response': 'HTTP/1.1 200 OK',
        }) + '\n'));
      }
      return { method: req.method, url: req.url, status: 200, contentType: 'application/json', bodyPreview: '{"ok":true}', length: 11 };
    };
    const addFinding = (f) => { added = f; scan.findings.push(f); return { finding: f, merged: false }; };
    const ctx = createToolContext(scan, { id: 'assessor', name: 'Assessor' }, () => {}, addFinding, [], { oob: mgr, httpRequest, log: () => {} });
    const ssrf = JSON.parse(await ctx.run('ssrf_test', { url: 'https://target.test/api/fetch', param: 'url', location: 'query', wait_seconds: 1, reason: 'SSRF proof' }));
    assert.equal(ssrf.result, 'confirmed');
    assert.ok(ssrf.test_id);
    assert.equal(ssrf.interaction.protocol, 'http');
    const submitted = JSON.parse(await ctx.run('submit_finding', {
      title: 'SSRF via url parameter', category: 'injection', summary: 'Server fetched OOB URL', impact: 'Attacker can make the server fetch arbitrary URLs via the url parameter.',
      verified: true, oob_test_id: ssrf.test_id, evidence: { endpoint: 'https://target.test/api/fetch', file: 'tool:ssrf_test' },
      poc: 'Inject the Interactsh URL into url', remediation: 'Allowlist destinations and block internal networks.',
    }));
    assert.equal(submitted.valid_finding, true);
    assert.ok(added && added.verified === true);
    assert.equal(added.validation.method, 'oob-interactsh');
    assert.ok(added.validation.canary.includes('abc123def.oast.pro'));
  } finally {
    await mgr.close();
    try { fs.rmSync(dataDir, { recursive: true, force: true }); } catch { }
  }
});
