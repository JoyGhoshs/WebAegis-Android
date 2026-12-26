import test from 'node:test';
import assert from 'node:assert/strict';
import { parseScannerOutput, ingestScannerOutput } from '../src/scanner-import.js';

test('scanner import parses ffuf/gobuster/nuclei/katana outputs and dedupes', () => {
  const scan = { endpoints: [], leads: [], toolImports: [], stats: { leads: 0 } };
  const ffufOut = 'https://app.test/admin [Status: 200, Size: 120, Words: 4, Lines: 2]\nhttps://app.test/api/users [Status: 403, Size: 10, Words: 1, Lines: 1]';
  let r = ingestScannerOutput(scan, { tool: 'ffuf', output: ffufOut, target: 'https://app.test/', toolRunId: 'tr1' });
  assert.equal(r.addedEndpoints, 2);
  assert.ok(scan.endpoints.some((e) => e.url === 'https://app.test/admin' && e.status === 200));
  const gbOut = '/admin (Status: 200) [Size: 12]\n/secret (Status: 301) [Size: 0]';
  r = ingestScannerOutput(scan, { tool: 'gobuster', output: gbOut, target: 'https://app.test/base/' });
  assert.equal(r.addedEndpoints, 1, 'duplicate /admin should be deduped against target-normalized URL');
  assert.ok(scan.endpoints.some((e) => e.url === 'https://app.test/secret'));
  const nucleiOut = JSON.stringify({ 'template-id': 'exposed-env', info: { name: 'Exposed .env', severity: 'high', tags: ['exposure', 'config'], description: 'Env file exposed' }, 'matched-at': 'https://app.test/.env', 'response-status': 200 }) + '\n';
  r = ingestScannerOutput(scan, { tool: 'nuclei', output: nucleiOut, target: 'https://app.test/' });
  assert.equal(r.addedLeads, 1);
  assert.ok(scan.leads.some((l) => l.kind === 'nuclei-finding' && l.priority === 'P2' && l.evidence.endpoint === 'https://app.test/.env'));
  const katanaOut = JSON.stringify({ request: { method: 'GET', endpoint: 'https://app.test/api/orders/42' }, response: { status_code: 200 } }) + '\n';
  r = ingestScannerOutput(scan, { tool: 'katana', output: katanaOut, target: 'https://app.test/' });
  assert.equal(r.addedEndpoints, 1);
  assert.ok(scan.endpoints.some((e) => e.url === 'https://app.test/api/orders/42'));
  const parsed = parseScannerOutput('ffuf', 'http://app.test/x [Status: 200, Size: 1, Words: 1, Lines: 1]', { target: 'http://app.test/' });
  assert.equal(parsed.endpoints.length, 1);
  assert.equal(parsed.format, 'text');
});
