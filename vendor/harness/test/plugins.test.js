import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { installPluginPackage, removePluginPackage, pluginDocs } from '../src/plugin-packages.js';

test('custom tool plugin SDK loads, exposes schemas/roles and executes handlers', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'webaegis-plugin-'));
  const pluginDir = path.join(dir, 'demo-plugin');
  fs.mkdirSync(pluginDir, { recursive: true });
  const sdkUrl = pathToFileURL(path.resolve('src/plugin-sdk.js')).href;
  fs.writeFileSync(path.join(pluginDir, 'index.js'), `
    import { definePlugin, defineTool } from ${JSON.stringify(sdkUrl)};
    export default definePlugin({
      id: 'demo-plugin',
      name: 'Demo Plugin',
      version: '1.0.0',
      roles: ['observer', 'assessor'],
      tools: [defineTool({
        name: 'custom_double_input',
        description: 'Return double the provided number.',
        parameters: { type: 'object', properties: { value: { type: 'number' } }, required: ['value'] },
        handler: async (args, ctx) => ({ doubled: Number(args.value) * 2, role: ctx.agentRole.id }),
      })],
    });
  `, 'utf8');
  process.env.WEBAEGIS_PLUGIN_DIRS = dir;
  try {
    const mod = await import('../src/agent-tools.js?plugin_test=' + Date.now());
    const list = mod.pluginStatus();
    assert.ok(list.plugins.some((p) => p.id === 'demo-plugin'));
    assert.ok(mod.TOOL_SCHEMAS.some((t) => t.name === 'custom_double_input'));
    assert.ok(mod.ALLOWED_TOOLS.observer.includes('custom_double_input'));
    assert.ok(mod.ALLOWED_TOOLS.assessor.includes('custom_double_input'));
    assert.ok(!mod.ALLOWED_TOOLS.validator.includes('custom_double_input'), 'role restriction respected');
    const scan = { id: 'p1', config: { target: 'https://target.test/' }, findings: [], candidates: [], leads: [] };
    const ctx = mod.createToolContext(scan, { id: 'observer', name: 'Observer' }, () => {}, (f) => ({ finding: f, merged: false }), [], { log: () => {} });
    const out = await ctx.run('custom_double_input', { value: 21 });
    assert.match(out, /42/);
    assert.match(out, /observer/);
  } finally {
    delete process.env.WEBAEGIS_PLUGIN_DIRS;
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { }
  }
});

test('plugin package upload installs and removes a JS plugin', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'webaegis-plugin-install-'));
  process.env.WEBAEGIS_PLUGIN_DIRS = dir;
  try {
    const source = `export default {\n  id: 'uploaded-demo', name: 'Uploaded Demo', version: '1.0.0',\n  tools: [{ name: 'custom_uploaded_tool', description: 'Uploaded test tool', parameters: { type: 'object', properties: {} }, handler: async () => ({ ok: true }) }]\n};\n`;
    const installed = installPluginPackage({ filename: 'uploaded-demo.js', base64: Buffer.from(source).toString('base64') });
    assert.equal(installed.id, 'uploaded-demo');
    assert.ok(fs.existsSync(path.join(dir, 'uploaded-demo', 'index.js')));
    assert.throws(() => installPluginPackage({ filename: 'uploaded-demo.js', base64: Buffer.from(source).toString('base64') }), /already exists/);
    const removed = removePluginPackage('uploaded-demo');
    assert.equal(removed.ok, true);
    assert.ok(!fs.existsSync(path.join(dir, 'uploaded-demo')));
    const docs = pluginDocs();
    assert.match(docs.markdown, /Custom Tool Plugin SDK/);
    assert.match(docs.template, /definePlugin/);
  } finally {
    delete process.env.WEBAEGIS_PLUGIN_DIRS;
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { }
  }
});

test('default example plugin is loaded and runs', async () => {
  const mod = await import('../src/agent-tools.js?example_test=' + Date.now());
  assert.ok(mod.TOOL_SCHEMAS.some((t) => t.name === 'custom_jwt_inspect'));
  const scan = { id: 'p2', config: { target: 'https://target.test/' }, findings: [], candidates: [], leads: [] };
  const ctx = mod.createToolContext(scan, { id: 'assessor', name: 'Assessor' }, () => {}, (f) => ({ finding: f, merged: false }), [], { log: () => {} });
  const token = 'eyJhbGciOiJIUzI1NiJ9.' + Buffer.from(JSON.stringify({ role: 'admin', sub: '1' })).toString('base64url') + '.sig';
  const out = await ctx.run('custom_jwt_inspect', { token });
  assert.match(out, /admin/);
  assert.match(out, /signatureVerified/);
});
