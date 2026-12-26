import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './store.js';
import { readZipEntries } from './skill-zip.js';
import { getPluginInstallDir } from './plugins.js';

const ID_RE = /^[a-z0-9][a-z0-9_-]{1,48}$/;
const ALLOWED_EXT = new Set(['.js', '.mjs', '.json', '.md', '.txt']);

function slug(raw) {
  const s = String(raw || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
  return s || `plugin-${Date.now().toString(36)}`;
}

function safeRel(p) {
  const parts = String(p || '').replace(/\\/g, '/').split('/').filter((x) => x && x !== '.');
  if (!parts.length) return '';
  if (parts.some((x) => x === '..' || x.includes('\0'))) throw new Error(`Unsafe plugin path: ${p}`);
  const ext = path.extname(parts[parts.length - 1]).toLowerCase();
  if (!ALLOWED_EXT.has(ext)) throw new Error(`Unsupported plugin file type: ${p}`);
  return parts.join('/');
}

function ensureInside(base, target) {
  const b = path.resolve(base);
  const t = path.resolve(target);
  if (t !== b && !t.startsWith(b + path.sep)) throw new Error('Plugin path escapes plugin directory');
  return t;
}

export function installPluginPackage({ filename = '', base64 = '', overwrite = false } = {}) {
  const raw = String(base64 || '').replace(/^data:[^,]+,/, '');
  if (!raw) throw new Error('file content (base64) is required');
  const buf = Buffer.from(raw, 'base64');
  if (!buf.length) throw new Error('Empty plugin upload');
  if (buf.length > 4 * 1024 * 1024) throw new Error('Plugin upload is too large (max 4 MB)');
  const name = String(filename || '').trim().toLowerCase();
  const installRoot = getPluginInstallDir();
  fs.mkdirSync(installRoot, { recursive: true });
  let id = '';
  let files = [];
  if (name.endsWith('.zip')) {
    const entries = readZipEntries(buf, { maxEntries: 40, maxEntryBytes: 512 * 1024, maxTotalBytes: 2 * 1024 * 1024 });
    const usable = [];
    for (const e of entries) {
      try { const rel = safeRel(e.path); if (rel) usable.push({ rel, data: e.data, raw: e.path }); } catch (err) { throw err; }
    }
    if (!usable.length) throw new Error('Zip contains no supported plugin files');
    const index = usable.find((e) => /(?:^|\/)(index\.(m?js)|plugin\.mjs)$/i.test(e.rel));
    if (!index) throw new Error('Zip must contain index.js, index.mjs or plugin.mjs');
    const dirPrefix = index.rel.includes('/') ? index.rel.slice(0, index.rel.lastIndexOf('/') + 1) : '';
    const scoped = dirPrefix ? usable.filter((e) => e.rel.startsWith(dirPrefix)) : usable;
    const folder = dirPrefix ? dirPrefix.split('/').filter(Boolean)[0] : '';
    id = slug(folder || path.basename(name, '.zip'));
    const target = ensureInside(installRoot, path.join(installRoot, id));
    if (fs.existsSync(target)) {
      if (!overwrite) throw new Error(`Plugin '${id}' already exists (set overwrite to replace it)`);
      fs.rmSync(target, { recursive: true, force: true });
    }
    fs.mkdirSync(target, { recursive: true });
    for (const e of scoped) {
      const rel = dirPrefix ? e.rel.slice(dirPrefix.length) : e.rel;
      if (!rel) continue;
      const dst = ensureInside(target, path.join(target, rel));
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.writeFileSync(dst, e.data);
      files.push(rel);
    }
    if (!files.some((f) => /^(?:index\.(m?js)|plugin\.mjs)$/i.test(f))) throw new Error('Zip index file must be at the plugin root');
  } else if (name.endsWith('.js') || name.endsWith('.mjs')) {
    id = slug(path.basename(name).replace(/\.(m?js)$/i, ''));
    const target = ensureInside(installRoot, path.join(installRoot, id));
    if (fs.existsSync(target)) {
      if (!overwrite) throw new Error(`Plugin '${id}' already exists (set overwrite to replace it)`);
      fs.rmSync(target, { recursive: true, force: true });
    }
    fs.mkdirSync(target, { recursive: true });
    fs.writeFileSync(path.join(target, 'index.js'), buf);
    files.push('index.js');
  } else {
    throw new Error('Upload a .js, .mjs or .zip plugin package');
  }
  if (!ID_RE.test(id)) throw new Error('Invalid plugin package name');
  return { id, dir: ensureInside(installRoot, path.join(installRoot, id)), files };
}

export function removePluginPackage(id) {
  const clean = String(id || '').trim();
  if (!ID_RE.test(clean)) throw new Error('Invalid plugin id');
  if (clean === 'example-jwt-inspect') throw new Error('The bundled example plugin cannot be removed');
  const root = getPluginInstallDir();
  const dir = ensureInside(root, path.join(root, clean));
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new Error('Installed plugin directory not found');
  fs.rmSync(dir, { recursive: true, force: true });
  return { ok: true, id: clean };
}

export function pluginDocs() {
  let markdown = '';
  try { markdown = fs.readFileSync(path.join(ROOT, 'PLUGIN_SDK.md'), 'utf8'); } catch { markdown = '# Plugin SDK\nDocumentation file PLUGIN_SDK.md was not found.'; }
  let example = '';
  try { example = fs.readFileSync(path.join(ROOT, 'plugins', 'example-jwt-inspect', 'index.js'), 'utf8'); } catch { }
  const template = `import { definePlugin, defineTool } from '../../src/plugin-sdk.js';\n\nexport default definePlugin({\n  id: 'my-plugin',\n  name: 'My Plugin',\n  version: '1.0.0',\n  description: 'What this plugin does.',\n  roles: ['observer', 'assessor', 'validator', 'exploiter'],\n  tools: [defineTool({\n    name: 'custom_my_tool',\n    description: 'Explain what this tool does and when to use it.',\n    parameters: { type: 'object', properties: { input: { type: 'string' } }, required: ['input'] },\n    handler: async (args, ctx) => ({ ok: true, input: args.input }),\n  })],\n});\n`;
  return { markdown, example, template };
}
