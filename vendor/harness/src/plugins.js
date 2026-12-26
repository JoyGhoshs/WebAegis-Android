import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './store.js';

const DEFAULT_ROLES = ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'developer', 'reviewer', 'static-analyst'];
const NAME_RE = /^[a-z][a-z0-9_]{2,49}$/;
const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9_-]{1,48}$/;

let state = { plugins: [], tools: new Map(), errors: [], dirs: [], loadedAt: '' };
let loadCounter = 0;

function normalizeRoles(raw) {
  const list = Array.isArray(raw) ? raw.map((r) => String(r || '').toLowerCase().trim()).filter((r) => DEFAULT_ROLES.includes(r)) : [];
  return list.length ? [...new Set(list)] : [...DEFAULT_ROLES];
}

function normalizeParameters(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return { type: 'object', properties: {} };
  return { type: 'object', ...p, properties: p.properties && typeof p.properties === 'object' && !Array.isArray(p.properties) ? p.properties : {} };
}

export function getPluginInstallDir() {
  return pluginDirs()[0] || path.join(ROOT, 'plugins');
}

function pluginDirs(customDirs) {
  if (Array.isArray(customDirs) && customDirs.length) return customDirs.map((d) => path.resolve(String(d))).filter(Boolean);
  const env = String(process.env.WEBAEGIS_PLUGIN_DIRS || '').trim();
  if (env) return env.split(/[;,]/).map((d) => path.resolve(d.trim())).filter(Boolean);
  return [path.join(ROOT, 'plugins')];
}

function candidateFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const ent of entries) {
    if (ent.name.startsWith('.') || ent.name.startsWith('_')) continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      for (const f of ['index.js', 'index.mjs', 'plugin.mjs']) {
        const p = path.join(full, f);
        if (fs.existsSync(p) && fs.statSync(p).isFile()) { out.push(p); break; }
      }
    } else if (ent.isFile() && /\.(m?js)$/i.test(ent.name)) {
      out.push(full);
    }
  }
  return out;
}

export async function loadPlugins({ dirs, reserved = new Set(), skip = false } = {}) {
  if (skip) {
    state = { plugins: [], tools: new Map(), errors: [], dirs: [], loadedAt: new Date().toISOString() };
    return { plugins: [], toolNames: [], errors: [], dirs: [] };
  }
  const searchDirs = pluginDirs(dirs);
  const next = { plugins: [], tools: new Map(), errors: [], dirs: searchDirs, loadedAt: new Date().toISOString() };
  const reservedSet = new Set([...reserved].map((x) => String(x).toLowerCase()));
  for (const dir of searchDirs) {
    for (const file of candidateFiles(dir)) {
      try {
        loadCounter++;
        const url = `${pathToFileURL(file).href}?v=${Date.now()}_${loadCounter}`;
        const mod = await import(url);
        const spec = mod?.default || mod?.plugin || mod;
        if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw new Error('module must export a plugin object');
        if (Number(spec.apiVersion || 1) !== 1) throw new Error(`unsupported plugin apiVersion=${spec.apiVersion}`);
        const fallbackId = path.basename(path.dirname(file));
        const id = String(spec.id || fallbackId || '').toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 48);
        if (!PLUGIN_ID_RE.test(id)) throw new Error('invalid plugin id');
        if (next.plugins.some((p) => p.id === id)) throw new Error(`duplicate plugin id '${id}'`);
        const tools = [];
        const rawTools = Array.isArray(spec.tools) ? spec.tools : [];
        for (const t of rawTools) {
          if (!t || typeof t !== 'object') throw new Error('tool must be an object');
          const name = String(t.name || '').trim();
          if (!NAME_RE.test(name)) throw new Error(`invalid tool name '${name}' (use lowercase letters, numbers, underscores)`);
          if (reservedSet.has(name.toLowerCase()) || next.tools.has(name)) throw new Error(`tool name '${name}' is reserved or duplicate`);
          if (typeof t.handler !== 'function') throw new Error(`tool '${name}' handler must be a function`);
          const description = String(t.description || '').trim().slice(0, 1200);
          if (!description) throw new Error(`tool '${name}' needs a description`);
          tools.push({
            name,
            description,
            parameters: normalizeParameters(t.parameters),
            handler: t.handler,
            timeoutMs: Math.min(Math.max(1000, Number(t.timeoutMs) || 30000), 120000),
          });
          reservedSet.add(name.toLowerCase());
        }
        if (!tools.length) throw new Error('plugin has no valid tools');
        const plugin = {
          id,
          name: String(spec.name || id).slice(0, 100),
          version: String(spec.version || '0.1.0').slice(0, 40),
          description: String(spec.description || '').slice(0, 800),
          author: String(spec.author || '').slice(0, 100),
          homepage: String(spec.homepage || '').slice(0, 300),
          roles: normalizeRoles(spec.roles),
          dir: path.dirname(file),
          file,
          tools,
          loadedAt: next.loadedAt,
        };
        next.plugins.push(plugin);
        for (const tool of tools) next.tools.set(tool.name, { plugin, tool });
      } catch (e) {
        next.errors.push({ file, error: String(e.message || e).slice(0, 300) });
      }
    }
  }
  state = next;
  return {
    plugins: listPlugins(),
    toolNames: [...state.tools.keys()],
    errors: [...state.errors],
    dirs: [...state.dirs],
  };
}

export function listPlugins() {
  return state.plugins.map((p) => ({
    id: p.id, name: p.name, version: p.version, description: p.description, author: p.author, homepage: p.homepage,
    roles: [...p.roles], dir: p.dir, file: p.file, loadedAt: p.loadedAt,
    tools: p.tools.map((t) => ({ name: t.name, description: t.description, parameters: t.parameters })),
  }));
}

export function getPluginSchemas() {
  return state.plugins.flatMap((p) => p.tools.map((t) => ({ name: t.name, description: t.description, parameters: t.parameters })));
}

export function getPluginToolNames() {
  return [...state.tools.keys()];
}

export function getPluginTool(name) {
  return state.tools.get(String(name || '')) || null;
}

export function pluginErrors() {
  return [...state.errors];
}

export function pluginDirsInfo() {
  return [...state.dirs];
}

export async function runPluginTool(name, args = {}, ctx = {}) {
  const entry = state.tools.get(String(name || ''));
  if (!entry) throw new Error(`Unknown plugin tool '${name}'.`);
  const timeoutMs = entry.tool.timeoutMs || 30000;
  let timer;
  try {
    const result = await Promise.race([
      Promise.resolve(entry.tool.handler(args && typeof args === 'object' ? args : {}, ctx)),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`Plugin tool '${name}' timed out after ${Math.round(timeoutMs / 1000)}s`)), timeoutMs); }),
    ]);
    return result;
  } finally {
    if (timer) clearTimeout(timer);
  }
}
