import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readZipEntries } from './skill-zip.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUILTIN_SKILLS_DIR = path.resolve(__dirname, '..', 'skills');
const DEFAULT_USER_SKILLS_DIR = path.resolve(__dirname, '..', 'data', 'skills');
const ALL_ROLES = ['coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'developer', 'reviewer', 'static-analyst', 'judge'];
const SKILL_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const TEXT_EXT = /\.(md|markdown|txt|json|ya?ml|csv)$/i;
let cache = null;

function userSkillsDir() {
  return path.resolve(process.env.WEBAEGIS_SKILLS_DIR || DEFAULT_USER_SKILLS_DIR);
}

export function reloadSkills() { cache = null; }

function loadFromDir(root, source) {
  const map = new Map();
  try {
    if (!fs.existsSync(root)) return map;
    for (const name of fs.readdirSync(root)) {
      const dir = path.join(root, name);
      try {
        if (!fs.statSync(dir).isDirectory()) continue;
        const manifestFile = path.join(dir, 'manifest.json');
        const checksFile = path.join(dir, 'checks.json');
        if (!fs.existsSync(manifestFile)) continue;
        const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
        if (!manifest.id || manifest.id !== name || !SKILL_ID_RE.test(manifest.id)) continue;
        let checks = {};
        try { checks = JSON.parse(fs.readFileSync(checksFile, 'utf8')); } catch { checks = {}; }
        let content = '';
        try { content = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8'); } catch { content = ''; }
        map.set(manifest.id, { manifest: { ...manifest, source: manifest.source || (source === 'custom' ? 'custom' : 'builtin') }, checks, content, dir, source });
      } catch { /* skip invalid skill */ }
    }
  } catch { /* no skills dir */ }
  return map;
}

function loadAll() {
  if (cache) return cache;
  const map = loadFromDir(BUILTIN_SKILLS_DIR, 'builtin');
  for (const [id, entry] of loadFromDir(userSkillsDir(), 'custom')) if (!map.has(id)) map.set(id, entry);
  cache = map;
  return cache;
}

function clampArr(v, limit = 12, maxLen = 500) {
  const arr = Array.isArray(v) ? v : (typeof v === 'string' && v.trim() ? v.split(/[,;\n]/) : []);
  return arr.map((x) => String(x ?? '').trim()).filter(Boolean).slice(0, limit).map((x) => x.slice(0, maxLen));
}

function slugify(input) {
  let s = String(input || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').replace(/-{2,}/g, '-').slice(0, 64);
  if (!s) s = 'custom-skill';
  if (s.length < 2) s = `${s}-skill`;
  return s;
}

function unquote(v) {
  let s = String(v ?? '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) s = s.slice(1, -1);
  return s.replace(/\\n/g, '\n').trim();
}

function parseInlineList(v) {
  const s = String(v || '').trim();
  if (!s) return [];
  if (s.startsWith('[') && s.endsWith(']')) {
    try { const parsed = JSON.parse(s); if (Array.isArray(parsed)) return parsed.map(String); } catch { }
    return s.slice(1, -1).split(',').map((x) => unquote(x)).filter(Boolean);
  }
  if (s.includes(',')) return s.split(',').map((x) => unquote(x)).filter(Boolean);
  return [unquote(s)];
}

export function parseFrontmatter(markdown) {
  const raw = String(markdown || '').replace(/^\uFEFF/, '');
  const m = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
  if (!m) return { data: {}, body: raw };
  const lines = m[1].split(/\r?\n/);
  const data = {};
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const kv = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    let val = kv[2].trim();
    if (/^[>|][+-]?$/.test(val)) {
      const parts = [];
      while (i + 1 < lines.length && (/^\s+/.test(lines[i + 1]) || !lines[i + 1].trim())) { i++; if (lines[i].trim()) parts.push(lines[i].trim()); }
      data[key] = val.startsWith('>') ? parts.join(' ') : parts.join('\n');
      continue;
    }
    if (!val) {
      const arr = [];
      while (i + 1 < lines.length && /^\s*-\s+/.test(lines[i + 1])) { i++; arr.push(unquote(lines[i].replace(/^\s*-\s+/, ''))); }
      if (arr.length) { data[key] = arr; continue; }
      data[key] = '';
      continue;
    }
    if (['roles', 'targets', 'tags', 'tools', 'sources', 'workflow', 'evidence', 'reject'].includes(key)) data[key] = parseInlineList(val);
    else data[key] = unquote(val);
  }
  return { data, body: raw.slice(m[0].length) };
}

function markdownSections(body) {
  const sections = [];
  const lines = String(body || '').split(/\r?\n/);
  let cur = null;
  for (const line of lines) {
    const h = line.match(/^#{1,4}\s+(.+?)\s*#*\s*$/);
    if (h) { cur = { title: h[1].trim(), lines: [] }; sections.push(cur); continue; }
    if (cur) cur.lines.push(line);
  }
  return sections;
}

function listItems(lines, limit = 14, maxLen = 420) {
  const out = [];
  for (const line of lines) {
    const t = line.trim();
    if (!t || /^```/.test(t)) continue;
    const m = t.match(/^(?:[-*+]|\d+[.)])\s+(.+)$/);
    if (!m) continue;
    const item = m[1].replace(/`/g, '').replace(/\s+/g, ' ').trim();
    if (item.length < 6) continue;
    out.push(item.slice(0, maxLen));
    if (out.length >= limit) break;
  }
  return out;
}

function sectionItems(body, patterns, limit = 12) {
  for (const sec of markdownSections(body)) {
    if (!patterns.some((re) => re.test(sec.title))) continue;
    const items = listItems(sec.lines, limit);
    if (items.length) return items;
    const plain = sec.lines.map((l) => l.trim()).filter((l) => l && !l.startsWith('```') && !l.startsWith('|')).slice(0, limit).map((l) => l.slice(0, 420));
    if (plain.length) return plain;
  }
  return [];
}

function inferRoles(raw) {
  const list = Array.isArray(raw) ? raw : (typeof raw === 'string' && raw.trim() ? raw.split(/[,\s]+/) : []);
  return [...new Set(list.map((r) => String(r || '').trim().toLowerCase()).filter((r) => ALL_ROLES.includes(r)))];
}

function buildManifestFromMarkdown(markdown, { fallbackId = '', origin = '', sourceUrl = '' } = {}) {
  const { data, body } = parseFrontmatter(markdown);
  const heading = (String(body).match(/^#\s+(.+)$/m) || [])[1] || '';
  const firstPara = String(body).split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith('#') && !l.startsWith('---') && !l.startsWith('```') && !l.startsWith('-')) || '';
  const name = String(data.name || data.title || heading || fallbackId || 'Custom Skill').trim().slice(0, 120);
  const id = slugify(data.id || fallbackId || name);
  if (!SKILL_ID_RE.test(id)) throw new Error('Skill id must use lowercase letters, numbers, dashes or underscores (2-64 chars)');
  const description = String(data.description || firstPara || name).replace(/\s+/g, ' ').trim().slice(0, 900);
  const roles = inferRoles(data.roles);
  const targets = clampArr(data.targets || ['web', 'api'], 6, 40);
  let tags = clampArr(data.tags, 12, 40);
  if (!tags.length) {
    const words = `${id} ${description}`.toLowerCase().match(/[a-z][a-z0-9-]{3,}/g) || [];
    tags = [...new Set(words.filter((w) => !['skill', 'using', 'when', 'with', 'from', 'this', 'that', 'your', 'for', 'the', 'and', 'use', 'test', 'testing', 'complete', 'workflow', 'guide', 'security'].includes(w)))].slice(0, 8);
  }
  let workflow = Array.isArray(data.workflow) ? clampArr(data.workflow, 16, 420) : sectionItems(body, [/workflow/i, /how to (run|use|test)/i, /testing (steps|process)/i, /methodology/i, /hunt/i, /steps/i, /procedure/i, /playbook/i, /usage/i], 16);
  if (!workflow.length) workflow = listItems(String(body).split(/\r?\n/), 14);
  if (!workflow.length) workflow = ['Read this skill completely before acting.', 'Use the concrete techniques and safety rules in SKILL.md with the available WebAegis tools.', 'Record executed attempts and proof artifacts; call skill_validate before submitting candidates/findings.'];
  let evidence = Array.isArray(data.evidence) ? clampArr(data.evidence, 12, 360) : sectionItems(body, [/required evidence/i, /evidence/i, /proof/i, /output/i, /validation/i], 12);
  if (!evidence.length) evidence = ['Exact endpoint/path or artifact reference for the observed behaviour', 'Executed request/browser/tool evidence showing the claimed behaviour or marker', 'Before/after or baseline comparison where relevant; masked secrets/PII only'];
  let reject = Array.isArray(data.reject) ? clampArr(data.reject, 12, 360) : sectionItems(body, [/reject/i, /suppress/i, /avoid/i, /false positive/i, /downgrade/i, /don.?t report/i, /rules/i], 12);
  if (!reject.length) reject = ['Speculative or untested claims without executed evidence', 'Out-of-scope targets or destructive actions', 'Duplicates or hygiene-only observations without realistic impact'];
  const sourceLabel = origin || (sourceUrl ? `uploaded:${sourceUrl}` : 'user-supplied skill');
  const sources = clampArr(data.sources, 8, 260);
  if (sourceLabel) sources.unshift(sourceLabel);
  return {
    id, name, version: String(data.version || '1.0.0').slice(0, 30), description, roles,
    targets: targets.length ? targets : ['web', 'api'], tags,
    tools: clampArr(data.tools || ['http_request', 'browser_*', 'shell_run', 'tool_run', 'skill_validate', 'submit_candidate', 'submit_finding'], 20, 80),
    outputs: ['candidate', 'finding', 'proof_artifact'],
    safety: { maskSecrets: true, noDestructive: true, authorizedScopeOnly: true },
    sources, workflow, evidence, reject, fullContent: true,
  };
}

function normalizeChecks(raw, id) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const checks = { id };
  for (const k of ['requiredEvidence', 'proof', 'rejectKeywords', 'rejectPatterns']) {
    const arr = clampArr(src[k], 20, 200);
    if (arr.length) checks[k] = arr;
  }
  for (const k of ['requireTwoAccount', 'requirePocReview', 'requireCveReview']) if (src[k] === true) checks[k] = true;
  if (!checks.requiredEvidence?.length) checks.requiredEvidence = ['endpointOrAsset'];
  if (checks.requiredEvidence.includes('cveReview') && !checks.requireCveReview) checks.requireCveReview = true;
  return checks;
}

function normalizeManifest(raw, fallbackId, origin = '') {
  const id = slugify(raw?.id || fallbackId);
  if (!SKILL_ID_RE.test(id)) throw new Error('Invalid skill id');
  const name = String(raw?.name || id).trim().slice(0, 120);
  const description = String(raw?.description || 'Imported skill').replace(/\s+/g, ' ').trim().slice(0, 900);
  return {
    id, name, version: String(raw?.version || '1.0.0').slice(0, 30), description,
    roles: inferRoles(raw?.roles), targets: clampArr(raw?.targets || ['web', 'api'], 8, 40), tags: clampArr(raw?.tags, 16, 40),
    tools: clampArr(raw?.tools || ['http_request', 'browser_*', 'shell_run', 'tool_run', 'skill_validate'], 24, 80),
    outputs: clampArr(raw?.outputs || ['candidate', 'finding', 'proof_artifact'], 8, 60),
    safety: { maskSecrets: true, noDestructive: true, authorizedScopeOnly: true },
    sources: [...new Set([...(origin ? [origin] : []), ...clampArr(raw?.sources, 8, 260)])],
    workflow: clampArr(raw?.workflow, 20, 500), evidence: clampArr(raw?.evidence, 14, 420), reject: clampArr(raw?.reject, 14, 420),
    fullContent: raw?.fullContent !== false, origin: String(raw?.origin || origin || '').slice(0, 260),
    imported: Boolean(raw?.imported || origin), importedAt: raw?.importedAt || new Date().toISOString(),
  };
}

function sanitizeEntryPath(p) {
  const s = String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!s || s.startsWith('/') || /^[A-Za-z]:/.test(s) || s.split('/').some((seg) => seg === '..' || seg === '')) return '';
  return s;
}

function writeCustomSkill({ id, manifest, checks, skillMarkdown, extraFiles = [], origin = '' }) {
  if (!SKILL_ID_RE.test(id)) throw new Error(`Invalid skill id '${id}'`);
  const userDir = userSkillsDir();
  const dir = path.join(userDir, id);
  const resolved = path.resolve(dir);
  if (!resolved.startsWith(path.resolve(userDir) + path.sep)) throw new Error('Invalid skill path');
  fs.mkdirSync(userDir, { recursive: true });
  fs.rmSync(resolved, { recursive: true, force: true });
  fs.mkdirSync(resolved, { recursive: true });
  fs.writeFileSync(path.join(resolved, 'SKILL.md'), String(skillMarkdown || ''), 'utf8');
  fs.writeFileSync(path.join(resolved, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(resolved, 'checks.json'), JSON.stringify(checks, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(resolved, 'meta.json'), JSON.stringify({ id, origin: String(origin || '').slice(0, 300), installedAt: new Date().toISOString() }, null, 2) + '\n', 'utf8');
  for (const f of extraFiles || []) {
    const rel = sanitizeEntryPath(f.path);
    if (!rel || !TEXT_EXT.test(rel)) continue;
    const target = path.resolve(resolved, rel);
    if (!target.startsWith(resolved + path.sep)) continue;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, f.data);
  }
  reloadSkills();
  return { ...manifest, checks };
}

export function installSkillMarkdown(markdown, { overwrite = false, origin = 'pasted in Settings', sourceUrl = '' } = {}) {
  const text = String(markdown || '').replace(/\r\n/g, '\n');
  if (text.length < 20) throw new Error('Skill markdown is too short');
  if (text.length > 220000) throw new Error('Skill markdown is too large (max 220 KB)');
  if (!/^---\s*\n[\s\S]*?\n---\s*\n/.test(text) && !/^#\s+\S/m.test(text)) throw new Error('Skill markdown must include YAML frontmatter (--- name/description ---) and a markdown body');
  const generated = buildManifestFromMarkdown(text, { origin: sourceUrl ? `${origin} (${sourceUrl})` : origin, sourceUrl });
  const existingStatic = loadFromDir(BUILTIN_SKILLS_DIR, 'builtin').has(generated.id);
  if (existingStatic) throw new Error(`Skill id '${generated.id}' conflicts with a built-in skill. Choose another name/id.`);
  const existingCustom = loadAll().get(generated.id);
  if (existingCustom && existingCustom.source === 'custom' && !overwrite) throw new Error(`Skill '${generated.id}' already exists. Enable overwrite or delete it first.`);
  if (existingCustom && existingCustom.source !== 'custom') throw new Error(`Skill id '${generated.id}' conflicts with a built-in skill.`);
  const manifest = normalizeManifest(generated, generated.id, generated.sources[0] || origin);
  manifest.origin = generated.sources[0] || origin;
  manifest.imported = true;
  manifest.fullContent = true;
  const checks = normalizeChecks({ requiredEvidence: ['endpointOrAsset'] }, manifest.id);
  return writeCustomSkill({ id: manifest.id, manifest, checks, skillMarkdown: text, origin: manifest.origin || origin });
}

export function installSkillZip(input, { filename = 'skills.zip', overwrite = false, origin = 'zip upload in Settings' } = {}) {
  const entries = readZipEntries(input, { maxEntries: 200, maxEntryBytes: 1024 * 1024, maxTotalBytes: 6 * 1024 * 1024 });
  const files = [];
  for (const e of entries) {
    const p = sanitizeEntryPath(e.path);
    if (!p || /^__MACOSX\//i.test(p) || /(^|\/)\.DS_Store$/.test(p)) continue;
    files.push({ path: p, data: e.data });
  }
  const skillFiles = files.filter((f) => /(^|\/)SKILL\.md$/i.test(f.path));
  if (!skillFiles.length) {
    const mds = files.filter((f) => /\.(md|markdown)$/i.test(f.path));
    if (mds.length === 1) {
      const out = installSkillMarkdown(mds[0].data.toString('utf8'), { overwrite, origin: `${origin} (${filename})` });
      return { installed: [out], errors: [] };
    }
    throw new Error('Zip must contain at least one SKILL.md (at root or inside a skill folder)');
  }
  const installed = [];
  const errors = [];
  const usedDirs = new Set();
  for (const sf of skillFiles) {
    const root = sf.path.includes('/') ? sf.path.slice(0, sf.path.lastIndexOf('/') + 1) : '';
    if (usedDirs.has(root)) continue;
    usedDirs.add(root);
    try {
      const group = files.filter((f) => root ? f.path.startsWith(root) : !f.path.includes('/'));
      const rel = (p) => (root ? p.slice(root.length) : p);
      const mdText = sf.data.toString('utf8');
      const manifestEntry = group.find((f) => rel(f.path).toLowerCase() === 'manifest.json');
      const checksEntry = group.find((f) => rel(f.path).toLowerCase() === 'checks.json');
      let manifest;
      let checks;
      let originLabel = origin;
      if (manifestEntry) {
        let rawManifest;
        try { rawManifest = JSON.parse(manifestEntry.data.toString('utf8')); } catch { throw new Error('manifest.json is not valid JSON'); }
        const derived = buildManifestFromMarkdown(mdText, { fallbackId: rawManifest.id || '', origin: `${origin} (${filename})` });
        manifest = normalizeManifest({ ...derived, ...rawManifest, id: rawManifest.id || derived.id, name: rawManifest.name || derived.name, description: rawManifest.description || derived.description, workflow: rawManifest.workflow || derived.workflow, evidence: rawManifest.evidence || derived.evidence, reject: rawManifest.reject || derived.reject, fullContent: true, imported: true }, rawManifest.id || derived.id, `${origin} (${filename})`);
        originLabel = manifest.origin;
      } else {
        const derived = buildManifestFromMarkdown(mdText, { origin: `${origin} (${filename})` });
        manifest = normalizeManifest(derived, derived.id, derived.sources[0] || origin);
        manifest.origin = derived.sources[0] || origin;
      }
      let rawChecks = null;
      if (checksEntry) { try { rawChecks = JSON.parse(checksEntry.data.toString('utf8')); } catch { throw new Error('checks.json is not valid JSON'); } }
      checks = normalizeChecks(rawChecks || { requiredEvidence: ['endpointOrAsset'] }, manifest.id);
      if (loadFromDir(BUILTIN_SKILLS_DIR, 'builtin').has(manifest.id)) throw new Error(`Skill id '${manifest.id}' conflicts with a built-in skill`);
      const existing = loadAll().get(manifest.id);
      if (existing && existing.source === 'custom' && !overwrite) throw new Error(`Skill '${manifest.id}' already exists. Enable overwrite or delete it first.`);
      const extra = group.filter((f) => {
        const r = rel(f.path);
        return r && !/^(manifest\.json|checks\.json|SKILL\.md)$/i.test(r) && TEXT_EXT.test(r);
      }).map((f) => ({ path: rel(f.path), data: f.data }));
      installed.push(writeCustomSkill({ id: manifest.id, manifest, checks, skillMarkdown: mdText, extraFiles: extra, origin: originLabel }));
    } catch (e) {
      errors.push({ folder: root || '.', error: String(e.message || e) });
    }
  }
  if (!installed.length) throw new Error(errors.length ? errors.map((e) => `${e.folder}: ${e.error}`).join('; ') : 'No installable skills found in zip');
  return { installed, errors };
}

export function compileSkillMarkdown(markdown, { fallbackId = '', origin = '', sourceUrl = '', checks = null } = {}) {
  const generated = buildManifestFromMarkdown(markdown, { fallbackId, origin: sourceUrl ? `${origin} (${sourceUrl})` : origin, sourceUrl });
  const manifest = normalizeManifest(generated, generated.id, generated.sources[0] || origin);
  manifest.origin = generated.sources[0] || origin;
  manifest.imported = true;
  manifest.fullContent = true;
  return { manifest, checks: normalizeChecks(checks || { requiredEvidence: ['endpointOrAsset'] }, manifest.id) };
}

export function deleteCustomSkill(id) {
  const sid = String(id || '').trim();
  if (!SKILL_ID_RE.test(sid)) throw new Error('Invalid skill id');
  if (loadFromDir(BUILTIN_SKILLS_DIR, 'builtin').has(sid)) throw new Error('Built-in skills cannot be deleted');
  const userDir = userSkillsDir();
  const dir = path.resolve(userDir, sid);
  if (!dir.startsWith(path.resolve(userDir) + path.sep) || !fs.existsSync(dir)) throw new Error(`Custom skill '${sid}' not found`);
  fs.rmSync(dir, { recursive: true, force: true });
  reloadSkills();
  return true;
}

export function skillPackageFiles(id) {
  const s = getSkill(id);
  if (!s) return [];
  const out = [];
  for (const name of fs.readdirSync(s.dir)) {
    if (!TEXT_EXT.test(name)) continue;
    try { out.push({ path: name, contents: fs.readFileSync(path.join(s.dir, name), 'utf8') }); } catch { }
  }
  return out;
}

export function listSkills({ role = '', target = '', tag = '' } = {}) {
  const out = [];
  for (const { manifest, source } of loadAll().values()) {
    if (role && Array.isArray(manifest.roles) && manifest.roles.length && !manifest.roles.includes(role)) continue;
    if (target && Array.isArray(manifest.targets) && !manifest.targets.includes(target)) continue;
    if (tag && !(manifest.tags || []).includes(tag)) continue;
    out.push({
      id: manifest.id, name: manifest.name, version: manifest.version || '1.0.0', description: manifest.description || '',
      roles: manifest.roles || [], targets: manifest.targets || [], tags: manifest.tags || [], sources: manifest.sources || [],
      checks: manifest.checks || {}, source, custom: source === 'custom', origin: manifest.origin || '',
      imported: Boolean(manifest.imported), installedAt: manifest.importedAt || '',
      reportCount: Number(manifest.reportCount) || 0,
    });
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

export function getSkill(id) {
  return loadAll().get(String(id || '').trim()) || null;
}

export function formatSkillCatalog(skills = listSkills()) {
  return skills.map((s) => `- ${s.id} - ${String(s.description || '').slice(0, 140)}${s.custom ? ' [custom]' : ''}`).join('\n');
}

export function formatSkillFile(id, file, { query = '', offset = 0, limit = 120 } = {}) {
  const s = getSkill(id);
  if (!s) return '';
  const rel = sanitizeEntryPath(file);
  if (!rel || !TEXT_EXT.test(rel)) return '';
  const base = path.resolve(s.dir);
  const target = path.resolve(base, rel);
  if (!target.startsWith(base + path.sep) || !fs.existsSync(target)) return '';
  let lines;
  try { lines = fs.readFileSync(target, 'utf8').split(/\r?\n/); } catch { return ''; }
  const total = lines.length;
  const q = String(query || '').trim().toLowerCase();
  if (q) {
    lines = lines.filter((l) => l.toLowerCase().includes(q));
    const max = Math.min(Math.max(1, Number(limit) || 120), 400);
    const shown = lines.slice(0, max);
    const head = `SKILL FILE ${s.manifest.id}/${rel} (query "${String(query).trim()}"): ${lines.length} match(es) of ${total} lines${lines.length > shown.length ? `; showing first ${shown.length}` : ''}`;
    return [head, '', ...shown, '', lines.length > shown.length ? 'Refine the query or add a more specific keyword to narrow results.' : 'End of matches.'].join('\n');
  }
  const lim = Math.min(Math.max(1, Number(limit) || 120), 400);
  const start = Math.min(Math.max(0, Number(offset) || 0), Math.max(0, total - 1));
  const shown = lines.slice(start, start + lim);
  const end = start + shown.length;
  const head = `SKILL FILE ${s.manifest.id}/${rel} (lines ${start + 1}-${end} of ${total})${end < total ? ` — next offset ${end}` : ''}`;
  return [head, '', ...shown, '', end < total ? `Use offset=${end} to read more or query="..." to search this file.` : 'End of file.'].join('\n');
}

export function formatSkill(id) {
  const s = getSkill(id);
  if (!s) return '';
  const m = s.manifest;
  const lines = [
    `SKILL ${m.id} - ${m.name} (v${m.version || '1.0.0'})${s.source === 'custom' ? ' [custom]' : ''}`,
    m.description || '',
    `roles: ${(m.roles || []).join(', ') || 'all roles'} | targets: ${(m.targets || []).join(', ')} | tags: ${(m.tags || []).join(', ')}`,
    '',
    'WORKFLOW:',
    ...(m.workflow || []).map((w, i) => `${i + 1}. ${w}`),
    '',
    'REQUIRED EVIDENCE:',
    ...(m.evidence || []).map((w) => `- ${w}`),
    '',
    'REJECT / SUPPRESS:',
    ...(m.reject || []).map((w) => `- ${w}`),
    '',
    `CHECKS: ${JSON.stringify(s.checks || {})}`,
  ];
  const refFiles = [];
  try {
    for (const f of fs.readdirSync(s.dir)) {
      if (/^(manifest|checks|meta)\.json$/i.test(f) || /^SKILL\.md$/i.test(f)) continue;
      if (TEXT_EXT.test(f)) refFiles.push(f);
    }
  } catch { }
  if (refFiles.length) lines.push('', `REFERENCE FILES: ${refFiles.join(', ')} (search with skill_read {id:"${m.id}", file:"${refFiles[0]}", query:"..."})`);
  if ((s.source === 'custom' || m.fullContent) && s.content) lines.push('', 'SKILL.MD CONTENT (follow this reference):', s.content.slice(0, 14000));
  lines.push('', 'Call skill_validate with skillId before submit_candidate/submit_finding; cite the skill id and evidence refs.');
  return lines.join('\n');
}

export function applySkill(id, { role = '', target = '' } = {}) {
  const s = getSkill(id);
  if (!s) throw new Error(`Unknown skill '${id}'. Use skill_list to see available skills.`);
  const m = s.manifest;
  if (role && Array.isArray(m.roles) && m.roles.length && !m.roles.includes(role)) throw new Error(`Skill '${id}' is not assigned to role '${role}'. Allowed roles: ${m.roles.join(', ')}`);
  return {
    skillId: m.id, name: m.name, description: m.description, workflow: m.workflow || [], requiredEvidence: m.evidence || [], reject: m.reject || [],
    checks: s.checks || {}, tools: m.tools || [], sources: m.sources || [],
    instruction: `Apply skill '${m.id}' to the current evidence. Use the workflow and produce only evidence-backed candidates/findings; call skill_validate before submission.`,
  };
}

export function skillsForScan(scan = {}) {
  const ids = new Set(['recon-coverage-surface', 'candidate-triage-accuracy', 'h1-reports-index']);
  const endpoints = scan.endpoints || [];
  const apiSamples = scan.apiSamples || [];
  const tech = scan.techProfile || {};
  const hasApi = endpoints.some((e) => e.kind === 'api' || /\/api\b|\/v\d\//i.test(e.url || '')) || apiSamples.length > 0;
  if (hasApi) ids.add('hunt-idor-bola');
  if (hasApi || endpoints.some((e) => /graphql/i.test(e.url || ''))) ids.add('graphql-shadow-api');
  if (scan.authStatus?.configured || (scan.forms || []).some((f) => f.hasPassword) || (tech.authHints || []).length) ids.add('auth-session-jwt');
  if ((scan.scripts || []).length) ids.add('xss-dom-live-proof');
  if ((scan.leads || []).some((l) => /price|mass|logic|feature|hidden|coupon/i.test(l.kind || '')) || (scan.forms || []).some((f) => (f.inputs || []).some((i) => /price|role|plan|amount|quantity/i.test(i.name || '')))) ids.add('business-logic-tampering');
  if ((scan.apiKeySignals || []).length) ids.add('api-secret-exposure-triage');
  if ((scan.cveAnalysis?.cves || []).length || (scan.cveAnalysis?.requirements || []).length) ids.add('cve-safeharbor-validation');
  if (tech.waf?.detected || (scan.logs || []).some((l) => /403|406|429|challenge|waf/i.test(l.message || ''))) ids.add('waf-stealth-fallback');
  if ((scan.leads || []).some((l) => /upload|file/i.test(l.kind || '')) || endpoints.some((e) => /upload|file|download|image/i.test(e.url || ''))) ids.add('file-upload-lfi-rce-ssti-safe');
  if (hasApi || endpoints.some((e) => /url=|redirect|next=|proxy|fetch/i.test(e.url || ''))) ids.add('ssrf-open-redirect-safe');
  const ctx = [
    scan.config?.goal?.tags?.join(' '), scan.config?.goal?.statement, scan.config?.customInstructions,
    (scan.leads || []).map((l) => `${l.kind} ${l.title}`).join(' '),
    (scan.endpoints || []).slice(0, 80).map((e) => e.url).join(' '),
    (scan.scripts || []).slice(0, 20).map((s) => s.url).join(' '),
    (tech.summary || []).join(' '), (tech.authHints || []).join(' '),
    (scan.pages || []).slice(0, 10).map((p) => p.title).join(' '),
  ].filter(Boolean).join(' ').toLowerCase();
  const goalTags = new Set((scan.config?.goal?.tags || []).map((t) => String(t || '').toLowerCase()).filter(Boolean));
  const scored = [];
  for (const sk of listSkills()) {
    if (ids.has(sk.id)) continue;
    const hay = `${sk.id} ${sk.name} ${sk.description} ${(sk.tags || []).join(' ')}`.toLowerCase();
    let score = 0;
    for (const tag of sk.tags || []) {
      const t = String(tag || '').toLowerCase();
      if (t.length >= 3 && ctx.includes(t)) score += t.length >= 6 ? 3 : 2;
      if (goalTags.has(t)) score += 4;
    }
    for (const word of `${sk.id} ${sk.name}`.toLowerCase().split(/[^a-z0-9]+/)) if (word.length >= 4 && ctx.includes(word)) score += 1;
    if (sk.custom) score += 1;
    if (score >= 2) scored.push({ id: sk.id, score });
  }
  scored.sort((a, b) => b.score - a.score);
  for (const s of scored) {
    if (ids.size >= 12) break;
    ids.add(s.id);
  }
  return [...ids].slice(0, 12);
}

function textOf(thing = {}) {
  const ev = thing.evidence || {};
  return [thing.title, thing.summary, thing.impact, thing.poc, thing.suggestedTest, thing.type, thing.category, ev.snippet, ev.endpoint, ev.file, ev.value, (thing.tags || []).join(' ')].filter(Boolean).join(' ').toLowerCase();
}

export function validateWithSkill(skillId, thing = {}, scan = {}, { mode = 'candidate' } = {}) {
  const s = getSkill(skillId);
  if (!s) return { ok: false, skillId, errors: [`Unknown skill '${skillId}'. Use skill_list/skill_read.`], warnings: [] };
  const checks = s.checks || {};
  const ev = thing.evidence || {};
  const text = textOf(thing);
  const errors = [];
  const warnings = [];
  const has = (v) => typeof v === 'string' ? v.trim().length > 0 : Boolean(v);
  for (const req of checks.requiredEvidence || []) {
    if (req === 'endpoint') { if (!has(ev.endpoint) && !has(ev.file)) errors.push('evidence.endpoint or evidence.file is required'); }
    else if (req === 'endpointOrAsset') { if (!has(ev.endpoint) && !has(ev.file) && !has(ev.snippet)) errors.push('evidence reference (endpoint/file/snippet) is required'); }
    else if (req === 'evidenceRef') { if (!has(ev.snippet) && !has(ev.endpoint) && !has(ev.file)) errors.push('evidence reference (snippet/endpoint/file) is required'); }
    else if (req === 'fileOrEndpoint') { if (!has(ev.file) && !has(ev.endpoint)) errors.push('evidence.file or evidence.endpoint is required'); }
    else if (req === 'filled') { if (!has(ev.snippet) && !has(ev.endpoint)) errors.push('filled evidence reference is required'); }
  }
  if (checks.requiredEvidence?.includes('maskedValue')) {
    const val = String(ev.value || ev.masked || '').trim();
    if (!val) errors.push('masked evidence value/snippet is required for secret candidates');
    else if (!/[..]|redacted|masked/i.test(val) && val.length > 14) errors.push('secret evidence value must be masked (no raw secret in candidate/finding evidence)');
  }
  if (checks.requiredEvidence?.includes('authContext')) {
    if (!scan.authStatus?.ok && !/auth|session|role|token|jwt|cookie|login/i.test(text)) errors.push('authentication/session/role context is required');
  }
  if (checks.requiredEvidence?.includes('beforeAfter')) {
    if (!/before|after|baseline|tamper|original|modified|side.?effect|changed/i.test(text)) errors.push('before/after or baseline-vs-tampered evidence is required');
  }
  if (checks.requiredEvidence?.includes('marker')) {
    if (!/marker|probe|canary|alert|title|dom/i.test(text)) errors.push('proof marker is required');
  }
  if (checks.requiredEvidence?.includes('canary')) {
    if (!/canary|callback|redirect|location|out.?of.?band|dns/i.test(text)) errors.push('canary/redirect proof evidence is required');
  }
  if (checks.requiredEvidence?.includes('blocker')) {
    if (!/403|406|429|503|waf|blocked|challenge|captcha/i.test(text)) errors.push('blocked/WAF response details are required');
  }
  if (checks.requiredEvidence?.includes('cveReview')) {
    const cves = [...new Set((text.match(/cve-\d{4}-\d{4,}/gi) || []).map((x) => x.toUpperCase()))];
    const reviews = scan.cveReviews || [];
    if (!cves.length) { if (checks.requireCveReview) errors.push('CVE ID is required and must be verified with verify_cve'); }
    for (const cve of cves) {
      const rev = reviews.filter((r) => r.cve === cve).slice(-1)[0];
      if (!rev) errors.push(`CVE ${cve} has no verify_cve supervision verdict (call verify_cve accurate/incorrect/uncertain)`);
      else if (rev.verdict === 'incorrect') errors.push(`CVE ${cve} was marked incorrect by verify_cve and cannot be used`);
    }
    if (checks.requireCveReview && scan.cveReviews?.length && !cves.length) warnings.push('No CVE id found in text');
  }
  if (checks.requiredEvidence?.includes('proofArtifact') && mode === 'finding') {
    const st = thing.validation?.state || (thing.verified ? 'confirmed' : 'unproven');
    if (st !== 'confirmed') errors.push('proof artifact / confirmed validation state is required for a valid finding');
  }
  if (checks.proof?.includes('liveConfirmation')) {
    const st = thing.validation?.state || (thing.verified ? 'confirmed' : 'unproven');
    if (mode === 'finding' && st !== 'confirmed') errors.push('live confirmation evidence is required');
    else if (mode === 'candidate' && !thing.suggestedTest && !/live|confirm|verify|http_request|browser/i.test(text)) errors.push('suggested live confirmation test is required');
  }
  if (checks.requirePocReview) {
    const reviews = scan.pocReviews || [];
    if (!reviews.some((r) => r.verdict === 'approved')) errors.push('approved poc_review from Code Reviewer is required before using this CVE PoC');
  }
  if (checks.requireTwoAccount) {
    if (!/two.?account|victim|attacker|cross.?account|adjacent|neighbou?r|other user|another account|read-only-probe|agent-http_get|other object|another object/i.test(text)) errors.push('two-account / adjacent-object boundary proof is required');
  }
  if (checks.proof?.includes('browserMarker')) {
    if (!/browser|marker|title|dom|console|innerhtml|screenshot|eval/i.test(text)) errors.push('browser marker proof is required');
  }
  if (checks.proof?.includes('stateChangeProof')) {
    if (!/before|after|changed|accepted|tamper|modified|created|updated|side.?effect/i.test(text)) errors.push('state-change / before-after proof is required');
  }
  if (checks.proof?.includes('safeMarkerConfirmation')) {
    if (!/marker|echo|time|evaluated|accessible|observed/i.test(text)) errors.push('safe marker confirmation is required');
  }
  if (checks.proof?.includes('canaryOrRedirectProof')) {
    if (!/location|redirect|canary|callback|status/i.test(text)) errors.push('redirect/canary proof is required');
  }
  if (checks.proof?.includes('bypassProof')) {
    if (!/200|302|bypass|success|unblocked/i.test(text)) warnings.push('bypass proof (successful response) not evident in text');
  }
  for (const kw of checks.rejectKeywords || []) {
    if (kw && text.includes(String(kw).toLowerCase())) errors.push(`rejected by skill rule: contains "${kw}"`);
  }
  if (Array.isArray(checks.rejectPatterns)) {
    for (const p of checks.rejectPatterns) {
      try { if (new RegExp(p, 'i').test(text)) errors.push(`rejected by skill rule pattern: ${p}`); } catch { }
    }
  }
  return { ok: errors.length === 0, skillId, errors, warnings };
}

export function skillUsageSummary(skills = []) {
  return skills.map((id) => { const s = getSkill(id)?.manifest; return s ? `${s.id} (${s.name})` : id; }).join('; ');
}
