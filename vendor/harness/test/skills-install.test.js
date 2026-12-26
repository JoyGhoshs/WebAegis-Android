import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  reloadSkills, installSkillMarkdown, installSkillZip, deleteCustomSkill, getSkill, listSkills, formatSkill,
  formatSkillFile, parseFrontmatter, skillsForScan, validateWithSkill,
} from '../src/skills.js';

function tempSkillsDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'webaegis-skills-'));
}

function makeZip(files) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const f of files) {
    const name = Buffer.from(f.path, 'utf8');
    const data = Buffer.from(f.data, 'utf8');
    const local = Buffer.alloc(30 + name.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(0, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    name.copy(local, 30);
    const central = Buffer.alloc(46 + name.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(0, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    name.copy(central, 46);
    locals.push(local, data);
    centrals.push(central);
    offset += local.length + data.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

test('skills library includes imported bug-bounty packs and original deep assessment skills', () => {
  const all = listSkills();
  assert.ok(all.length >= 50, `expected extended skill library, got ${all.length}`);
  for (const id of ['bug-bounty', 'bb-web', 'bb-recon', 'web2-vuln-classes', 'triage-validation', 'bug-chaining', '401-403-bypass-techniques', 'api-noauth-hunt', 'goal-driven-web-assessment', 'api-authz-deep-matrix', 'race-condition-state-machines', 'web-cache-desync-cdn', 'modern-spa-client-surface']) {
    const sk = all.find((s) => s.id === id);
    assert.ok(sk, `missing skill ${id}`);
  }
  const imported = getSkill('bb-web');
  assert.ok(imported && imported.manifest.fullContent === true);
  assert.match(imported.manifest.origin, /skills\.sh|github\.com/);
  const formatted = formatSkill('web2-vuln-classes');
  assert.match(formatted, /SKILL\.MD CONTENT/);
  assert.ok(formatted.length > 4000, 'imported skill content should be readable by agents');
  const goals = getSkill('goal-driven-web-assessment');
  assert.ok(goals && goals.manifest.workflow.length >= 3);
  const rec = skillsForScan({ config: { goal: { tags: ['cache', 'poisoning'], statement: 'cache poisoning assessment' } }, endpoints: [{ kind: 'api', url: 'https://app.example.com/api/orders/1' }], scripts: [{ url: 'app.js' }], leads: [{ kind: 'idor-candidate', title: 'IDOR object' }] });
  assert.ok(rec.includes('hunt-cache-poison') || rec.includes('web-cache-desync-cdn'), `expected cache skill recommended, got ${rec.join(', ')}`);
});

test('custom skill markdown installs, validates, formats, becomes recommended and can be deleted', () => {
  const prev = process.env.WEBAEGIS_SKILLS_DIR;
  const dir = tempSkillsDir();
  process.env.WEBAEGIS_SKILLS_DIR = dir;
  reloadSkills();
  try {
    const md = `---\nname: My Custom API Check\ndescription: Custom authorization workflow for tenant APIs with two-account proof.\nroles: observer, assessor, exploiter\ntargets: api, web\ntags: tenant-authz, custom-skill-test\nworkflow:\n  - Map tenant identifiers and object ownership\n  - Replay a read-only request with a second controlled account\n---\n\n# My Custom API Check\n\n## Workflow\n1. Capture tenant id and object id from an authenticated response.\n2. Replay with a controlled second account and compare status/field names.\n\n## Required evidence\n- Exact endpoint and two-account response diff\n\n## Reject / suppress\n- Speculation without an executed request\n`;
    const fm = parseFrontmatter(md);
    assert.equal(fm.data.name, 'My Custom API Check');
    assert.deepEqual(fm.data.roles, ['observer', 'assessor', 'exploiter']);
    const installed = installSkillMarkdown(md);
    assert.equal(installed.id, 'my-custom-api-check');
    const sk = getSkill(installed.id);
    assert.ok(sk);
    assert.equal(sk.source, 'custom');
    assert.ok(fs.existsSync(path.join(dir, installed.id, 'SKILL.md')));
    assert.match(formatSkill(installed.id), /tenant identifiers/);
    const validatedBad = validateWithSkill(installed.id, { title: 'IDOR', summary: 'missing proof', evidence: {} }, {});
    assert.equal(validatedBad.ok, false);
    const validatedGood = validateWithSkill(installed.id, { title: 'Tenant IDOR', summary: 'Two account tenant API diff', evidence: { endpoint: '/api/items/2', snippet: '200 other tenant field names' } }, {});
    assert.equal(validatedGood.ok, true, validatedGood.errors.join('; '));
    const rec = skillsForScan({ config: { goal: { tags: ['tenant-authz'] } }, endpoints: [{ kind: 'api', url: 'https://app.example.com/api/items/1' }] });
    assert.ok(rec.includes(installed.id), `expected custom skill recommended, got ${rec.join(', ')}`);
    assert.throws(() => installSkillMarkdown(md), /already exists/i);
    installSkillMarkdown(md, { overwrite: true });
    assert.equal(deleteCustomSkill(installed.id), true);
    assert.equal(getSkill(installed.id), null);
    assert.equal(listSkills().some((s) => s.id === installed.id), false);
    assert.throws(() => deleteCustomSkill(installed.id), /not found/i);
  } finally {
    if (prev === undefined) delete process.env.WEBAEGIS_SKILLS_DIR; else process.env.WEBAEGIS_SKILLS_DIR = prev;
    reloadSkills();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('skill zip upload installs multiple skills, supports manifest/checks and blocks path traversal', () => {
  const prev = process.env.WEBAEGIS_SKILLS_DIR;
  const dir = tempSkillsDir();
  process.env.WEBAEGIS_SKILLS_DIR = dir;
  reloadSkills();
  try {
    const zip = makeZip([
      { path: 'alpha/SKILL.md', data: '---\nname: Alpha Recon\ndescription: Alpha reconnaissance skill for custom zip testing.\nroles: observer, assessor\ntargets: web\ntags: alpha-recon\n---\n# Alpha Recon\n## Workflow\n1. Map endpoints.\n2. Verify evidence.\n## Required evidence\n- Endpoint evidence\n' },
      { path: 'alpha/references/checklist.md', data: 'Extra reference for alpha.\n' },
      { path: 'beta/SKILL.md', data: '---\nname: Beta Authz\ndescription: Beta authorization skill.\nroles: exploiter, validator\ntags: beta-authz\n---\n# Beta Authz\n## Workflow\n1. Test two accounts.\n' },
      { path: 'beta/manifest.json', data: JSON.stringify({ id: 'beta-authz', name: 'Beta Authz', description: 'Beta authorization from manifest', roles: ['exploiter'], targets: ['api'], tags: ['beta-authz'], workflow: ['Run two-account check', 'Submit evidence'], evidence: ['Two-account response'], reject: ['No evidence'] }) },
      { path: 'beta/checks.json', data: JSON.stringify({ id: 'beta-authz', requiredEvidence: ['endpoint', 'evidenceRef'], rejectKeywords: ['theoretical'] }) },
      { path: 'gamma/../../evil.md', data: 'should not escape' },
    ]);
    const result = installSkillZip(zip, { filename: 'bundle.zip' });
    assert.equal(result.installed.length, 2);
    assert.equal(result.errors.length, 0);
    assert.ok(getSkill('alpha-recon'));
    assert.ok(getSkill('beta-authz'));
    assert.ok(fs.existsSync(path.join(dir, 'alpha-recon', 'references', 'checklist.md')));
    assert.equal(getSkill('beta-authz').checks.requireCveReview, undefined);
    assert.deepEqual(getSkill('beta-authz').checks.requiredEvidence, ['endpoint', 'evidenceRef']);
    assert.ok(!fs.existsSync(path.join(dir, '..', 'evil.md')));
    const rec = skillsForScan({ config: { goal: { tags: ['beta-authz'] } } });
    assert.ok(rec.includes('beta-authz') || rec.includes('alpha-recon'));
    assert.throws(() => installSkillZip(zip, { filename: 'bundle.zip' }), /already exists/i);
    const again = installSkillZip(zip, { filename: 'bundle.zip', overwrite: true });
    assert.equal(again.installed.length, 2);
    assert.equal(deleteCustomSkill('alpha-recon'), true);
    assert.equal(deleteCustomSkill('beta-authz'), true);
  } finally {
    if (prev === undefined) delete process.env.WEBAEGIS_SKILLS_DIR; else process.env.WEBAEGIS_SKILLS_DIR = prev;
    reloadSkills();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('HackerOne report-derived built-in skill packs load, index all reports and expose searchable case studies', () => {
  const all = listSkills();
  const h1 = all.filter((s) => s.id.startsWith('h1-'));
  assert.ok(h1.length >= 34, `expected h1-* packs plus master index, got ${h1.length}`);
  for (const id of ['h1-reports-index', 'h1-xss', 'h1-idor', 'h1-sqli', 'h1-ssrf', 'h1-rce', 'h1-api', 'h1-mobile', 'h1-misc']) {
    assert.ok(all.some((s) => s.id === id), `missing ${id}`);
  }
  const sum = h1.filter((s) => s.id !== 'h1-reports-index').reduce((n, s) => n + (s.reportCount || 0), 0);
  assert.ok(sum >= 15316, `expected all 15316 corpus reports mapped, got ${sum}`);
  assert.ok(skillsForScan({}).includes('h1-reports-index'));
  const idx = getSkill('h1-reports-index');
  assert.ok(idx && /Class skill map/.test(idx.content));
  const xss = getSkill('h1-xss');
  assert.ok(xss && xss.manifest.fullContent === true);
  assert.match(formatSkill('h1-xss'), /reports\.md/);
  const search = formatSkillFile('h1-xss', 'reports.md', { query: 'GraphQL', limit: 3 });
  assert.match(search, /SKILL FILE h1-xss\/reports\.md/);
  assert.match(search, /GraphQL/i);
  assert.equal(formatSkillFile('h1-xss', '../manifest.json'), '');
});
