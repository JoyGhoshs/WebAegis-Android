import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { replayConfirmedFindings } from '../src/proof-replay.js';
import { proposeLesson, validateLesson, promoteLesson, searchLessons, lessonStats } from '../src/lessons.js';

test('post-scan proof replay marks metadata and downgrades 404 findings', async () => {
  const scan = { findings: [
    { id: 'f1', title: 'GET finding', verified: true, validation: { state: 'confirmed' }, evidence: { endpoint: '/api/users' }, requestEvidence: { method: 'GET', url: 'https://target.test/api/users', headers: {} }, responseEvidence: { status: 200 } },
    { id: 'f2', title: 'POST finding', verified: true, validation: { state: 'confirmed' }, evidence: { endpoint: '/api/login' }, requestEvidence: { method: 'POST', url: 'https://target.test/api/login', headers: {} } },
    { id: 'f3', title: 'Gone finding', verified: true, validation: { state: 'confirmed' }, evidence: { endpoint: '/api/old' }, requestEvidence: { method: 'GET', url: 'https://target.test/api/old', headers: {} }, responseEvidence: { status: 200 } },
  ] };
  const requestClient = { async request({ url }) { return { id: 'req', status: url.endsWith('/api/old') ? 404 : 200, url }; } };
  const res = await replayConfirmedFindings(scan, { requestClient, log: () => {}, emit: () => {} });
  assert.equal(res.checked, 2);
  assert.equal(scan.findings[0].validation.replay.ok, true);
  assert.equal(scan.findings[1].validation.replay.skipped, true);
  assert.equal(scan.findings[2].verified, false);
  assert.equal(scan.findings[2].validation.state, 'deferred');
  assert.equal(res.failed, 1);
});

test('governed lessons draft -> validate -> promote and benchmark safety', () => {
  const file = path.join(os.tmpdir(), `webaegis-lessons-${Date.now()}.json`);
  process.env.WEBAEGIS_LESSONS_FILE = file;
  try {
    const blocked = proposeLesson({ title: 'Benchmark lab lesson', technique: 'test' }, { benchmark: true });
    assert.match(blocked.error, /benchmark/i);
    const dangerous = proposeLesson({ title: 'Bad technique', technique: 'rm -rf / and reverse shell' });
    assert.match(dangerous.error, /unsafe|destructive/i);
    const draft = proposeLesson({ title: 'Boolean pair differential for SQLi', class: 'sql-injection', precondition: 'parameterized query replaced with string concat', technique: 'baseline request; compare AND 1=1 vs AND 1=2; confirm deterministic difference; use conservative sqlmap', detection: 'response length/status differential', proof: 'exact requests and response diff', antiPatterns: 'scanner-only alerts, destructive queries', evidence: 'scan:test', tags: ['sqli'] }, { scanId: 'scan_test', agent: 'assessor' });
    assert.equal(draft.ok, true);
    assert.equal(draft.lesson.status, 'draft');
    assert.equal(searchLessons('boolean').length, 0, 'draft lesson must not be retrievable');
    const val = validateLesson(draft.lesson.id, { verdict: 'validated', notes: 'evidence checked' });
    assert.equal(val.lesson.status, 'validated');
    const prom = promoteLesson(draft.lesson.id, { by: 'operator' });
    assert.equal(prom.lesson.status, 'stable');
    const results = searchLessons('boolean sqlmap', { class: 'sql-injection' });
    assert.equal(results.length, 1);
    assert.equal(results[0].id, draft.lesson.id);
    assert.equal(lessonStats().stable, 1);
  } finally {
    delete process.env.WEBAEGIS_LESSONS_FILE;
    try { fs.rmSync(file, { force: true }); } catch { }
  }
});
