import { chromium } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import { findBrowser } from '../src/crawl.js';

const BASE = process.env.WEBAEGIS_BASE || 'http://127.0.0.1:7788';
const SHOTS = process.env.WEBAEGIS_SHOTS || path.join(process.env.TEMP || '.', 'jsp-shots');
fs.mkdirSync(SHOTS, { recursive: true });

const errors = [];
const browser = await chromium.launch({ executablePath: findBrowser(), headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({ viewport: { width: 1440, height: 980 } });
const page = await ctx.newPage();
await page.addInitScript(() => {
  try {
    if (!localStorage.getItem('webaegis.llms.v2')) {
      localStorage.setItem('webaegis.llms.v2', JSON.stringify({
        profiles: [{ id: 'llm_smoke', label: 'YIMI Route', presetId: 'custom', wire: 'openai', baseUrl: 'http://127.0.0.1:8001/v1', model: 'smoke-model', apiKey: '', headersText: '', authStyle: 'x-api-key', temperature: 0.2, maxTokens: 2048, auto: false }],
        activeId: 'llm_smoke', roleMap: {},
      }));
    }
  } catch { }
});
page.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
const shot = async (name, fullPage = false) => { await page.screenshot({ path: path.join(SHOTS, name + '.png'), fullPage }); console.log('SHOT', name); };
const wait = (ms) => page.waitForTimeout(ms);

try {
  await page.goto(BASE + '/', { waitUntil: 'networkidle' });
  await wait(500);
  console.log('OVERVIEW title:', await page.title());
  console.log('OVERVIEW cards:', await page.locator('.card').count(), '| hero:', await page.locator('.hero').count());
  await shot('overview');

  // New scan — modal wizard
  await page.goto(BASE + '/#/new', { waitUntil: 'domcontentloaded' });
  await wait(400);
  console.log('WIZARD modal:', await page.locator('.wizard-modal').count(), '| steps:', await page.locator('.wstep').count(), '| active:', await page.locator('.wstep.active .wstep-label').innerText());
  await page.click('[data-action="use-demo-target"]');
  await wait(200);
  console.log('WIZARD target:', await page.locator('#target-input').inputValue());
  // Next without authorization must show a validation error
  await page.click('[data-action="wizard-next"]');
  await wait(200);
  console.log('WIZARD auth guard error:', await page.locator('.wizard-error').innerText().catch(() => 'none'));
  await page.locator('.check-row input[type="checkbox"]').check();
  await wait(150);
  await page.click('[data-action="wizard-next"]');
  await wait(250);
  console.log('WIZARD step2:', await page.locator('.wstep.active .wstep-label').innerText());
  await page.click('[data-action="set-mode"][data-mode="swarm"]');
  await wait(200);
  console.log('WIZARD LLM panel (swarm):', await page.locator('.wizard-llm').count(), '| LLM selector/role controls:', await page.locator('[data-wizard-llm], [data-wizard-llm-toggle]').count());
  await shot('wizard-step2', true);
  await page.click('[data-action="wizard-next"]');
  await wait(250);
  console.log('WIZARD step3:', await page.locator('.wstep.active .wstep-label').innerText());
  await page.click('[data-action="use-demo-auth"]');
  await wait(250);
  console.log('WIZARD auth mode:', await page.locator('[data-bind="auth.mode"]').inputValue(), '| loginUrl:', await page.locator('[data-bind="auth.loginUrl"]').inputValue(), '| username:', await page.locator('[data-bind="auth.username"]').inputValue(), '| probes:', await page.locator('[data-bind="auth.allowProbes"]').isChecked());
  await shot('wizard-step3-auth', true);
  await page.click('[data-action="wizard-next"]');
  await wait(250);
  console.log('WIZARD step4:', await page.locator('.wstep.active .wstep-label').innerText(), '| deepScan:', await page.locator('[data-bind="deepScan"]').isChecked(), '| activeTools:', await page.locator('[data-bind="activeTools"]').isChecked());
  await shot('wizard-step4-deep', true);
  await page.click('[data-action="wizard-next"]');
  await wait(250);
  console.log('WIZARD step5 review rows:', await page.locator('.review-row').count(), '| roles:', await page.locator('.wz-role').count());
  await shot('wizard-step5-review', true);
  // Launch
  await page.click('[data-action="launch-scan"]');
  await page.waitForFunction(() => location.hash.startsWith('#/scan/'), null, { timeout: 15000 });
  console.log('SCAN route:', await page.evaluate(() => location.hash));
  await page.waitForFunction(() => document.querySelector('.status-pill.complete') || document.querySelector('.status-pill.error'), null, { timeout: 120000 });
  await wait(700);
  console.log('SCAN status:', (await page.locator('.scan-title-row .status-pill').innerText()).trim());
  console.log('SCAN auth pill:', await page.locator('.scan-sub .pill', { hasText: 'authenticated' }).count());
  console.log('SCAN cards:', await page.locator('.finding-card').count());
  console.log('SCAN verified badges:', await page.locator('.finding-card .pill', { hasText: 'verified' }).count());
  console.log('SCAN BOLA card:', await page.locator('.finding-card', { hasText: 'BOLA/IDOR' }).count());
  console.log('SCAN synthesis:', (await page.locator('.synthesis-text').first().innerText().catch(() => '')).slice(0, 170));
  await shot('scan-complete');
  console.log('SCAN valid tabs:', await page.locator('.tab').allInnerTexts());

  // Candidates tab
  await page.click('[data-action="scan-tab"][data-tab="candidates"]');
  await wait(350);
  console.log('CANDIDATES banner:', await page.locator('.candidate-banner').count(), '| candidate cards:', await page.locator('.finding-card').count());
  await shot('scan-candidates', true);

  // Plan & Agents tab
  await page.click('[data-action="scan-tab"][data-tab="agents"]');
  await wait(400);
  console.log('PLAN steps:', await page.locator('.plan-step').count(), '| agents:', await page.locator('.agent-card').count(), '| tool runs section:', await page.locator('.card-title', { hasText: 'Kali sandbox tool runs' }).count(), '| KB refs section:', await page.locator('.card-title', { hasText: 'Knowledge base references' }).count());
  await shot('scan-agents', true);

  // Attack surface
  await page.click('[data-action="scan-tab"][data-tab="surface"]');
  await wait(400);
  console.log('SURFACE leads card:', await page.locator('.surface-section', { hasText: 'Web & logic leads' }).count(), '| probes card:', await page.locator('.surface-section', { hasText: 'Read-only verification probes' }).count(), '| api traffic:', await page.locator('.surface-section', { hasText: 'Observed API traffic' }).count(), '| auth card:', await page.locator('.surface-section', { hasText: 'Authentication & session' }).count());
  await shot('scan-surface', true);

  // Report preview
  await page.click('[data-action="scan-tab"][data-tab="report"]');
  await wait(1000);
  const preview = await page.locator('#report-preview').innerText();
  console.log('REPORT preview length:', preview.length, '| has Findings:', preview.includes('## Findings'), '| has Candidates:', preview.includes('## Candidates — unproven'), '| has Plan:', preview.includes('Dynamic assessment plan'));
  await shot('scan-report', true);

  // Drawer + triage (valid finding)
  await page.click('[data-action="scan-tab"][data-tab="findings"]');
  await wait(300);
  await page.locator('.finding-card').first().click();
  await wait(350);
  console.log('DRAWER open:', await page.locator('.drawer').count(), '| validation box:', await page.locator('.validation-box').count(), '| retest:', await page.locator('.drawer [data-action="retest-finding"]').count(), '| title:', (await page.locator('.drawer-title').innerText()).slice(0, 70));
  await page.keyboard.press('Escape');
  await wait(200);

  // Global pages
  await page.goto(BASE + '/#/findings', { waitUntil: 'domcontentloaded' });
  await wait(800);
  console.log('FINDINGS page cards:', await page.locator('.finding-card').count());
  await shot('findings');
  await page.goto(BASE + '/#/swarm', { waitUntil: 'domcontentloaded' });
  await wait(800);
  console.log('AGENTS page cards:', await page.locator('.agent-card').count(), '| plan steps:', await page.locator('.plan-step').count());
  await shot('agents-page');
  await page.goto(BASE + '/#/settings', { waitUntil: 'domcontentloaded' });
  await wait(900);
  await page.waitForSelector('.llm-manager', { timeout: 10000 }).catch(() => {});
  await wait(600);
  console.log('SETTINGS LLM manager:', await page.locator('.card-title', { hasText: 'LLM connections' }).count(), '| llm rows:', await page.locator('.llm-row').count(), '| Add button:', await page.locator('[data-action="llm-add"]').count(), '| Discover button:', await page.locator('[data-action="llm-discover"]').count(), '| KB card:', await page.locator('.card-title', { hasText: 'Knowledge base' }).count(), '| Kali card:', await page.locator('.card-title', { hasText: 'Kali tool sandbox' }).count(), '| tool rows:', await page.locator('.tool-row').count());
  console.log('SETTINGS capabilities card:', await page.locator('.card-title', { hasText: 'Agent capabilities' }).count(), '| prompt card:', await page.locator('.card-title', { hasText: 'Prompt manager' }).count());
  await page.click('[data-action="llm-add"]');
  await wait(300);
  console.log('LLM editor:', await page.locator('.llm-editor').count(), '| baseUrl field:', await page.locator('.llm-editor input[data-bind="baseUrl"]').count(), '| model field:', await page.locator('.llm-editor input[data-bind="model"]').count(), '| Load models:', await page.locator('.llm-editor [data-action="fetch-models"]').count(), '| Test button:', await page.locator('.llm-editor [data-action="test-provider"]').count());
  await page.click('[data-action="llm-cancel-edit"]');
  await wait(250);
  // Prompt manager: save a global override, verify via API, then reset to built-in.
  await page.waitForSelector('[data-action="select-prompt"][data-key="global"]', { timeout: 10000 });
  await page.click('[data-action="select-prompt"][data-key="global"]');
  await wait(300);
  await page.waitForSelector('#prompt-editor', { timeout: 5000 });
  await page.fill('#prompt-editor', 'SMOKE GLOBAL RULE: always cite evidence and verify with tools.');
  await page.click('[data-action="save-prompt"][data-key="global"]');
  await page.waitForSelector('.toast', { timeout: 5000 }).catch(() => {});
  let prompts = await (await fetch(BASE + '/api/prompts')).json();
  let g1 = (prompts.keys || []).find((k) => k.id === 'global');
  for (let i = 0; i < 25 && g1?.isCustom !== true; i++) {
    await wait(200);
    prompts = await (await fetch(BASE + '/api/prompts')).json();
    g1 = (prompts.keys || []).find((k) => k.id === 'global');
  }
  console.log('PROMPT save -> isCustom:', g1?.isCustom, '| stored:', String(g1?.custom || '').slice(0, 60));
  await wait(400);
  await page.waitForSelector('[data-action="reset-prompt"][data-key="global"]', { timeout: 5000 });
  await page.locator('[data-action="reset-prompt"][data-key="global"]').click();
  prompts = await (await fetch(BASE + '/api/prompts')).json();
  let g2 = (prompts.keys || []).find((k) => k.id === 'global');
  for (let i = 0; i < 25 && g2?.isCustom !== false; i++) {
    await wait(200);
    prompts = await (await fetch(BASE + '/api/prompts')).json();
    g2 = (prompts.keys || []).find((k) => k.id === 'global');
  }
  console.log('PROMPT reset -> isCustom:', g2?.isCustom, '| stored empty:', g2?.custom === '');
  await shot('settings', true);

  // API checks
  const scansRes = await (await fetch(BASE + '/api/scans')).json();
  const latest = scansRes.scans[0];
  console.log('API latest:', JSON.stringify({ id: latest.id, status: latest.status, findings: latest.stats?.findings, candidates: latest.stats?.candidates, verified: latest.stats?.verified, leads: latest.stats?.leads }));
  const full = (await (await fetch(`${BASE}/api/scans/${latest.id}`)).json()).scan;
  console.log('API checks: auth', Boolean(full.authStatus?.ok), '| BOLA verified', full.findings.some((f) => f.type === 'bola-idor' && f.verified), '| candidates', full.candidates.length, '| plan', full.plan?.source, full.plan?.steps?.length, '| agents', full.agents?.length, '| kbRefs', full.kbReferences?.length, '| password scrubbed', !JSON.stringify(full).includes('analyst123'));
  const md = await (await fetch(`${BASE}/api/scans/${latest.id}/export?format=md`)).text();
  console.log('EXPORT md length:', md.length, '| has candidates section:', md.includes('## Candidates — unproven'), '| leaks password:', md.includes('analyst123'), '| leaks Grace:', md.includes('grace@acme-demo.local'));
} catch (e) {
  console.error('SMOKE FAILED:', e.message);
  try { await shot('failure'); } catch { }
  process.exitCode = 1;
} finally {
  console.log('ERRORS:', JSON.stringify(errors, null, 1));
  await browser.close();
}
console.log('SHOTS DIR:', SHOTS);
