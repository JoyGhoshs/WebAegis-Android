import { findBrowser } from './crawl.js';
import { parseCookiePairs } from './probe.js';

import { randomUserAgent, randomAcceptLanguage } from './stealth.js';
const PROOF_TYPES = new Set(['dom-xss', 'dom-xss-eval', 'postmessage-no-origin', 'open-redirect', 'prototype-pollution']);
const CANARY = 'https://webaegis.invalid/webaegis-poc';

function hostOf(u) { try { return new URL(u).hostname; } catch { return ''; } }

function stripHash(u) {
  try { const n = new URL(u); n.hash = ''; return n.href; } catch { return u; }
}
function stripQuery(u) {
  try { const n = new URL(u); n.search = ''; n.hash = ''; return n.href; } catch { return u; }
}

function baseUrlsFor(finding, scan, crawlData) {
  const urls = [];
  const origin = crawlData.origin;
  const add = (u) => {
    if (!u) return;
    try {
      const n = new URL(u, origin);
      if (n.origin !== origin) return;
      if (/\.m?js(?:$|\?)/.test(n.pathname)) return;
      n.hash = '';
      if (!urls.includes(n.href)) urls.push(n.href);
    } catch { }
  };
  const file = finding.evidence?.file || '';
  const script = (scan.scripts || []).find((s) => s.id === finding.evidence?.scriptId || s.url === file);
  if (file.includes('#inline') || file.includes('#handler')) add(file.split('#')[0]);
  else if (/^https?:/i.test(file) && !/\.m?js(?:$|\?)/.test(file)) add(file);
  if (script?.pageUrl) add(script.pageUrl);
  for (const p of (scan.pages || []).slice(0, 5)) add(p.url);
  add(crawlData.target);
  return urls.slice(0, 3);
}

function prettyPayload(p) { return p.length > 120 ? p.slice(0, 120) + '…' : p; }

export async function runProofStage({ scan, crawlData, emit, log, signal }) {
  const findings = (scan.findings || []).filter((f) => PROOF_TYPES.has(f.type) && (!f.validation || !['confirmed', 'observed'].includes(f.validation.state)));
  const summary = { attempted: 0, confirmed: 0, failed: 0, skipped: 0, pageLoads: 0 };
  if (!findings.length) return summary;

  const cfg = scan.config || {};
  for (const f of scan.findings || []) {
    if (!PROOF_TYPES.has(f.type)) continue;
    if (!f.validation || !['confirmed', 'observed', 'unproven', 'failed'].includes(f.validation.state)) {
      f.validation = { state: 'unproven', method: 'pending-proof', note: '' };
    }
  }

  log?.('info', `PoC proof stage: attempting to prove ${findings.length} browser-dependent candidate(s) (DOM XSS, postMessage, open redirect, prototype pollution)…`);

  if (cfg.useBrowser === false) {
    for (const f of findings) {
      f.validation = { ...(f.validation || {}), state: 'unproven', method: 'browser-poc', note: 'Not proven: browser execution is disabled for this scan (useBrowser=false). Candidate only.' };
      summary.skipped++;
    }
    log?.('info', 'Proof stage skipped: browser disabled — browser-dependent candidates stay unproven (not counted as findings).');
    return summary;
  }
  const executablePath = findBrowser();
  if (!executablePath) {
    for (const f of findings) {
      f.validation = { ...(f.validation || {}), state: 'unproven', method: 'browser-poc', note: 'Not proven: no Chrome/Chromium executable available. Candidate only.' };
      summary.skipped++;
    }
    log?.('warn', 'Proof stage skipped: no browser executable found — browser-dependent candidates stay unproven.');
    return summary;
  }

  let chromium;
  try { ({ chromium } = await import('playwright-core')); } catch {
    for (const f of findings) f.validation = { ...(f.validation || {}), state: 'unproven', method: 'browser-poc', note: 'Not proven: playwright-core unavailable. Candidate only.' };
    summary.skipped = findings.length;
    return summary;
  }

  const timeout = Math.min(Math.max(5000, Number(cfg.timeoutMs) || 25000), 30000);
  const session = crawlData.authSession || { headers: {}, cookie: '' };
  const origin = crawlData.origin;
  const canaryHits = [];
  const budget = { loads: 0, max: 28 };
  let browser;

  try {
    browser = await chromium.launch({ headless: cfg.headless !== false, executablePath, args: ['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors'] });
    const context = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block', viewport: { width: 1366, height: 850 }, userAgent: randomUserAgent(), locale: 'en-US', extraHTTPHeaders: { 'accept-language': randomAcceptLanguage() } });
    if (Object.keys(session.headers || {}).length) await context.setExtraHTTPHeaders(session.headers).catch(() => {});
    if (session.cookie) {
      const pairs = parseCookiePairs(session.cookie);
      if (pairs.length) await context.addCookies(pairs.map(([name, value]) => ({ name, value, domain: new URL(crawlData.target).hostname, path: '/' }))).catch(() => {});
    }
    await context.addInitScript(() => {
      window.__webaegis_xss = 0;
      window.__webaegis_pm = 0;
    });
    await context.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith('https://webaegis.invalid')) {
        canaryHits.push(url);
        return route.abort();
      }
      const type = route.request().resourceType();
      if (type === 'image' || type === 'media' || type === 'font') return route.abort();
      return route.continue();
    });

    const openPage = async (url) => {
      if (signal?.aborted) throw new Error('Scan cancelled');
      if (budget.loads >= budget.max) return null;
      budget.loads++;
      summary.pageLoads++;
      const page = await context.newPage();
      page.on('dialog', (d) => d.dismiss().catch(() => {}));
      let navError = '';
      try {
        await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(timeout, 12000) });
      } catch (e) {
        navError = String(e.message || e).split('\n')[0];
      }
      await page.waitForTimeout(650);
      return { page, navError };
    };

    const markResult = (f, validation, pocText) => {
      f.validation = validation;
      f.verified = validation.state === 'confirmed';
      if (validation.state === 'confirmed') {
        f.confidence = 'confirmed';
        f.poc = pocText || f.poc;
        f.tags = [...new Set([...(f.tags || []), 'poc-verified'])];
      }
      emit?.('finding_update', f);
    };

    for (const f of findings) {
      if (signal?.aborted) throw new Error('Scan cancelled');
      if (budget.loads >= budget.max) {
        f.validation = { ...(f.validation || {}), state: 'unproven', method: 'browser-poc', note: 'Proof budget exhausted before this candidate could be tested. Candidate only.' };
        summary.skipped++;
        continue;
      }
      summary.attempted++;
      const bases = baseUrlsFor(f, scan, crawlData);
      const base0 = bases[0] || crawlData.target;
      let proven = null;

      try {
        // ---------------- DOM XSS / eval ----------------
        if (f.type === 'dom-xss' || f.type === 'dom-xss-eval') {
          const htmlPayload = '<img src=x onerror="window.__webaegis_xss=1">';
          const jsPayload = 'window.__webaegis_xss=1;';
          const payloads = f.type === 'dom-xss-eval' ? [jsPayload, htmlPayload] : [htmlPayload, jsPayload];
          const param = String(f.evidence?.param || '').replace(/^[?#]/, '');
          const isHash = f.evidence?.param === '#' || /hash/i.test(f.evidence?.source || '');
          const urls = [];
          for (const p of payloads) {
            if (param && param !== 'query' && param !== '?' && !isHash) {
              urls.push(`${stripQuery(base0)}?${encodeURIComponent(param)}=${encodeURIComponent(p)}`);
            }
            if (isHash || !param || param === 'query') {
              urls.push(`${stripHash(base0)}#${p}`);
              urls.push(`${stripHash(base0)}#${encodeURIComponent(p)}`);
            }
          }
          let tried = 0;
          for (const u of urls) {
            if (tried >= 4 || budget.loads >= budget.max) break;
            tried++;
            const loaded = await openPage(u);
            if (!loaded) break;
            const { page } = loaded;
            try {
              const hit = await page.waitForFunction(() => window.__webaegis_xss === 1, { timeout: 900 }).then(() => true).catch(() => false);
              if (hit) {
                const payload = u.includes(encodeURIComponent(htmlPayload)) ? htmlPayload : (u.split(/[=#]/).slice(1).join('=') || htmlPayload);
                proven = {
                  validation: {
                    state: 'confirmed', method: 'browser-poc-dom-xss',
                    note: 'PoC executed in headless Chrome: a harmless marker payload reached the sink and executed.',
                    pocUrl: u, payload: prettyPayload(payload), marker: 'window.__webaegis_xss=1', testedAt: new Date().toISOString(),
                  },
                  pocText: `Confirmed PoC (headless Chrome): open ${u} — the payload ${JSON.stringify(prettyPayload(payload))} executes and sets the harmless marker window.__webaegis_xss=1. In a real attack replace the marker with your own script.`,
                };
              }
            } finally { await page.close().catch(() => {}); }
            if (proven) break;
          }
          if (!proven) {
            proven = {
              validation: {
                state: 'failed', method: 'browser-poc-dom-xss', attempts: tried,
                note: 'Browser PoC attempted but the marker payload did not execute. It may require a different source/encoding, authentication, or user interaction — candidate only, not a valid finding.',
                testedAt: new Date().toISOString(),
              },
            };
          }
        }

        // ---------------- postMessage without origin check ----------------
        if (!proven && f.type === 'postmessage-no-origin') {
          const payload = '<img src=x onerror="window.__webaegis_pm=1">';
          const pagesToTry = bases.slice(0, 2);
          for (const pg of pagesToTry) {
            if (budget.loads >= budget.max) break;
            const loaded = await openPage(pg);
            if (!loaded) break;
            const { page } = loaded;
            try {
              await page.evaluate((data) => {
                try { window.dispatchEvent(new MessageEvent('message', { data, origin: 'https://evil.invalid', source: window })); } catch { }
              }, payload);
              const hit = await page.waitForFunction(() => window.__webaegis_pm === 1, { timeout: 800 }).then(() => true).catch(() => false);
              if (hit) {
                proven = {
                  validation: {
                    state: 'confirmed', method: 'browser-poc-postmessage',
                    note: 'A synthetic cross-origin MessageEvent (origin https://evil.invalid) was processed by the handler and its data executed in the sink — confirmed in headless Chrome.',
                    pocUrl: pg, payload, origin: 'https://evil.invalid', marker: 'window.__webaegis_pm=1', testedAt: new Date().toISOString(),
                  },
                  pocText: `Confirmed PoC (headless Chrome): from a page that frames/opens ${pg}, call targetWindow.postMessage(${JSON.stringify(payload)}, '*'). A synthetic MessageEvent with origin https://evil.invalid was accepted and executed the harmless marker window.__webaegis_pm=1.`,
                };
              }
            } finally { await page.close().catch(() => {}); }
            if (proven) break;
          }
          if (!proven) {
            proven = {
              validation: {
                state: 'failed', method: 'browser-poc-postmessage',
                note: 'Synthetic cross-origin message was not processed into an executable sink. It may still accept foreign messages with different data shapes — candidate only, not a valid finding.',
                testedAt: new Date().toISOString(),
              },
            };
          }
        }

        // ---------------- open redirect ----------------
        if (!proven && f.type === 'open-redirect') {
          const param = String(f.evidence?.param || '').replace(/^[?#]/, '');
          if (!param || param === 'query') {
            proven = { validation: { state: 'unproven', method: 'browser-poc-open-redirect', note: 'No concrete parameter name was resolved for an automatic PoC — candidate only.' } };
          } else {
            const u = `${stripQuery(base0)}?${encodeURIComponent(param)}=${encodeURIComponent(CANARY)}`;
            const before = canaryHits.length;
            const loaded = await openPage(u);
            if (loaded) {
              await loaded.page.waitForTimeout(700).catch(() => {});
              await loaded.page.close().catch(() => {});
            }
            await new Promise((r) => setTimeout(r, 200));
            const hit = canaryHits.slice(before).find((h) => h.startsWith('https://webaegis.invalid'));
            if (hit) {
              proven = {
                validation: {
                  state: 'confirmed', method: 'browser-poc-open-redirect',
                  note: 'Headless Chrome followed the supplied parameter to an external canary domain; the navigation was intercepted and aborted before any network request.',
                  pocUrl: u, canary: hit, pageUrl: base0, testedAt: new Date().toISOString(),
                },
                pocText: `Confirmed PoC (headless Chrome): opening ${u} makes the page navigate to ${CANARY} (intercepted and aborted before leaving the machine).`,
              };
            } else {
              proven = {
                validation: {
                  state: 'failed', method: 'browser-poc-open-redirect',
                  note: 'The supplied parameter did not trigger a navigation to the canary domain on page load. It may require a click/user interaction or a different parameter — candidate only.',
                  testedAt: new Date().toISOString(),
                },
              };
            }
          }
        }

        // ---------------- prototype pollution ----------------
        if (!proven && f.type === 'prototype-pollution') {
          const marker = `webaegis_pp_${Math.random().toString(36).slice(2, 10)}`;
          // NOTE: use a literal JSON string — an object literal { __proto__: ... } would set the prototype instead of an own key.
          const payload = `{"__proto__":{"${marker}":"1"}}`;
          const param = String(f.evidence?.param || '').replace(/^[?#]/, '');
          const isHash = f.evidence?.param === '#' || /hash|JSON\.parse/i.test(f.evidence?.source || '');
          const urls = [];
          if (param && param !== 'query' && !isHash) urls.push(`${stripQuery(base0)}?${encodeURIComponent(param)}=${encodeURIComponent(payload)}`);
          if (isHash || !param || param === 'query') {
            urls.push(`${stripHash(base0)}#${payload}`);
            urls.push(`${stripHash(base0)}#${encodeURIComponent(payload)}`);
          }
          let tried = 0;
          for (const u of urls) {
            if (tried >= 3 || budget.loads >= budget.max) break;
            tried++;
            const loaded = await openPage(u);
            if (!loaded) break;
            const { page } = loaded;
            try {
              const polluted = await page.evaluate((m) => {
                try { return ({})[m] === '1' || Object.prototype[m] === '1'; } catch { return false; }
              }, marker);
              if (polluted) {
                proven = {
                  validation: {
                    state: 'confirmed', method: 'browser-poc-prototype-pollution',
                    note: 'A harmless marker key was merged into Object.prototype in headless Chrome via the page URL, proving the pollution primitive.',
                    pocUrl: u, payload: prettyPayload(payload), marker, testedAt: new Date().toISOString(),
                  },
                  pocText: `Confirmed PoC (headless Chrome): opening ${u} pollutes Object.prototype with the harmless key ${marker}=1 (checked via ({}).${marker}). Replace the key with a real gadget property to assess impact.`,
                };
              }
            } finally { await page.close().catch(() => {}); }
            if (proven) break;
          }
          if (!proven) {
            proven = {
              validation: {
                state: 'failed', method: 'browser-poc-prototype-pollution',
                note: 'The JSON __proto__ payload did not pollute Object.prototype in the browser. The merge may need a different source/encoding — candidate only.',
                testedAt: new Date().toISOString(),
              },
            };
          }
        }
      } catch (e) {
        if (signal?.aborted) throw e;
        proven = { validation: { ...(f.validation || {}), state: 'unproven', method: 'browser-poc', note: `Proof attempt errored: ${String(e.message || e).split('\n')[0].slice(0, 160)} — candidate only.` } };
      }

      if (proven) {
        markResult(f, proven.validation, proven.pocText);
        if (proven.validation.state === 'confirmed') {
          summary.confirmed++;
          log?.('info', `PoC CONFIRMED (${proven.validation.method}): ${f.title} — ${f.validation.pocUrl || f.validation.pageUrl || ''}`);
        } else {
          summary.failed++;
          log?.('info', `Proof not reproduced (${proven.validation.method || 'browser-poc'}): ${f.title} — kept as candidate, not a valid finding.`);
        }
      }
    }
  } catch (e) {
    if (signal?.aborted) throw e;
    log?.('warn', `Proof stage error: ${String(e.message || e).split('\n')[0]}`);
    for (const f of findings) {
      if (f.validation && ['confirmed', 'failed'].includes(f.validation.state)) continue;
      f.validation = { ...(f.validation || {}), state: 'unproven', method: 'browser-poc', note: 'Proof stage could not complete — candidate only.' };
      summary.skipped++;
    }
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
  log?.('info', `PoC proof stage complete: ${summary.confirmed} confirmed, ${summary.failed} not reproduced (candidates), ${summary.skipped} skipped, ${summary.pageLoads} browser page load(s).`);
  return summary;
}

export { PROOF_TYPES };
