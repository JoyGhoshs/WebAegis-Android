import { analyzeSecrets } from './analyzers/secrets.js';
import { analyzeEndpoints } from './analyzers/endpoints.js';
import { analyzeSinks } from './analyzers/sinks.js';
import { analyzeConfig, isTokenLike } from './analyzers/config.js';
import { analyzeWebLogic } from './analyzers/logic.js';
import { findingsAreDuplicate, sortFindings, severityCounts, SEVERITY_RANK } from './findings.js';

export function dedupeFindings(findings) {
  const out = [];
  for (const f of findings) {
    const existing = out.find((e) => findingsAreDuplicate(e, f));
    if (!existing) { out.push(f); continue; }
    if ((SEVERITY_RANK[f.severity] || 0) > (SEVERITY_RANK[existing.severity] || 0)) existing.severity = f.severity;
    if ((SEVERITY_RANK[f.severity] || 0) >= (SEVERITY_RANK[existing.severity] || 0)) {
      existing.bounty = { ...existing.bounty, ...f.bounty, priority: f.bounty?.priority || existing.bounty.priority, range: f.bounty?.range || existing.bounty.range };
    }
    if (!existing.llm && f.llm) existing.llm = f.llm;
    if (!existing.evidence.snippet && f.evidence?.snippet) existing.evidence.snippet = f.evidence.snippet;
    existing.tags = [...new Set([...(existing.tags || []), ...(f.tags || [])])];
    existing.references = [...new Set([...(existing.references || []), ...(f.references || [])])];
  }
  return out;
}

export function countStorageTokens(storage) {
  let count = 0;
  for (const area of ['localStorage', 'sessionStorage']) {
    for (const item of storage?.[area] || []) {
      if (isTokenLike(item.key, item.value)) count++;
    }
  }
  return count;
}

export function analyzeStatic(crawl, options = {}) {
  const scripts = crawl.scripts || [];
  const target = options.target || crawl.target || '';
  let origin = crawl.origin || '';
  let targetHost = crawl.targetHost || '';
  if (!origin && target) { try { origin = new URL(target).origin; } catch { } }
  if (!targetHost && origin) { try { targetHost = new URL(origin).host; } catch { } }

  const ctx = { target, origin, targetHost };
  const storageTokens = countStorageTokens(crawl.storage);

  const secrets = analyzeSecrets(scripts);
  const { endpoints, findings: endpointFindings } = analyzeEndpoints(scripts, ctx);
  const sinks = analyzeSinks(scripts, { storageTokens });

  let all = [...secrets, ...sinks, ...endpointFindings];
  const config = analyzeConfig(crawl, { ...ctx, existingFindings: all });
  all.push(...config);

  // Web-application structure, logic, access-control leads + observed API data-exposure findings.
  const logic = analyzeWebLogic({ ...crawl, endpoints, forms: crawl.forms || [], apiSamples: crawl.apiSamples || [] }, { ...ctx, existingFindings: all });
  all.push(...logic.findings);
  all = dedupeFindings(all);

  // Escalation: DOM XSS + token in storage => account takeover chain.
  const hasXss = all.some((f) => f.category === 'xss' && /dom-xss/.test(f.type));
  if (hasXss) {
    for (const f of all) {
      if (f.type === 'token-in-storage' && (SEVERITY_RANK[f.severity] || 0) < (SEVERITY_RANK.high || 0)) {
        f.severity = 'high';
        f.bounty = { ...f.bounty, priority: 'P2', range: '$500 – $5,000' };
        f.tags = [...new Set([...(f.tags || []), 'escalation:xss'])];
        f.impact = 'Combined with the DOM XSS finding in this scan, this is likely exploitable as account takeover: injected script can read the token and replay it against the API.';
      }
    }
    for (const f of all) {
      if (f.type === 'dom-xss' && (SEVERITY_RANK[f.severity] || 0) < (SEVERITY_RANK.high || 0)) {
        f.severity = 'high';
        f.bounty = { ...f.bounty, priority: 'P2', range: '$500 – $5,000' };
        f.tags = [...new Set([...(f.tags || []), 'chain:token-storage'])];
      }
    }
  }

  const sorted = sortFindings(all);
  return {
    findings: sorted,
    endpoints,
    leads: logic.leads || [],
    appMap: logic.appMap || null,
    stats: {
      endpoints: endpoints.length,
      secrets: sorted.filter((f) => f.category === 'secrets').length,
      leads: (logic.leads || []).length,
      bySeverity: severityCounts(sorted),
    },
  };
}
