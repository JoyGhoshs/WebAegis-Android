import { newId } from './findings.js';
import { recomputeStats } from './store.js';
import { ensureExplorationGraph } from './graph.js';

const ANSI_RE = /\x1b\[[0-9;]*m/g;
const INTERESTING_RE = /(admin|internal|debug|staging|dev|test|private|backup|actuator|swagger|openapi|graphql|introspect|token|secret|config|\.env|\.git|metrics|health|export|import|upload|download|billing|payment|invoice|order|account|auth|login|password|reset|otp|verify|invite|role|permission|feature|flag|webhook|callback|redirect|proxy|fetch|template|render|execute|shell|sql|search|users?|profile|me\b|session|keys?|logs?|reports?|data)/i;

function cleanLine(line) {
  return String(line || '').replace(ANSI_RE, '').trim();
}

function baseUrl(target) {
  try {
    const u = new URL(target);
    return `${u.protocol}//${u.host}/`;
  } catch { return ''; }
}

function normalizeUrl(raw, target) {
  const cleaned = String(raw || '').trim().replace(/[),.;:!?\]}'"]+$/g, '');
  if (!cleaned) return '';
  if (/^wss?:\/\//i.test(cleaned)) return cleaned;
  if (/^https?:\/\//i.test(cleaned)) { try { return new URL(cleaned).href; } catch { return ''; } }
  if (cleaned.startsWith('/')) {
    const base = baseUrl(target);
    if (!base) return '';
    try { return new URL(cleaned, base).href; } catch { return ''; }
  }
  return '';
}

function endpointEntry(url, method, status, tool, extra = {}) {
  let parsed;
  try { parsed = new URL(url); } catch { return null; }
  const path = parsed.pathname || '/';
  const interesting = INTERESTING_RE.test(url) || INTERESTING_RE.test(path);
  const kind = /(^|\/)(graphql|gql)(\/|$|\?)/i.test(path) ? 'graphql' : /(^|\/)(api|rest|rpc)(\/|$|\?)/i.test(path) || /^\/v\d+(\/|$)/i.test(path) ? 'api' : 'path';
  const key = `${method}|${url}`;
  return {
    id: `ep_${Math.abs([...key].reduce((h, c) => (Math.imul(31, h) + c.charCodeAt(0)) | 0, 7)).toString(16).padStart(8, '0').slice(0, 10)}`,
    raw: url,
    url,
    normalized: path,
    method: method || 'GET',
    kind,
    host: parsed.host,
    path,
    status: status === undefined || status === null ? undefined : Number(status),
    interesting,
    tags: [...new Set(['tool-import', tool, ...(interesting ? ['interesting'] : []), ...(extra.tags || [])])],
    sources: [{ scriptId: `tool:${tool}`, file: `tool:${tool}`, line: 0, toolRunId: extra.toolRunId || '', reason: extra.reason || '' }],
  };
}

function pushResult(out, { url, method, status, tool, target, extra, lead }) {
  const norm = normalizeUrl(url, target);
  if (!norm) return;
  const ep = endpointEntry(norm, method, status, tool, { ...extra, toolRunId: extra?.toolRunId });
  if (ep) out.endpoints.push(ep);
  if (lead) out.leads.push({ ...lead, endpoint: norm });
}

function parseNucleiObj(obj, target, tool, extra) {
  if (!obj || typeof obj !== 'object') return null;
  const tmpl = String(obj['template-id'] || obj.templateID || obj.template || '').trim();
  const info = obj.info || {};
  const name = String(info.name || tmpl || 'Nuclei finding').slice(0, 200);
  const severity = String(info.severity || 'info').toLowerCase();
  const tags = Array.isArray(info.tags) ? info.tags.map(String) : String(info.tags || '').split(',').map((s) => s.trim()).filter(Boolean);
  const matched = String(obj['matched-at'] || obj.matchedAt || obj.host || obj.url || '').trim();
  const url = normalizeUrl(matched, target);
  if (!url) return null;
  const priority = { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4', info: 'P5' }[severity] || 'P4';
  const category = /xss/i.test(tags.join(' ') + tmpl) ? 'xss' : /sqli|sql/i.test(tags.join(' ') + tmpl) ? 'injection' : /ssrf/i.test(tags.join(' ') + tmpl) ? 'injection' : /cve|vuln/i.test(tags.join(' ') + tmpl) ? 'supply-chain' : /exposure|secret|token/i.test(tags.join(' ') + tmpl) ? 'secrets' : /misconfig|header|tls/i.test(tags.join(' ') + tmpl) ? 'config' : 'web';
  const evidence = { file: `tool:${tool}`, endpoint: url, line: 0, snippet: String(obj['extracted-results'] || obj['matcher-name'] || obj['matched-at'] || name).slice(0, 1200), key: `tool:${tool}:${tmpl}:${url}` };
  const lead = {
    id: newId('lead'), kind: 'nuclei-finding', category, priority, confidence: 'medium', severity,
    title: `Nuclei match: ${name}`, description: `Nuclei template ${tmpl} matched ${url} (severity=${severity}). This is scanner output, not a verified finding.`,
    why: String(info.description || '').slice(0, 600) || 'Scanner signature matched; confirm live impact before reporting.',
    suggestedTest: `Re-check ${url} with http_request/browser, verify the matched condition and concrete impact, then submit_finding with verified:true and exact evidence only if reproducible.`,
    evidence, tags: ['tool-import', 'nuclei', ...tags.slice(0, 6), ...(tmpl ? [`nuclei:${tmpl}`] : [])],
  };
  return { url, lead, extra: { ...extra, tags: ['nuclei', ...tags.slice(0, 5)] } };
}

export function parseScannerOutput(tool, raw, { target = '', toolRunId = '', reason = '' } = {}) {
  const cleanTool = String(tool || '').toLowerCase();
  const text = String(raw || '').replace(ANSI_RE, '');
  const extra = { toolRunId, reason };
  const out = { tool: cleanTool, format: 'text', endpoints: [], leads: [] };
  if (!text.trim()) return out;

  if (cleanTool === 'nuclei') {
    let matchedJson = false;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = cleanLine(rawLine);
      if (!line) continue;
      if (line.startsWith('{')) {
        try {
          const obj = JSON.parse(line);
          const r = parseNucleiObj(obj, target, cleanTool, extra);
          if (r) { out.endpoints.push(endpointEntry(r.url, String(obj['request-method'] || obj.method || 'GET').toUpperCase(), obj['response-status'] || obj['status-code'], cleanTool, r.extra)); out.leads.push(r.lead); matchedJson = true; }
          continue;
        } catch { }
      }
      const m = line.match(/^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(.+)$/);
      if (m) {
        const [, tmpl, , sev, urlPart] = m;
        const r = parseNucleiObj({ 'template-id': tmpl, info: { name: tmpl, severity: sev }, 'matched-at': urlPart }, target, cleanTool, extra);
        if (r) { out.endpoints.push(endpointEntry(r.url, 'GET', undefined, cleanTool, r.extra)); out.leads.push(r.lead); matchedJson = true; }
      }
    }
    if (matchedJson) out.format = 'nuclei';
    return out;
  }

  if (cleanTool === 'katana') {
    let jsonCount = 0;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = cleanLine(rawLine);
      if (!line) continue;
      if (line.startsWith('{')) {
        try {
          const obj = JSON.parse(line);
          const url = obj.request?.endpoint || obj.request?.url || obj.endpoint || obj.url;
          if (url) { jsonCount++; pushResult(out, { url, method: String(obj.request?.method || obj.method || 'GET').toUpperCase(), status: obj.response?.status_code, tool: cleanTool, target, extra, lead: null }); }
          continue;
        } catch { }
      }
      const m = line.match(/https?:\/\/[^\s"'<>]+/i);
      if (m) pushResult(out, { url: m[0], method: 'GET', status: undefined, tool: cleanTool, target, extra });
    }
    if (jsonCount) out.format = 'katana-jsonl';
    return out;
  }

  if (cleanTool === 'ffuf' || cleanTool === 'ffuf_vhost' || cleanTool === 'ffuf_params' || cleanTool === 'feroxbuster' || cleanTool === 'dirsearch' || cleanTool === 'wfuzz' || cleanTool === 'gobuster') {
    // Try whole-document ffuf JSON first.
    try {
      const doc = JSON.parse(text);
      const rows = Array.isArray(doc?.results) ? doc.results : [];
      if (rows.length) {
        out.format = 'ffuf-json';
        for (const r of rows) {
          const url = r.url || (r.input ? new URL(r.input, baseUrl(target) || target).href : '');
          pushResult(out, { url, method: String(r.method || 'GET').toUpperCase(), status: r.status, tool: cleanTool, target, extra });
        }
        return out;
      }
    } catch { }
    for (const rawLine of text.split(/\r?\n/)) {
      const line = cleanLine(rawLine);
      if (!line) continue;
      if (line.startsWith('{')) {
        try {
          const obj = JSON.parse(line);
          const url = obj.url || obj.input || obj.endpoint;
          if (url) pushResult(out, { url, method: String(obj.method || 'GET').toUpperCase(), status: obj.status, tool: cleanTool, target, extra });
          continue;
        } catch { }
      }
      let m = line.match(/^(https?:\/\/\S+)\s+\[Status:\s*(\d+)/i);
      if (m) { pushResult(out, { url: m[1], method: 'GET', status: m[2], tool: cleanTool, target, extra }); continue; }
      m = line.match(/^(\/\S*)\s+\(Status:\s*(\d+)\)/i);
      if (m) { pushResult(out, { url: m[1], method: 'GET', status: m[2], tool: cleanTool, target, extra }); continue; }
      m = line.match(/^(\d{3})\s+\w+\s+\d+l\s+\d+w\s+\d+c\s+(https?:\/\/\S+)/i);
      if (m) { pushResult(out, { url: m[2], method: 'GET', status: m[1], tool: cleanTool, target, extra }); continue; }
      m = line.match(/^(\d{3})\s+\S+\s+(https?:\/\/\S+)/);
      if (m) { pushResult(out, { url: m[2], method: 'GET', status: m[1], tool: cleanTool, target, extra }); continue; }
      m = line.match(/^(\d+):\s*(\d{3})\s+.*?(https?:\/\/\S+)/);
      if (m) { pushResult(out, { url: m[3], method: 'GET', status: m[2], tool: cleanTool, target, extra }); continue; }
      m = line.match(/(https?:\/\/[^\s"'<>]+)/);
      if (m) pushResult(out, { url: m[1], method: 'GET', status: undefined, tool: cleanTool, target, extra });
    }
    return out;
  }

  // Generic URL extractor for other tools.
  let count = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = cleanLine(rawLine);
    if (!line) continue;
    if (line.startsWith('{')) {
      try {
        const obj = JSON.parse(line);
        const url = obj.url || obj.endpoint || obj['matched-at'] || obj.request?.endpoint;
        if (url) { count++; pushResult(out, { url, method: String(obj.method || obj.request?.method || 'GET').toUpperCase(), status: obj.status || obj.status_code || obj.response?.status_code, tool: cleanTool, target, extra }); continue; }
      } catch { }
    }
    for (const m of line.matchAll(/https?:\/\/[^\s"'<>),]+/gi)) { count++; pushResult(out, { url: m[0], method: 'GET', status: undefined, tool: cleanTool, target, extra }); }
  }
  if (count) out.format = 'generic-urls';
  return out;
}

export function ingestScannerOutput(scan, { tool = '', output = '', target = '', toolRunId = '', reason = '' } = {}) {
  if (!scan) return { addedEndpoints: 0, addedLeads: 0, totalEndpoints: 0, totalLeads: 0, format: 'none' };
  const parsed = parseScannerOutput(tool, output, { target, toolRunId, reason });
  scan.endpoints = Array.isArray(scan.endpoints) ? scan.endpoints : [];
  scan.leads = Array.isArray(scan.leads) ? scan.leads : [];
  const existingEp = new Set(scan.endpoints.map((e) => `${String(e.method || 'GET').toUpperCase()}|${e.url || ''}`));
  let addedEndpoints = 0;
  for (const ep of parsed.endpoints) {
    const key = `${ep.method}|${ep.url}`;
    if (existingEp.has(key)) continue;
    existingEp.add(key);
    scan.endpoints.push(ep);
    addedEndpoints++;
    if (scan.endpoints.length >= 4000) break;
  }
  const existingLeads = new Set(scan.leads.map((l) => l.evidence?.key || `${l.kind}|${l.title}|${l.evidence?.endpoint || ''}`));
  let addedLeads = 0;
  for (const lead of parsed.leads) {
    const key = lead.evidence?.key || `${lead.kind}|${lead.title}|${lead.endpoint || ''}`;
    if (existingLeads.has(key)) continue;
    existingLeads.add(key);
    scan.leads.push(lead);
    addedLeads++;
  }
  scan.toolImports = Array.isArray(scan.toolImports) ? scan.toolImports : [];
  scan.toolImports.push({
    id: newId('imp'), tool: parsed.tool, format: parsed.format, toolRunId: toolRunId || '',
    addedEndpoints, addedLeads, parsedEndpoints: parsed.endpoints.length, parsedLeads: parsed.leads.length,
    at: new Date().toISOString(), reason: String(reason || '').slice(0, 200),
  });
  if (scan.toolImports.length > 80) scan.toolImports.splice(0, scan.toolImports.length - 80);
  try { recomputeStats(scan); } catch { }
  try { ensureExplorationGraph(scan, true); } catch { }
  return { addedEndpoints, addedLeads, totalEndpoints: scan.endpoints.length, totalLeads: scan.leads.length, format: parsed.format, tool: parsed.tool };
}
