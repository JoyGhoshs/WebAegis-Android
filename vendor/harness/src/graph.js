function hashId(type, key) {
  let h = 0;
  const s = `${type}|${key}`;
  for (let i = 0; i < s.length; i++) h = (Math.imul(31, h) + s.charCodeAt(i)) | 0;
  return `${type}_${Math.abs(h).toString(36).slice(0, 10)}`;
}

function hostOf(raw) {
  try { return new URL(raw).host.toLowerCase(); } catch { return ''; }
}

export function buildExplorationGraph(scan = {}) {
  const nodes = new Map();
  const edges = [];
  const edgeSeen = new Set();
  const maxNodes = 2600;
  const addNode = (type, key, label, meta = {}) => {
    if (!key || nodes.size >= maxNodes) return null;
    const id = hashId(type, key);
    if (!nodes.has(id)) {
      const node = { id, type, key: String(key).slice(0, 500), label: String(label || key).replace(/\s+/g, ' ').slice(0, 220), ...meta };
      nodes.set(id, node);
    } else if (meta && Object.keys(meta).length) {
      Object.assign(nodes.get(id), meta);
    }
    return id;
  };
  const addEdge = (from, to, type, label = '') => {
    if (!from || !to) return;
    const key = `${from}|${type}|${to}`;
    if (edgeSeen.has(key) || edges.length >= 8000) return;
    edgeSeen.add(key);
    edges.push({ id: `e_${edges.length + 1}`, from, to, type, label: String(label || '').slice(0, 160) });
  };

  const target = scan.config?.target || scan.target || '';
  const configuredTargets = Array.isArray(scan.config?.targets) ? scan.config.targets.filter(Boolean) : [];
  const rootId = addNode('target', target || 'target', target || 'target', { url: target, targets: configuredTargets, scopeInclude: scan.config?.scopeInclude || [], scopeExclude: scan.config?.scopeExclude || [] });
  for (const t of configuredTargets.slice(0, 12)) {
    const tid = addNode('target', t, t, { url: t });
    if (rootId && tid) addEdge(rootId, tid, 'has_target');
  }

  const hostIds = new Map();
  const hostNode = (host) => {
    if (!host) return null;
    if (hostIds.has(host)) return hostIds.get(host);
    const id = addNode('host', host, host, { host });
    hostIds.set(host, id);
    if (rootId) addEdge(rootId, id, 'has_host');
    return id;
  };

  for (const p of (scan.pages || []).slice(0, 120)) {
    const id = addNode('page', p.url || p.finalUrl || p.title || '', p.url || '(page)', { url: p.url || '', title: p.title || '', status: p.status, depth: p.depth });
    if (rootId) addEdge(rootId, id, 'crawled_page');
  }
  for (const s of (scan.scripts || []).slice(0, 160)) {
    const id = addNode('script', s.url || s.id || '', s.url || s.id || '(script)', { url: s.url || '', kind: s.kind || '', size: s.size || 0, scriptId: s.id || '' });
    if (rootId) addEdge(rootId, id, 'captured_script');
  }
  for (const e of (scan.endpoints || []).slice(0, 1000)) {
    const url = e.url || e.raw || '';
    if (!url) continue;
    const id = addNode('endpoint', `${e.method || 'GET'} ${url}`, `${e.method || 'GET'} ${url}`, { url, method: e.method || 'GET', kind: e.kind || 'path', interesting: Boolean(e.interesting), tags: (e.tags || []).slice(0, 8), status: e.status });
    const h = hostNode(e.host || hostOf(url));
    if (h) addEdge(h, id, 'exposes');
    for (const src of (e.sources || []).slice(0, 3)) {
      if (src.scriptId && String(src.scriptId).startsWith('tool:')) {
        const tid = addNode('tool', src.scriptId, src.scriptId, { scriptId: src.scriptId });
        if (tid) addEdge(tid, id, 'discovered');
      }
    }
  }
  const addFindings = (list, nodeType) => {
    for (const f of (list || []).slice(0, 400)) {
      const id = addNode(nodeType, f.id || f.title || '', f.title || f.id || nodeType, { findingId: f.id || '', severity: f.severity || '', category: f.category || '', findingType: f.type || '', state: f.validation?.state || (f.verified ? 'confirmed' : 'unproven'), verified: Boolean(f.verified) });
      if (!id) continue;
      if (rootId) addEdge(rootId, id, nodeType === 'finding' ? 'has_finding' : 'has_candidate');
      const ep = f.evidence?.endpoint || f.evidence?.file || '';
      if (ep && /^https?:/i.test(ep)) {
        const eid = addNode('endpoint', `${f.evidence?.method || 'GET'} ${ep}`, `${f.evidence?.method || 'GET'} ${ep}`, { url: ep });
        const h = hostNode(hostOf(ep));
        if (h && eid) addEdge(h, eid, 'exposes');
        if (eid) addEdge(eid, id, nodeType === 'finding' ? 'proven_at' : 'candidate_at');
      }
    }
  };
  addFindings(scan.findings, 'finding');
  addFindings(scan.candidates, 'candidate');
  for (const l of (scan.leads || []).slice(0, 400)) {
    const id = addNode('lead', l.id || `${l.kind}:${l.title}`, l.title || l.kind || '(lead)', { kind: l.kind || '', priority: l.priority || '', confidence: l.confidence || '', endpoint: l.evidence?.endpoint || '' });
    if (rootId) addEdge(rootId, id, 'has_lead');
    if (l.evidence?.endpoint) {
      const h = hostNode(hostOf(l.evidence.endpoint));
      if (h) addEdge(h, id, 'lead_for');
    }
  }
  for (const r of (scan.requests || []).slice(0, 300)) {
    const id = addNode('request', r.id || `${r.method} ${r.url}`, `${r.method || 'GET'} ${r.url || ''}`, { url: r.url || '', method: r.method || 'GET', status: r.status, reason: r.reason || '' });
    if (rootId) addEdge(rootId, id, 'http_request');
  }
  for (const p of (scan.probes || []).slice(0, 150)) {
    const id = addNode('probe', p.id || `${p.method} ${p.url}`, `GET ${p.url || ''}`, { url: p.url || '', method: 'GET', status: p.status, reason: p.reason || '' });
    if (rootId) addEdge(rootId, id, 'probe');
  }
  for (const t of (scan.toolRuns || []).slice(0, 200)) {
    const id = addNode('tool_run', t.id || `${t.tool}:${t.target}`, `${t.tool || 'tool'} -> ${t.target || ''}`, { tool: t.tool || '', target: t.target || '', ok: Boolean(t.ok), exitCode: t.exitCode, reason: t.reason || '' });
    if (rootId) addEdge(rootId, id, 'tool_run');
  }
  for (const s of (scan.ssrfTests || []).slice(0, 100)) {
    const id = addNode('ssrf_test', s.id || s.oob_test_id || '', `${s.method || 'GET'} ${s.endpoint || ''} [${s.result || 'unconfirmed'}]`, { endpoint: s.endpoint || '', result: s.result || 'unconfirmed', location: s.location || '', param: s.param || '', payloadHost: s.payload_host || '' });
    if (rootId) addEdge(rootId, id, 'ssrf_test');
    if (s.interaction) {
      const iid = addNode('oob', s.interaction.fullId || s.payload_host || '', `OOB ${String(s.interaction.protocol || '').toUpperCase()} ${s.payload_host || ''}`, { protocol: s.interaction.protocol || '', remoteAddress: s.interaction.remoteAddress || '', timestamp: s.interaction.timestamp || '' });
      if (iid) addEdge(id, iid, 'confirmed_by');
    }
  }
  for (const step of (scan.plan?.steps || []).slice(0, 120)) {
    const id = addNode('plan_step', step.id || step.title || '', `${step.id || ''} ${step.title || ''}`.trim(), { agent: step.agent || '', status: step.status || '', priority: step.priority || '' });
    if (rootId) addEdge(rootId, id, 'plan_step');
    if (step.agent) {
      const aid = addNode('agent', step.agent, step.agent, { agentId: step.agent });
      if (aid) addEdge(id, aid, 'assigned_to');
    }
  }
  for (const a of (scan.agents || []).slice(0, 40)) {
    addNode('agent', a.id || a.name || '', a.name || a.id || 'agent', { agentId: a.id || '', status: a.status || '', mode: a.mode || '' });
  }

  const nodeList = [...nodes.values()];
  const byType = {};
  for (const n of nodeList) byType[n.type] = (byType[n.type] || 0) + 1;
  const edgeByType = {};
  for (const e of edges) edgeByType[e.type] = (edgeByType[e.type] || 0) + 1;
  return {
    id: scan.id || '',
    target,
    updatedAt: new Date().toISOString(),
    stats: { nodes: nodeList.length, edges: edges.length, byType, edgeByType, truncated: nodes.size >= maxNodes },
    nodes: nodeList,
    edges,
  };
}

export function ensureExplorationGraph(scan, force = false) {
  if (!scan) return null;
  if (!force && scan.graph && scan.graph.version === 2) return scan.graph;
  const g = buildExplorationGraph(scan);
  g.version = 2;
  scan.graph = g;
  return g;
}

export function graphPlanningSummary(scan, limit = 18) {
  if (!scan) return '';
  const g = scan.graph || ensureExplorationGraph(scan);
  if (!g?.stats) return 'Exploration graph not available.';
  const lines = [graphSummaryText(g, 10)];
  const hosts = (g.nodes || []).filter((n) => n.type === 'host').map((n) => n.host || n.label).filter(Boolean).slice(0, 30);
  if (hosts.length) lines.push(`Assets/hosts in graph (${hosts.length}): ${hosts.join(', ')}`);
  const testedPaths = new Set();
  for (const r of [...(scan.requests || []), ...(scan.probes || []), ...(scan.findings || []).map((f) => ({ url: f.evidence?.endpoint || f.evidence?.file }))]) {
    const raw = r && r.url ? r.url : '';
    if (!raw) continue;
    try { testedPaths.add(new URL(raw).pathname); } catch { if (raw.startsWith('/')) testedPaths.add(raw); }
  }
  const endpoints = (g.nodes || []).filter((n) => n.type === 'endpoint');
  const untouched = endpoints.filter((e) => {
    try { return !testedPaths.has(new URL(e.url || e.key || '').pathname); } catch { return true; }
  }).slice(0, limit);
  if (untouched.length) lines.push(`Untouched graph endpoints (${untouched.length} shown): ${untouched.map((e) => `${e.method || 'GET'} ${e.url || e.label}`).join(' | ')}`);
  const hostsWithoutEndpoints = (g.nodes || []).filter((n) => n.type === 'host' && !(g.edges || []).some((e) => e.from === n.id && e.type === 'exposes')).map((n) => n.label).slice(0, 12);
  if (hostsWithoutEndpoints.length) lines.push(`Hosts without tested endpoints: ${hostsWithoutEndpoints.join(', ')}`);
  const openCandidates = [...(scan.candidates || []), ...(scan.findings || []).filter((f) => !(f.validation?.state === 'confirmed' && f.verified))].slice(0, 10).map((f) => `${f.id}:${f.title}`);
  if (openCandidates.length) lines.push(`Open candidates to resolve: ${openCandidates.join(' | ')}`);
  const leads = (scan.leads || []).slice(0, 8).map((l) => `${l.kind}:${l.title}`);
  if (leads.length) lines.push(`Leads to verify: ${leads.join(' | ')}`);
  return lines.join('\n');
}

export function graphSummaryText(graph, limit = 12) {
  if (!graph?.stats) return 'Exploration graph not built yet.';
  const stats = graph.stats;
  const lines = [`EXPLORATION GRAPH: ${stats.nodes} node(s), ${stats.edges} edge(s) updated ${graph.updatedAt || ''}`];
  lines.push(`nodes: ${Object.entries(stats.byType || {}).map(([k, v]) => `${k}=${v}`).join(', ')}`);
  const interesting = (graph.nodes || []).filter((n) => ['endpoint', 'finding', 'candidate', 'lead', 'ssrf_test'].includes(n.type)).slice(0, limit);
  if (interesting.length) lines.push('key nodes: ' + interesting.map((n) => `${n.type}:${n.label}`).join(' | '));
  return lines.join('\n');
}
