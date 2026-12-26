import { icon } from './icons.js';
import { state, esc, truncMid, timeAgo, ROLE_ICONS } from './core.js';

function parsePath(raw) {
  try {
    const s = String(raw || '');
    if (/^https?:\/\//i.test(s)) return new URL(s).pathname || '/';
    return new URL(s, 'https://local.invalid').pathname || '/';
  } catch { return String(raw || '').split(/[?#]/)[0]; }
}

function pathMatches(a, b) {
  const pa = parsePath(a);
  const pb = parsePath(b);
  if (!pa || !pb) return false;
  return pa === pb || (pa.length > 2 && pb.length > 2 && (pa.endsWith(pb) || pb.endsWith(pa)));
}

export function buildExplorationGraph(scan = {}) {
  const nodes = [];
  const edges = [];
  const byId = new Map();
  const addNode = (id, type, label, sub = '', extra = {}) => {
    if (byId.has(id)) return byId.get(id);
    const node = { id, type, label: String(label || id).slice(0, 120), sub: String(sub || '').slice(0, 140), extra, hidden: false };
    nodes.push(node);
    byId.set(id, node);
    return node;
  };
  const addEdge = (from, to, kind = 'link') => {
    if (!from || !to || from === to) return;
    if (edges.some((e) => e.from === from && e.to === to && e.kind === kind)) return;
    edges.push({ from, to, kind });
  };
  const targetLabel = scan.config?.target || scan.target || 'target';
  addNode('target', 'target', targetLabel, `${scan.status || 'scan'} · ${scan.crawlerMode || 'recon'}`, { url: targetLabel, status: scan.status || '' });

  const pages = (scan.pages || []).slice(0, 8);
  for (let i = 0; i < pages.length; i++) {
    const p = pages[i];
    const id = `page:${i}`;
    addNode(id, 'page', p.title || parsePath(p.url), p.url, { url: p.url, status: p.status || '', depth: p.depth || 0 });
    addEdge('target', id, 'crawl');
  }
  const scripts = (scan.scripts || []).slice(0, 10);
  for (let i = 0; i < scripts.length; i++) {
    const s = scripts[i];
    const id = `script:${s.id || i}`;
    addNode(id, 'script', s.url ? String(s.url).split('/').pop().slice(0, 60) : 'script', `${s.kind || 'script'} · ${s.size || 0} bytes`, { url: s.url, kind: s.kind, size: s.size });
    addEdge('target', id, 'asset');
  }
  const forms = (scan.forms || []).slice(0, 6);
  for (let i = 0; i < forms.length; i++) {
    const f = forms[i];
    const id = `form:${i}`;
    addNode(id, 'form', `${f.method || 'GET'} ${parsePath(f.action || '')}`, (f.inputs || []).map((x) => x.name).filter(Boolean).slice(0, 6).join(', ') || 'form', { url: f.action || '', page: f.pageUrl || '', hasPassword: Boolean(f.hasPassword), fields: (f.inputs || []).slice(0, 12) });
    addEdge('target', id, 'form');
  }
  const eps = [...(scan.endpoints || [])].sort((a, b) => Number(Boolean(b.interesting)) - Number(Boolean(a.interesting))).slice(0, 26);
  const epIds = new Map();
  for (let i = 0; i < eps.length; i++) {
    const e = eps[i];
    const id = `endpoint:${i}`;
    epIds.set(e.url, id);
    addNode(id, 'endpoint', `${e.method || 'GET'} ${e.path || parsePath(e.url)}`, (e.tags || []).slice(0, 5).join(', ') || e.kind || 'endpoint', { url: e.url, method: e.method || 'GET', kind: e.kind || '', tags: e.tags || [], sources: e.sources || [], interesting: Boolean(e.interesting) });
    const src = e.sources?.[0]?.file || '';
    const scriptNode = scripts.findIndex((s) => s.url && src && (s.url === src || src.includes(s.url) || s.url.includes(src)));
    if (scriptNode >= 0) addEdge(`script:${scripts[scriptNode].id || scriptNode}`, id, 'extract');
    else if (src) addEdge('target', id, 'source');
    else addEdge('target', id, 'endpoint');
  }
  const samples = (scan.apiSamples || []).slice(0, 14);
  for (let i = 0; i < samples.length; i++) {
    const s = samples[i];
    const id = `api:${i}`;
    addNode(id, 'api', `${s.method || 'GET'} ${parsePath(s.url)}`, `${s.status || '?'} · ${String(s.contentType || '').split(';')[0]}`, { url: s.url, status: s.status, contentType: s.contentType, requestBodyPreview: s.requestBodyPreview || '', responsePreview: String(s.responsePreview || '').slice(0, 600) });
    const ep = eps.find((e) => pathMatches(e.url, s.url));
    if (ep) addEdge(epIds.get(ep.url), id, 'traffic');
    else addEdge('target', id, 'traffic');
  }
  const allFindings = [...(scan.findings || []).map((f) => ({ f, bucket: 'finding' })), ...(scan.candidates || []).map((f) => ({ f, bucket: 'candidate' }))].sort((a, b) => ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 }[b.f.severity] || 0) - ({ critical: 5, high: 4, medium: 3, low: 2, info: 1 }[a.f.severity] || 0)).slice(0, 26);
  for (let i = 0; i < allFindings.length; i++) {
    const { f, bucket } = allFindings[i];
    const id = `finding:${f.id}`;
    addNode(id, bucket, f.title, `${f.severity || 'info'} · ${f.category || ''}/${f.type || ''}`, {
      findingId: f.id, severity: f.severity || 'info', category: f.category || '', type: f.type || '', validation: f.validation?.state || 'unproven',
      endpoint: f.evidence?.endpoint || '', file: f.evidence?.file || '', occurrences: f.occurrences || 1, source: f.source || '', agent: f.agent || '', verified: Boolean(f.verified),
    });
    const ep = eps.find((e) => pathMatches(e.url, f.evidence?.endpoint || f.evidence?.file));
    if (ep) addEdge(epIds.get(ep.url), id, bucket === 'finding' ? 'finding' : 'candidate');
    else if (f.evidence?.file) {
      const sm = scripts.find((s) => s.url === f.evidence.file || String(f.evidence.file).includes(s.url || '\u0000'));
      if (sm) addEdge(`script:${sm.id}`, id, bucket === 'finding' ? 'finding' : 'candidate');
      else addEdge('target', id, bucket === 'finding' ? 'finding' : 'candidate');
    } else addEdge('target', id, bucket === 'finding' ? 'finding' : 'candidate');
  }
  const leads = (scan.leads || []).slice(0, 12);
  for (let i = 0; i < leads.length; i++) {
    const l = leads[i];
    const id = `lead:${i}`;
    addNode(id, 'lead', l.title, `${l.priority || 'medium'} · ${l.kind || 'lead'}`, { kind: l.kind, priority: l.priority, confidence: l.confidence, suggestedTest: String(l.suggestedTest || '').slice(0, 400), endpoint: l.evidence?.endpoint || '', file: l.evidence?.file || '' });
    const ep = eps.find((e) => pathMatches(e.url, l.evidence?.endpoint || l.evidence?.file));
    if (ep) addEdge(epIds.get(ep.url), id, 'lead');
    else addEdge('target', id, 'lead');
  }
  const agents = (scan.agents || []).slice(0, 10);
  for (let i = 0; i < agents.length; i++) {
    const a = agents[i];
    const id = `agent:${a.id}`;
    addNode(id, 'agent', a.name || a.id, `${a.status || ''} · ${a.steps || 0} steps`, { agentId: a.id, status: a.status, mode: a.mode || '', steps: a.steps || 0, tokens: a.tokens || 0, summary: String(a.summary || '').slice(0, 500) });
    addEdge(id, 'target', 'supervise');
    for (const item of allFindings) {
      const f = item.f;
      if (String(f.source || '').startsWith(`agent:${a.id}`) || f.agent === a.id) addEdge(id, `finding:${f.id}`, 'submitted');
    }
  }
  const actions = [];
  for (const t of (scan.toolRuns || []).slice(-6)) actions.push({ type: 'tool', label: t.tool, sub: `${t.ok ? 'ok' : `exit ${t.exitCode}`} · ${t.target}`, meta: t });
  for (const b of (scan.browserActions || []).slice(-6)) actions.push({ type: 'browser', label: b.tool, sub: b.summary || b.input, meta: b });
  for (const r of (scan.requests || []).slice(-6)) actions.push({ type: 'request', label: `${r.method || 'GET'} ${r.status || ''}`, sub: r.url, meta: r });
  for (const p of (scan.probes || []).slice(-4)) actions.push({ type: 'probe', label: `GET ${p.status || ''}`, sub: p.url, meta: p });
  for (let i = 0; i < actions.length; i++) {
    const act = actions[i];
    const id = `action:${i}`;
    addNode(id, act.type, act.label, act.sub, act.meta);
    const ep = eps.find((e) => pathMatches(e.url, act.meta?.url || ''));
    if (ep) addEdge('target', id, 'action');
    else addEdge('target', id, 'action');
  }
  const timeline = [];
  const pushT = (at, type, agent, text, extra = {}) => { if (!text) return; timeline.push({ at: at || '', ts: Date.parse(at || '') || 0, type, agent: agent || '', text: String(text).slice(0, 500), extra }); };
  for (const s of (scan.plan?.steps || [])) pushT(s.finishedAt || s.startedAt, 'plan', s.agent, `${s.id} ${s.title} — ${s.status}${s.resultSummary ? `: ${s.resultSummary}` : ''}`);
  for (const e of (scan.blackboard || []).slice(-20)) pushT(e.createdAt, 'blackboard', e.agentName || e.agentId, `[${e.kind || 'note'}] ${e.text}`);
  for (const t of (scan.toolRuns || []).slice(-25)) pushT(t.at, 'tool', 'agent', `${t.tool} ${t.target} — ${t.ok ? 'ok' : `exit ${t.exitCode}`}${t.outputPreview ? `: ${t.outputPreview}` : ''}`);
  for (const b of (scan.browserActions || []).slice(-30)) pushT(b.at, 'browser', 'agent', `${b.tool} — ${b.summary || b.input || ''}`);
  for (const r of (scan.requests || []).slice(-30)) pushT(r.at, 'request', 'agent', `${r.method || 'GET'} ${r.status || ''} ${r.url}${r.reason ? ` — ${r.reason}` : ''}`);
  for (const p of (scan.probes || []).slice(-20)) pushT(p.at, 'probe', 'agent', `GET ${p.status} ${p.url}${p.reason ? ` — ${p.reason}` : ''}`);
  for (const f of [...(scan.findings || []), ...(scan.candidates || [])].slice(-20)) pushT(f.updatedAt || f.createdAt, 'finding', f.agent || f.source || '', `${f.validation?.state || 'candidate'}: ${f.title} (${f.severity || 'info'})`);
  for (const a of agents) if (a.summary) pushT(a.finishedAt || a.startedAt, 'agent', a.name || a.id, a.summary);
  timeline.sort((a, b) => b.ts - a.ts);
  const counts = {};
  for (const n of nodes) counts[n.type] = (counts[n.type] || 0) + 1;
  return { nodes, edges, byId, timeline: timeline.slice(0, 90), stats: { nodes: nodes.length, edges: edges.length, counts, findings: (scan.findings || []).length, candidates: (scan.candidates || []).length, leads: (scan.leads || []).length, endpoints: (scan.endpoints || []).length, requests: (scan.requests || []).length, probes: (scan.probes || []).length, toolRuns: (scan.toolRuns || []).length, browserActions: (scan.browserActions || []).length } };
}

const COLORS = {
  target: '#7c5cff', page: '#22d3ee', script: '#38bdf8', form: '#a78bfa', endpoint: '#2dd4bf', api: '#34d399',
  finding: '#fb7185', candidate: '#fbbf24', lead: '#f472b6', agent: '#8b5cf6', tool: '#94a3b8', browser: '#06b6d4', request: '#6366f1', probe: '#f59e0b',
};

const COLUMN = { agent: 0, target: 1, page: 2, script: 2, form: 2, endpoint: 3, api: 3, finding: 4, candidate: 4, lead: 4, tool: 5, browser: 5, request: 5, probe: 5 };
const COL_X = [70, 250, 450, 670, 900, 1120];
const NODE_W = 160;
const NODE_H = 40;

function matchesFilter(type, filter) {
  if (!filter || filter === 'all') return true;
  if (filter === 'recon') return ['target', 'page', 'script', 'form'].includes(type);
  if (filter === 'endpoints') return ['endpoint', 'api'].includes(type);
  if (filter === 'findings') return ['finding', 'candidate', 'lead'].includes(type);
  if (filter === 'agents') return ['agent'].includes(type);
  if (filter === 'activity') return ['tool', 'browser', 'request', 'probe'].includes(type);
  return true;
}

const FILTERS = [['all', 'All'], ['recon', 'Recon'], ['endpoints', 'Endpoints / API'], ['findings', 'Findings & Leads'], ['agents', 'Agents'], ['activity', 'Activity']];

export function renderExplorationTab(scan) {
  const graph = buildExplorationGraph(scan);
  const ex = state.exploration || { filter: 'all', selected: '', zoom: 1 };
  const filter = ex.filter || 'all';
  const selectedId = ex.selected || '';
  const zoom = Math.min(1.8, Math.max(0.6, Number(ex.zoom) || 1));
  const cols = COL_X.map(() => []);
  for (const n of graph.nodes) {
    const col = COLUMN[n.type] ?? 2;
    n._col = col;
    cols[col].push(n);
  }
  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const gap = 14;
  const colH = maxRows * (NODE_H + gap);
  const H = Math.max(520, colH + 40);
  const W = 1290;
  for (let ci = 0; ci < cols.length; ci++) {
    const list = cols[ci];
    const total = list.length * (NODE_H + gap) - gap;
    const startY = Math.max(20, (H - total) / 2);
    for (let i = 0; i < list.length; i++) {
      list[i]._x = COL_X[ci];
      list[i]._y = startY + i * (NODE_H + gap);
    }
  }
  const visible = (n) => matchesFilter(n.type, filter);
  const selected = graph.byId.get(selectedId) || null;
  const connected = selected ? new Set(graph.edges.filter((e) => e.from === selected.id || e.to === selected.id).flatMap((e) => [e.from, e.to])) : null;
  const edgeHtml = graph.edges.map((e) => {
    const a = graph.byId.get(e.from);
    const b = graph.byId.get(e.to);
    if (!a || !b) return '';
    const active = selected && (e.from === selected.id || e.to === selected.id);
    const dim = (filter !== 'all' && (!visible(a) || !visible(b))) || (selected && !active);
    const x1 = a._x + NODE_W, y1 = a._y + NODE_H / 2;
    const x2 = b._x, y2 = b._y + NODE_H / 2;
    const mx = (x1 + x2) / 2;
    const color = COLORS[a.type] || '#64748b';
    return `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${color}" stroke-width="${active ? 2 : 1}" opacity="${dim ? 0.08 : active ? 0.9 : 0.32}" class="explore-edge${active ? ' active' : ''}"/>`;
  }).join('');
  const nodeHtml = graph.nodes.map((n) => {
    const dim = !visible(n) || (filter !== 'all' && !matchesFilter(n.type, filter)) || (connected && !connected.has(n.id));
    const sel = selected && selected.id === n.id;
    const color = COLORS[n.type] || '#64748b';
    const display = truncMid(n.label, 28);
    return `<g class="explore-node${dim ? ' dim' : ''}${sel ? ' selected' : ''}" data-action="exploration-node" data-id="${esc(n.id)}" transform="translate(${Math.round(n._x)},${Math.round(n._y)})" style="--nc:${color}"><title>${esc(`${n.type}: ${n.label}${n.sub ? ` (${n.sub})` : ''}`)}</title><rect width="${NODE_W}" height="${NODE_H}" rx="9"></rect><rect width="4" height="${NODE_H}" rx="2" fill="${color}"></rect><text x="13" y="17" class="en-title">${esc(display)}</text><text x="13" y="31" class="en-sub">${esc(truncMid(n.sub || n.type, 30))}</text></g>`;
  }).join('');
  const legend = Object.entries(COLORS).map(([type, color]) => `<span class="explore-legend-item"><i style="background:${color}"></i>${esc(type)} <b>${graph.stats.counts[type] || 0}</b></span>`).join('');
  const detailHtml = selected ? `<div class="explore-detail">
      <div class="explore-detail-head"><span class="explore-type" style="--nc:${COLORS[selected.type] || '#64748b'}">${esc(selected.type)}</span><b>${esc(selected.label)}</b></div>
      <div class="tiny muted" style="margin:6px 0 8px">${esc(selected.sub)}</div>
      <dl class="explore-dl">${Object.entries(selected.extra || {}).filter(([, v]) => v !== '' && v !== null && v !== undefined && typeof v !== 'object').slice(0, 14).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(String(v).slice(0, 280))}</dd>`).join('')}</dl>
      ${Array.isArray(selected.extra?.fields) && selected.extra.fields.length ? `<div class="tiny dim">fields: ${esc(selected.extra.fields.map((x) => x.name || '').join(', '))}</div>` : ''}
      ${selected.extra?.requestBodyPreview ? `<pre class="explore-pre">${esc(String(selected.extra.requestBodyPreview).slice(0, 500))}</pre>` : ''}
      ${selected.extra?.responsePreview ? `<pre class="explore-pre">${esc(String(selected.extra.responsePreview).slice(0, 700))}</pre>` : ''}
      <button type="button" class="btn btn-sm btn-ghost" data-action="exploration-node" data-id="">Clear selection</button>
    </div>` : `<div class="explore-detail"><div class="card-title" style="font-size:13px">${icon('info', 14)} Exploration overview</div><p class="tiny muted">Click any node to inspect what the agent explored and how it connects to other assets and findings. Use the filters and zoom controls to focus the graph.</p><div class="explore-legend">${legend}</div></div>`;
  const timelineHtml = graph.timeline.length ? graph.timeline.slice(0, 70).map((e) => `<div class="explore-event ev-${esc(e.type)}"><span class="ee-time">${esc(e.at ? timeAgo(e.at) : '')}</span><span class="ee-type">${esc(e.type)}</span><span class="ee-text">${esc(e.text)}</span></div>`).join('') : '<div class="tiny dim">No exploration timeline recorded yet.</div>';
  const stats = graph.stats;
  return `<div class="explore-wrap">
    <div class="explore-stats">
      <div class="mini-stat"><div class="mini-label">Graph nodes</div><div class="mini-value">${stats.nodes}</div></div>
      <div class="mini-stat"><div class="mini-label">Edges</div><div class="mini-value">${stats.edges}</div></div>
      <div class="mini-stat"><div class="mini-label">Endpoints</div><div class="mini-value cyan">${stats.endpoints}</div></div>
      <div class="mini-stat"><div class="mini-label">HTTP requests</div><div class="mini-value">${stats.requests}</div></div>
      <div class="mini-stat"><div class="mini-label">Tool runs</div><div class="mini-value">${stats.toolRuns}</div></div>
      <div class="mini-stat"><div class="mini-label">Browser actions</div><div class="mini-value">${stats.browserActions}</div></div>
      <div class="mini-stat"><div class="mini-label">Findings</div><div class="mini-value green">${stats.findings}</div></div>
      <div class="mini-stat"><div class="mini-label">Candidates</div><div class="mini-value amber">${stats.candidates}</div></div>
    </div>
    <div class="card card-pad explore-card">
      <div class="explore-toolbar">
        <div class="filter-row">${FILTERS.map(([k, label]) => `<button type="button" class="chip-filter ${filter === k ? 'active' : ''}" data-action="exploration-filter" data-filter="${k}">${esc(label)}</button>`).join('')}</div>
        <div class="flex gap-6"><button type="button" class="btn btn-sm btn-ghost" data-action="exploration-zoom" data-dir="out" title="Zoom out">-</button><span class="pill">${Math.round(zoom * 100)}%</span><button type="button" class="btn btn-sm btn-ghost" data-action="exploration-zoom" data-dir="in" title="Zoom in">+</button><button type="button" class="btn btn-sm btn-ghost" data-action="exploration-zoom" data-dir="reset">Reset</button></div>
      </div>
      <div class="explore-layout">
        <div class="explore-canvas-wrap">
          <svg class="explore-svg" viewBox="0 0 ${W} ${H}" style="width:${Math.round(W * zoom)}px;height:${Math.round(H * zoom)}px" role="img" aria-label="Assessment exploration graph">
            ${edgeHtml}
            ${nodeHtml}
          </svg>
        </div>
        <div class="explore-side">${detailHtml}</div>
      </div>
    </div>
    <div class="card card-pad">
      <div class="card-head"><div><div class="card-title">${icon('activity', 16)} Exploration timeline <span class="tab-count">${graph.timeline.length}</span></div><div class="card-sub">Plans, agent actions, browser/media, HTTP requests, probes, tools and findings in chronological order</div></div></div>
      <div class="explore-timeline">${timelineHtml}</div>
    </div>
  </div>`;
}


