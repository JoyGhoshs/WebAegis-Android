import { esc, timeAgo, shortTarget, fmtTokens, SEV_ORDER, allScanFindings, isValidFindingUi } from '/core.js';
import { state, ui, cachedScan, activeModel, modelStatus, modelName } from '/m/store.js';
import {
  pane, card, group, row, button, iconButton, severityBar, findingRow, numbers, empty, skeleton, bySeverity, statusText,
  isRunning, plural, MODE_LABEL, callout, searchBox, chips, tag,
} from '/m/parts.js';

const STAGES = { recon: 'Reconnaissance', analyze: 'Analysis', swarm: 'Agent testing', report: 'Report generation' };

export function stageText(scan) {
  if (scan.status === 'queued') return 'Queued';
  return STAGES[scan.stage] || 'Initializing';
}

export function scanRow(scan, selected = false) {
  const stats = scan.stats || {};
  const urgent = (stats.bySeverity?.critical || 0) + (stats.bySeverity?.high || 0);
  const detail = isRunning(scan)
    ? `${stageText(scan)}, ${Math.round(scan.progress || 0)}%`
    : `${scan.mode && scan.mode !== 'offline' ? `${MODE_LABEL[scan.mode]}<b></b>` : ''}${esc(timeAgo(scan.createdAt))}`;
  return row({
    key: `scan-${scan.id}`,
    title: esc(shortTarget(scan)),
    sub: `<span class="line">${statusText(scan.status)}<b></b>${detail}</span>`,
    meta: `<strong>${stats.findings || 0}</strong><small>${urgent ? `${urgent} high risk` : 'verified'}</small>`,
    action: 'scan-open',
    values: { id: scan.id },
    chevron: true,
    selected,
  });
}

function totals() {
  const sum = { findings: 0, candidates: 0, endpoints: 0, tokens: 0, severity: {} };
  for (const scan of state.scans) {
    sum.findings += scan.stats?.findings || 0;
    sum.candidates += scan.stats?.candidates || 0;
    sum.endpoints += scan.stats?.endpoints || 0;
    sum.tokens += Number(scan.usage?.totalTokens) || 0;
    for (const key of SEV_ORDER) sum.severity[key] = (sum.severity[key] || 0) + (scan.stats?.bySeverity?.[key] || 0);
  }
  return sum;
}

function runningCard(scan) {
  return `<button type="button" class="live" data-key="live-${esc(scan.id)}" data-action="scan-open" data-id="${esc(scan.id)}">
    <span class="live-head"><strong>${esc(shortTarget(scan))}</strong><span>${Math.round(scan.progress || 0)}%</span></span>
    <span class="meter"><i style="width:${Math.max(3, Math.min(100, scan.progress || 0))}%"></i></span>
    <span class="live-foot">${esc(stageText(scan))}</span>
  </button>`;
}

function readiness() {
  const active = activeModel();
  const status = active ? modelStatus(active.id).state : '';
  const model = !active
    ? ['Not connected', 'warn']
    : { connected: ['Connected', 'good'], testing: ['Testing', ''], error: ['Failed', 'bad'], idle: ['Not tested', ''] }[status];
  const kali = state.config?.tools?.configured;
  const browser = state.config?.browser?.available;
  const kb = state.config?.kb || {};
  return group('System status', [
    row({ title: 'AI model', sub: active ? esc(modelName(active)) : 'Required for agents and the assistant', meta: tag(...model), action: 'open', values: { path: 'settings/models' }, chevron: true }),
    row({ title: 'Kali tools', sub: `${(state.config?.tools?.catalog || []).length} scanners`, meta: kali ? tag('Ready', 'good') : tag('Not running', 'warn'), action: 'open', values: { path: 'settings/tools' }, chevron: true }),
    row({ title: 'Browser', sub: browser ? 'Chromium' : 'HTTP crawling only', meta: browser ? tag('Ready', 'good') : tag('Limited', 'warn') }),
    row({ title: 'Knowledge base', sub: kb.available ? `${esc(plural(kb.documents, 'document'))}` : 'Not built', meta: kb.available ? tag('Ready', 'good') : tag('Missing', 'warn') }),
  ].join(''));
}

export function homeView() {
  const start = button('New assessment', 'open', { kind: 'primary', values: { path: 'new' }, lead: 'plus' });
  const actions = iconButton('lock', 'Lock app', 'native', { target: 'lock' });
  if (!state.scans.length) {
    return pane({
      key: 'home', title: 'WebAegis', large: true, actions,
      body: `<div class="welcome"><h2>Web application security assessment</h2><p>Maps the target, tests it with agents and Kali tools, and reports only issues backed by executed proof.</p><div class="actions">${start}</div></div>${readiness()}`,
    });
  }
  const sum = totals();
  const running = state.scans.filter(isRunning);
  const latest = state.scans.find((scan) => scan.stats?.findings) || state.scans[0];
  const detail = cachedScan(latest.id);
  const top = detail ? bySeverity(allScanFindings(detail).filter(isValidFindingUi)).slice(0, 4) : null;
  const summary = card(`<div class="headline"><strong>${sum.findings}</strong><span>verified ${sum.findings === 1 ? 'finding' : 'findings'} across ${plural(state.scans.length, 'assessment')}</span></div>${severityBar(sum.severity)}${numbers([['Candidates', sum.candidates], ['Endpoints', sum.endpoints], ['AI tokens', fmtTokens(sum.tokens)]])}`);
  const recent = group('Recent assessments', state.scans.slice(0, 4).map((scan) => scanRow(scan)).join(''), {
    side: state.scans.length > 4 ? button('See all', 'open', { kind: 'text', values: { path: 'scans' } }) : '',
  });
  const urgent = top?.length || !detail
    ? group('Top findings, latest assessment', top ? top.map((finding) => findingRow(finding, latest.id)).join('') : skeleton(2), {
      side: button('See all', 'findings-of', { kind: 'text', values: { id: latest.id } }),
    })
    : '';
  return pane({
    key: 'home', title: 'WebAegis', large: true, actions,
    body: `${ui.online ? '' : callout('The engine is not responding. Reconnecting.', 'warn')}
      ${running.map(runningCard).join('')}
      <div class="split"><div>${summary}<div class="actions">${start}</div>${recent}</div><div>${urgent}${readiness()}</div></div>`,
  });
}

export function scansView(selectedId = '') {
  const filter = ui.scanFilter;
  const query = (ui.scansQuery || '').trim().toLowerCase();
  const matches = (scan) => (filter === 'all' || (filter === 'running' ? isRunning(scan) : filter === 'complete' ? scan.status === 'complete' : scan.status === 'error' || scan.status === 'cancelled'))
    && (!query || String(scan.target || '').toLowerCase().includes(query));
  const list = state.scans.filter(matches);
  const add = `<button type="button" class="btn btn-primary btn-small" data-action="open" data-path="new"><span>New</span></button>`;
  const tools = state.scans.length > 3
    ? `${searchBox('ui.scansQuery', ui.scansQuery, 'Search targets')}${chips([['all', 'All'], ['running', 'Running'], ['complete', 'Complete'], ['stopped', 'Stopped']], filter, 'scans-filter')}`
    : '';
  const body = !state.scans.length
    ? empty('No assessments yet', 'Create an assessment for an authorized target.', `${button('New assessment', 'open', { kind: 'primary', values: { path: 'new' } })}`)
    : list.length ? `<div class="rows">${list.map((scan) => scanRow(scan, scan.id === selectedId)).join('')}</div>` : empty('No matches', 'Adjust the search or filter.');
  return pane({ key: 'scans', title: 'Assessments', large: true, actions: add, body: tools + body, cls: 'pane-list' });
}
