import { esc, safeHref, CAT_LABELS, fmtDate, allScanFindings, isValidFindingUi, validationStateOf, priorityForFinding, shortTarget } from '/core.js';
import { renderMarkdown } from '/markdown.js';
import { state, ui, cachedScan } from '/m/store.js';
import {
  pane, empty, skeleton, findingRow, severityChips, bySeverity, select, searchBox, severityText, validationTag, tag, facts, button,
  sentence, plural,
} from '/m/parts.js';

const EXPLAIN = {
  confirmed: 'Confirmed by an executed proof. Reproduce manually before submission.',
  observed: 'Observed at runtime without proven impact. Excluded from the verified count.',
  failed: 'The proof attempt did not reproduce the issue. Excluded from the verified count.',
  unproven: 'No executed proof. Retest with agents or verify manually.',
};

function block(title, html) {
  return html ? `<section class="block"><h3>${esc(title)}</h3>${html}</section>` : '';
}

function proof(validation) {
  const lines = [['Proof URL', validation.pocUrl], ['Payload', validation.payload], ['Canary', validation.canary], ['Marker', validation.marker]].filter(([, value]) => value);
  return lines.map(([name, value]) => `<div class="code-line"><span>${name}</span><code>${esc(value)}</code></div>`).join('');
}

function evidenceHtml(finding) {
  const evidence = finding.evidence || {};
  const parts = [];
  const place = `${evidence.file || evidence.endpoint || ''}${evidence.line ? `:${evidence.line}` : ''}${evidence.column ? `:${evidence.column}` : ''}`;
  if (place) parts.push(`<div class="code-line"><span>Location</span><code>${esc(place)}</code></div>`);
  if (evidence.endpoint && evidence.endpoint !== evidence.file && evidence.file) parts.push(`<div class="code-line"><span>Endpoint</span><code>${esc(evidence.endpoint)}</code></div>`);
  if (evidence.source) parts.push(`<div class="code-line"><span>Source</span><code>${esc(evidence.source)}</code></div>`);
  if (evidence.sink) parts.push(`<div class="code-line"><span>Sink</span><code>${esc(evidence.sink)}</code></div>`);
  if (evidence.snippet) parts.push(`<pre class="code">${esc(evidence.snippet)}</pre>`);
  if (evidence.value) {
    parts.push(`<div class="code-line"><span>Matched value</span><code>${esc(ui.reveal ? evidence.value : evidence.masked || 'Hidden')}</code></div>${button(ui.reveal ? 'Hide value' : 'Show value', 'reveal', { kind: 'quiet' })}`);
  }
  return parts.join('');
}

export function findingBody(finding, scanId) {
  const validation = finding.validation || {};
  const scan = cachedScan(scanId);
  const shots = (scan?.screenshots || []).filter((shot) => (finding.screenshots || []).includes(shot.id) || shot.findingId === finding.id);
  const status = finding.status || 'open';
  const values = { scan: scanId, id: finding.id };
  const option = (id, label) => `<button type="button" class="${status === id ? 'on' : ''}" data-action="triage" data-status="${id}"${` data-scan="${esc(scanId)}" data-id="${esc(finding.id)}"`} aria-pressed="${status === id}">${label}</button>`;
  return `<article class="finding" data-key="finding-body-${esc(finding.id)}">
    <div class="finding-tags">${severityText(finding.severity)}${validationTag(finding)}${finding.llm || String(finding.source || '').startsWith('agent:') ? tag('Reviewed by AI') : ''}</div>
    <h2 class="finding-title">${esc(finding.title)}</h2>
    ${facts([
      ['Priority', priorityForFinding(finding)],
      ['CVSS', finding.cvss?.score ?? ''],
      ['Category', CAT_LABELS[finding.category] || sentence(finding.category)],
      ['Confidence', sentence(finding.confidence || 'medium')],
      ['CWE', finding.cwe || ''],
    ])}
    <div class="triage"><span>Triage</span><div class="segments">${option('open', 'Open')}${option('confirmed', 'Confirmed')}${option('fixed', 'Fixed')}${option('false_positive', 'False positive')}</div></div>
    ${block('Summary', finding.summary ? renderMarkdown(finding.summary) : '')}
    ${block('Impact', finding.impact ? renderMarkdown(finding.impact) : '')}
    ${block('Proof', `<p class="note">${EXPLAIN[validationStateOf(finding)] || EXPLAIN.unproven}</p>${validation.method ? `<div class="code-line"><span>Method</span><code>${esc(validation.method)}</code></div>` : ''}${proof(validation)}${validation.note ? `<p>${esc(validation.note)}</p>` : ''}${validation.attempts ? `<p class="note">${esc(plural(validation.attempts, 'browser attempt'))}</p>` : ''}`)}
    ${block('Evidence', evidenceHtml(finding))}
    ${block('Verification steps', finding.poc ? renderMarkdown(finding.poc) : '')}
    ${block('Screenshots', shots.map((shot) => `<figure><button type="button" data-action="image" data-url="${esc(shot.url)}" data-caption="${esc(shot.caption || shot.pageTitle || '')}"><img src="${esc(shot.url)}" alt="${esc(shot.caption || shot.pageTitle || 'Screenshot')}" loading="lazy"></button><figcaption>${esc(shot.caption || shot.reason || shot.pageTitle || '')}</figcaption></figure>`).join(''))}
    ${block('Remediation', finding.remediation ? renderMarkdown(finding.remediation) : '')}
    ${block('Judge note', finding.judgeNote ? renderMarkdown(finding.judgeNote) : '')}
    ${block(finding.llm?.agentName ? `Note from ${finding.llm.agentName}` : 'Analyst note', finding.llm?.rationale ? renderMarkdown(finding.llm.rationale) : '')}
    ${block('References', (finding.references || []).map((link) => `<a class="link" href="${safeHref(link)}">${esc(link)}</a>`).join(''))}
    ${finding.tags?.length ? block('Tags', `<div class="tags">${finding.tags.map((name) => tag(name)).join('')}</div>`) : ''}
    <p class="note finding-meta"><span class="mono">${esc(finding.id)}</span><br>Found by ${esc(finding.agent || finding.source || 'static analysis')}${finding.createdAt ? `, ${esc(fmtDate(finding.createdAt))}` : ''}${finding.cvss?.vector ? `<br><span class="mono">${esc(finding.cvss.vector)}</span>` : ''}</p>
    ${button('Delete finding', 'finding-delete', { kind: 'danger', values })}
  </article>`;
}

export function findingFoot(finding, scanId) {
  const values = { scan: scanId, id: finding.id };
  return `<footer class="foot">${button('Copy', 'finding-copy', { values })}${button('Retest', 'retest', { kind: 'primary', values, busy: ui.busy.has('retest') })}</footer>`;
}

export function visibleFindings() {
  const scan = cachedScan(state.findings.scanId);
  const { query, category } = state.findings;
  const words = String(query || '').trim().toLowerCase();
  const pool = allScanFindings(scan).filter((finding) => ui.findingView === 'verified' ? isValidFindingUi(finding) : !isValidFindingUi(finding));
  const searched = pool.filter((finding) => (category === 'all' || finding.category === category)
    && (!words || JSON.stringify([finding.title, finding.type, finding.cwe, finding.evidence?.file, finding.evidence?.endpoint, finding.tags]).toLowerCase().includes(words)));
  const list = searched.filter((finding) => state.findings.severity === 'all' || finding.severity === state.findings.severity);
  return { scan, pool, searched, list: bySeverity(list) };
}

export function viewSwitch(scan, action = 'finding-view') {
  const all = allScanFindings(scan);
  const verified = all.filter(isValidFindingUi).length;
  return `<div class="segments"><button type="button" class="${ui.findingView === 'verified' ? 'on' : ''}" data-action="${action}" data-id="verified">Verified <span>${verified}</span></button><button type="button" class="${ui.findingView === 'verified' ? '' : 'on'}" data-action="${action}" data-id="candidates">Candidates <span>${all.length - verified}</span></button></div>`;
}

export const CANDIDATE_NOTE = 'Candidates have no executed proof and are excluded from the verified count.';

export function findingsView() {
  if (!state.scans.length) {
    return pane({ key: 'findings', title: 'Findings', large: true, body: empty('No findings yet', 'Findings are listed after the first assessment.', button('New assessment', 'open', { kind: 'primary', values: { path: 'new' } })) });
  }
  const { scan, pool, searched, list } = visibleFindings();
  const categories = [...new Set(pool.map((finding) => finding.category).filter(Boolean))].map((id) => [id, CAT_LABELS[id] || sentence(id)]);
  const picker = select('Assessment', 'findings.scanId', state.findings.scanId, state.scans.map((entry) => [entry.id, `${shortTarget(entry)}, ${fmtDate(entry.createdAt)}`]));
  const controls = scan ? `${viewSwitch(scan)}${pool.length > 4 ? searchBox('findings.query', state.findings.query, 'Search findings') : ''}
    ${categories.length > 1 ? select('Category', 'findings.category', state.findings.category, [['all', 'All categories'], ...categories]) : ''}
    ${pool.length ? severityChips(searched, state.findings.severity, 'findings-severity') : ''}` : '';
  const nothing = pool.length
    ? empty('No matches', 'Adjust the search, category or severity.')
    : ui.findingView === 'verified'
      ? empty('No verified findings', 'No issue in this assessment has an executed proof. Review the candidates.')
      : empty('No open candidates', 'All candidates were confirmed or rejected.');
  const body = !scan ? skeleton(4) : list.length
    ? `${ui.findingView === 'candidates' ? `<p class="note">${CANDIDATE_NOTE}</p>` : ''}<div class="rows">${list.map((finding) => findingRow(finding, scan.id, ui.wide && finding.id === ui.findingId)).join('')}</div>`
    : nothing;
  return pane({
    key: 'findings', title: 'Findings', large: true, cls: 'pane-list',
    body: `<div class="filters">${picker}${controls}</div>${body}`,
  });
}

export function findingPane(finding, scanId) {
  if (!finding) return pane({ key: 'finding-none', title: '', body: empty('No finding selected', 'Select a finding to view evidence, proof and remediation.') });
  return pane({ key: `finding-${finding.id}`, title: 'Finding', body: findingBody(finding, scanId), foot: findingFoot(finding, scanId) });
}