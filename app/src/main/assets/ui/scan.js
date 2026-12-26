import { esc, fmtTime, fmtBytes, fmtTokens, timeAgo, shortTarget, truncMid, allScanFindings, isValidFindingUi, CAT_LABELS } from '/core.js';
import { renderMarkdown } from '/markdown.js';
import { state, ui } from '/m/store.js';
import { stageText } from '/m/home.js';
import { CANDIDATE_NOTE, viewSwitch } from '/m/finding.js';
import { chatView } from '/m/chat.js';
import { mapTab } from '/m/map.js';
import {
  pane, card, group, row, button, iconButton, download, numbers, facts, empty, skeleton, callout, fold, capped, severityChips, searchBox,
  findingRow, bySeverity, statusText, tag, field, area, toggle, isRunning, plural, sentence, MODE_LABEL,
} from '/m/parts.js';

const TABS = [['overview', 'Overview'], ['findings', 'Findings'], ['agents', 'Agents'], ['surface', 'Surface'], ['map', 'Map'], ['activity', 'Activity'], ['report', 'Report'], ['setup', 'Setup'], ['chat', 'Chat']];
const TACTICS = ['access-control', 'xss', 'secrets', 'auth', 'logic', 'api', 'config', 'supply-chain', 'endpoints'];
const STAGES = [['recon', 'Recon'], ['analyze', 'Analysis'], ['swarm', 'Testing'], ['report', 'Report']];
const STEP_LABEL = { done: 'Done', running: 'Running', error: 'Failed', skipped: 'Skipped', pending: 'Waiting', cancelled: 'Cancelled', idle: 'Idle' };

const markdown = (text) => `<div class="prose">${renderMarkdown(text)}</div>`;
const joined = (parts) => parts.filter(Boolean).join('<b></b>');
const code = (text) => `<span class="path">${esc(text)}</span>`;

function stepTone(status) {
  return { done: 'good', running: 'live', error: 'bad', skipped: 'warn' }[status] || '';
}

function progressCard(scan) {
  const current = STAGES.findIndex(([id]) => id === scan.stage);
  const steps = STAGES.map(([, label], index) => `<li class="${index < current ? 'done' : index === current ? 'now' : ''}">${label}</li>`).join('');
  return `<section class="card progress"><div class="live-head"><strong>${esc(stageText(scan))}</strong><span>${Math.round(scan.progress || 0)}%</span></div><div class="meter"><i style="width:${Math.max(3, Math.min(100, scan.progress || 0))}%"></i></div><ol>${steps}</ol>${button('Stop assessment', 'scan-cancel', { busy: ui.busy.has('cancel') })}</section>`;
}

const LEVEL_LABEL = { info: 'INFO', success: 'OK', warn: 'WARN', error: 'ERR', debug: 'DBG' };

function auditLog(scan, limit = 180) {
  const logs = scan.logs || [];
  const running = isRunning(scan);
  const lines = logs.slice(-limit).map((entry) => {
    const level = entry.level || 'info';
    return `<li class="log-${esc(level)}"><time>${esc(fmtTime(entry.t))}</time><span class="log-level">${esc(LEVEL_LABEL[level] || sentence(level))}</span><span class="log-text">${esc(entry.message)}</span></li>`;
  }).join('');
  return `<section class="log" data-key="audit-log"><header><h2>Audit log</h2><span class="note">${plural(logs.length, 'entry', 'entries')}</span>${running ? '<span class="log-live"><i></i>Live</span>' : ''}</header><div class="log-scroll" data-key="log-${esc(scan.id)}" data-stick="1" tabindex="0" role="log" aria-label="Audit log">${lines ? `<ol>${lines}</ol>` : '<p class="note">No log entries.</p>'}</div></section>`;
}

function continueCard(scan) {
  const unfinished = (scan.plan?.steps || []).filter((step) => step.status === 'skipped' || step.status === 'error').length;
  const exhausted = (scan.logs || []).some((entry) => /exhausted/i.test(String(entry.message || '')));
  const text = unfinished || exhausted
    ? `${unfinished ? plural(unfinished, 'planned step') : 'Remaining work'} incomplete. Continuing retains all evidence and retries the remaining work with a new budget.`
    : 'Runs the agents again with a new budget. Existing evidence is retained.';
  return card(`<p class="note">${esc(text)}</p>${button('Continue assessment', 'scan-continue', { kind: 'primary', busy: ui.busy.has('continue') })}`, { title: unfinished || exhausted ? 'Incomplete assessment' : 'Extend assessment' });
}

function synthesisCard(synthesis) {
  if (!synthesis) return '';
  const chains = synthesis.chains || [];
  const priorities = synthesis.priorities || [];
  return card(`${markdown(synthesis.executiveSummary || '')}
    ${chains.length ? `<h3>Attack chains</h3>${chains.map((chain) => `<div class="chain"><strong>${esc(chain.title)}</strong>${chain.priority ? tag(chain.priority) : ''}${markdown(chain.impact || '')}</div>`).join('')}` : ''}
    ${priorities.length ? `<h3>Priorities</h3><ol class="ordered">${priorities.slice(0, 6).map((item) => `<li>${markdown(item)}</li>`).join('')}</ol>` : ''}`, { title: 'Summary' });
}

function overviewTab(scan) {
  const all = allScanFindings(scan);
  const verified = all.filter(isValidFindingUi);
  const stats = scan.stats || {};
  const usage = scan.usage || {};
  const config = scan.config || {};
  const running = isRunning(scan);
  const authentication = scan.authStatus?.ok ? 'Signed in' : scan.authStatus?.configured ? 'Login not confirmed' : 'Unauthenticated';
  const coverage = TACTICS.map((id) => {
    const found = all.filter((finding) => finding.category === id);
    const proven = found.filter(isValidFindingUi).length;
    return row({ title: esc(CAT_LABELS[id]), meta: found.length ? `<span>${proven} verified, ${found.length - proven} unproven</span>` : '<span class="faint">None</span>' });
  }).join('');
  const models = config.providers?.length > 1 ? plural(config.providers.length, 'model') : config.provider?.model;
  return `<div class="split"><div>
      ${scan.status === 'error' ? callout(scan.error || 'The assessment stopped with an error.', 'bad') : ''}
      ${running ? progressCard(scan) + auditLog(scan) : ''}
      ${card(numbers([['Verified', verified.length], ['Candidates', all.length - verified.length], ['Leads', (scan.leads || []).length], ['Pages', stats.pages ?? (scan.pages || []).length], ['Endpoints', stats.endpoints ?? (scan.endpoints || []).length], ['Scripts', stats.scripts ?? (scan.scripts || []).length], ['Forms', stats.forms ?? (scan.forms || []).length], ['Interactions', (scan.interactions || []).length], ['AI tokens', fmtTokens(usage.totalTokens || 0)]]))}
      ${verified.length ? group('Top findings', bySeverity(verified).slice(0, 4).map((finding) => findingRow(finding, scan.id)).join(''), { side: button('See all', 'scan-tab', { kind: 'text', values: { id: 'findings' } }) }) : ''}
      ${running ? '' : auditLog(scan)}
      ${synthesisCard(scan.synthesis)}
    </div><div>
      ${running ? '' : continueCard(scan)}
      ${group('Coverage by category', coverage)}
      ${card(facts([['Target', config.target || scan.target], ['Mode', MODE_LABEL[config.mode] || 'Offline'], ['AI model', config.mode === 'offline' ? '' : models], ['Crawler', scan.crawlerMode === 'browser' ? 'Chromium browser' : scan.crawlerMode === 'static' ? 'HTTP only' : 'Not started'], ['Access', authentication], ['Goal', scan.goal ? (scan.goal.text || scan.goal.title || String(scan.goal)) : ''], ['Started', timeAgo(scan.createdAt)]]), { title: 'Details' })}
    </div></div>`;
}

function findingsTab(scan) {
  const verified = ui.findingView === 'verified';
  const pool = allScanFindings(scan).filter((finding) => isValidFindingUi(finding) === verified);
  const words = ui.scanQuery.trim().toLowerCase();
  const searched = pool.filter((finding) => !words || JSON.stringify([finding.title, finding.type, finding.cwe, finding.category, finding.evidence?.file, finding.evidence?.endpoint, finding.tags]).toLowerCase().includes(words));
  const list = bySeverity(searched.filter((finding) => ui.scanSeverity === 'all' || finding.severity === ui.scanSeverity));
  const rejected = scan.supervisionRejected || [];
  const nothing = pool.length
    ? empty('No matches', 'Adjust the search or severity.')
    : isRunning(scan)
      ? empty('Assessment in progress', 'Findings are listed as agents report them.')
      : verified ? empty('No verified findings', 'No issue has an executed proof. Review the candidates.') : empty('No open candidates', 'All candidates were confirmed or rejected.');
  return `<div class="filters">${viewSwitch(scan)}${pool.length > 4 ? searchBox('ui.scanQuery', ui.scanQuery, 'Search findings') : ''}${pool.length ? severityChips(searched, ui.scanSeverity, 'scan-severity') : ''}</div>
    ${!verified && pool.length ? `<p class="note">${CANDIDATE_NOTE}</p>` : ''}
    ${list.length ? `<div class="rows">${list.map((finding) => findingRow(finding, scan.id)).join('')}</div>` : nothing}
    ${!verified && rejected.length ? fold('rejected', 'Rejected by supervisor', `<div class="rows">${rejected.map((item) => row({ title: esc(item.title), sub: esc(item.reason || '') })).join('')}</div>`, { count: rejected.length }) : ''}`;
}

function agentFold(agent) {
  const activity = (agent.activity || []).slice(-14).map((event) => {
    const text = event.type === 'tool' ? `${event.args || ''}${event.preview ? `\n${String(event.preview).slice(0, 300)}` : ''}` : String(event.text || '');
    if (!text && !event.name) return '';
    return `<li>${event.type === 'tool' ? `<strong>${esc(event.name || 'tool')}</strong>` : ''}<span>${esc(text.slice(0, 600))}</span></li>`;
  }).join('');
  const measures = [agent.mode === 'heuristic' ? 'Built-in rules' : agent.model || '', agent.steps ? plural(agent.steps, 'step') : '', agent.tokens ? `${fmtTokens(agent.tokens)} tokens` : ''].filter(Boolean).join(', ');
  return `<details class="fold" data-key="agent-${esc(agent.id)}"><summary><span class="fold-title">${esc(agent.name || agent.id)}<small>${esc(measures || agent.title || '')}</small></span>${tag(STEP_LABEL[agent.status] || sentence(agent.status || 'idle'), stepTone(agent.status))}</summary><div class="fold-body">${agent.summary ? markdown(agent.summary) : '<p class="note">No summary yet.</p>'}${activity ? `<h3>Recent activity</h3><ul class="trail">${activity}</ul>` : ''}</div></details>`;
}

function stepFold(step) {
  return `<details class="fold" data-key="step-${esc(step.id)}"><summary><span class="fold-title">${esc(step.title)}<small>${esc(sentence(step.agent))}</small></span>${tag(STEP_LABEL[step.status] || sentence(step.status), stepTone(step.status))}</summary><div class="fold-body">${step.instructions ? markdown(step.instructions) : ''}${step.kb_queries?.length ? `<div class="tags">${step.kb_queries.map((query) => tag(query)).join('')}</div>` : ''}${step.resultSummary ? `<h3>Result</h3>${markdown(step.resultSummary)}` : ''}</div></details>`;
}

function researchSections(scan) {
  const recon = scan.reconAnalysis;
  const cves = scan.cveAnalysis?.cves || [];
  const signals = scan.apiKeySignals || [];
  const pocs = scan.pocs || [];
  const requirements = scan.pocRequirements || [];
  const chains = scan.chainCandidates || [];
  const skills = [...new Set((scan.skillUsage || []).map((item) => item.skillId))];
  const bundles = scan.evidenceBundles || [];
  const coverage = scan.coverage;
  const parts = [];
  if (recon?.ran) {
    parts.push(fold('recon', 'Reconnaissance', `${recon.reconSummary ? `<h3>Live mapping</h3>${markdown(recon.reconSummary)}` : ''}${recon.staticSummary ? `<h3>Static analysis</h3>${markdown(recon.staticSummary)}` : ''}${recon.analysisSummary ? `<h3>Assessment</h3>${markdown(recon.analysisSummary)}` : ''}`, { sub: `${plural(recon.llmCalls || 0, 'AI call')}${recon.addedEndpoints ? `, ${plural(recon.addedEndpoints, 'new endpoint')}` : ''}` }));
  }
  if (coverage) {
    parts.push(fold('coverage', 'Test coverage', `<div class="rows">${(coverage.classes || []).map((item) => row({ title: esc(item.label || item.id), meta: item.tested ? `<span>${item.valid} verified, ${item.candidates} candidates, ${item.leads} leads</span>` : tag('Not tested', 'warn') })).join('')}</div>${(coverage.recommendations || []).length ? `<h3>Next gaps</h3><ul class="bullets">${coverage.recommendations.map((item) => `<li><strong>${esc(item.classId)}</strong> ${esc(item.recommendation)}</li>`).join('')}</ul>` : ''}`, { count: `${coverage.coveragePct}%` }));
  }
  if (cves.length) {
    parts.push(fold('cves', 'Known vulnerabilities', `<div class="rows">${cves.map((item) => row({ title: `${esc(item.cve)} in ${esc(item.product)} ${esc(item.version)}`, sub: `${item.verification ? `${esc(sentence(item.verification.verdict))}${item.verification.reason ? `: ${esc(item.verification.reason)}` : ''}` : 'Review pending'}${item.pocs?.[0] ? `<br>${code(item.pocs[0])}` : ''}` })).join('')}</div>`, { count: cves.length, sub: 'Matched by detected version' }));
  }
  if (signals.length) {
    parts.push(fold('signals', 'Possible API keys', capped('signals', signals, (item) => row({ title: esc(item.provider), sub: `${code(`${item.source}:${item.line}`)}<br><span class="mono">${esc(item.masked)}</span>` })), { count: signals.length, sub: 'Pattern matches, not findings' }));
  }
  if (pocs.length || requirements.length) {
    parts.push(fold('pocs', 'Proof-of-concept review', `<p class="note">Only a reviewed, safe copy of a proof can run. The original is never executed.</p><div class="rows">${pocs.map((item) => {
      const review = (scan.pocReviews || []).filter((entry) => entry.path === item.path || entry.safePath === item.safePath).pop();
      const tests = (scan.pocTests || []).filter((entry) => entry.path === item.path || entry.safePath === item.safePath);
      return row({ title: code(item.path), sub: `Safe copy: ${esc(item.safePath || 'pending')}<br>${esc(plural(tests.length, 'test run'))}`, meta: tag(review ? sentence(review.verdict) : 'Pending') });
    }).join('')}${requirements.map((item) => row({ title: code(item.path), sub: 'Requirement' })).join('')}</div>`, { count: pocs.length }));
  }
  if (chains.length) {
    parts.push(fold('chains', 'Possible attack chains', `<div class="rows">${chains.map((item) => row({ title: esc(item.title), sub: esc(item.validate || ''), meta: tag(item.priority || 'P2') })).join('')}</div>`, { count: chains.length }));
  }
  if (skills.length || bundles.length) {
    parts.push(fold('skills', 'Skills and evidence', `${skills.length ? `<div class="tags">${skills.map((id) => tag(id)).join('')}</div>` : ''}${bundles.length ? `<p class="note">${esc(plural(bundles.length, 'evidence bundle'))} saved.</p>` : ''}`, { count: skills.length }));
  }
  return parts.join('');
}

function agentsTab(scan) {
  const agents = scan.agents || [];
  const plan = scan.plan;
  const notes = scan.blackboard || [];
  const rounds = plan?.rounds || [];
  const research = researchSections(scan);
  const waiting = isRunning(scan) ? 'The coordinator is preparing the plan.' : 'No plan was recorded.';
  return `<div class="split"><div>
      <section class="group"><div class="group-head"><h2>Plan</h2>${plan ? `<span class="note">${plan.source === 'llm' ? 'AI generated' : 'Built-in'}</span>` : ''}</div>${plan ? `${plan.objective ? `<p class="group-note top">${esc(plan.objective)}</p>` : ''}<div class="folds">${(plan.steps || []).map(stepFold).join('')}</div>${plan.methodologyNotes ? `<div class="folds">${fold('method', 'Method notes', markdown(plan.methodologyNotes))}</div>` : ''}${rounds.length > 1 ? `<div class="folds">${fold('rounds', 'Plan changes', `<ul class="bullets">${rounds.map((round) => `<li>Round ${esc(round.round)}: ${esc(plural(round.added || 0, 'step'))} added${round.reason ? `. ${esc(round.reason)}` : ''}</li>`).join('')}</ul>`, { count: rounds.length })}</div>` : ''}` : `<p class="group-note">${waiting}</p>`}</section>
      ${research ? `<section class="group"><div class="group-head"><h2>Analysis</h2></div><div class="folds">${research}</div></section>` : ''}
    </div><div>
      <section class="group"><div class="group-head"><h2>Agents</h2></div>${agents.length ? `<div class="folds">${agents.map(agentFold).join('')}</div>` : '<p class="group-note">Agents are listed after the first analysis pass.</p>'}</section>
      <section class="group"><div class="group-head"><h2>Shared notes</h2><span class="note">${notes.length || ''}</span></div>${notes.length ? `<div class="notes">${[...notes].reverse().slice(0, ui.expanded.has('notes') ? 500 : 12).map((entry) => `<article><header><strong>${esc(entry.agentName || entry.agentId)}</strong><span>${esc(sentence(entry.kind || 'note'))}${entry.severity ? `, ${esc(entry.severity)}` : ''}</span><time>${esc(fmtTime(entry.createdAt))}</time></header>${markdown(entry.text)}</article>`).join('')}${notes.length > 12 && !ui.expanded.has('notes') ? `<button type="button" class="row row-link" data-action="expand" data-id="notes">Show ${notes.length - 12} more</button>` : ''}</div>` : '<p class="group-note">No shared notes recorded.</p>'}</section>
    </div></div>`;
}

function surfaceTab(scan) {
  const endpoints = [...(scan.endpoints || [])].sort((a, b) => Number(Boolean(b.interesting)) - Number(Boolean(a.interesting)));
  const tech = scan.techProfile;
  const patterns = Object.entries(scan.appMap?.gfMatches || {}).sort((a, b) => (b[1]?.count || 0) - (a[1]?.count || 0));
  const storage = ['localStorage', 'sessionStorage'].flatMap((place) => (scan.storage?.[place] || []).map((item) => ({ ...item, place })));
  const headers = Object.entries(scan.headers || {});
  const auth = scan.authStatus || {};
  const section = (key, title, items, render, options = {}) => items.length ? fold(key, title, capped(key, items, render), { count: items.length, ...options }) : '';
  const parts = [
    section('leads', 'Leads to verify', scan.leads || [], (lead) => row({ title: esc(lead.title), sub: `${esc(lead.description || '')}${lead.evidence?.endpoint || lead.evidence?.file ? `<br>${code(`${lead.evidence.endpoint || lead.evidence.file}${lead.evidence.line ? `:${lead.evidence.line}` : ''}`)}` : ''}${lead.suggestedTest ? `<br><strong>Test:</strong> ${esc(lead.suggestedTest)}` : ''}`, meta: tag(sentence(lead.priority || 'medium'), lead.priority === 'high' ? 'bad' : '') }), { open: true, sub: 'Unconfirmed indicators' }),
    section('endpoints', 'Endpoints', endpoints, (item) => row({ title: `<span class="method">${esc(item.method || 'GET')}</span>${code(item.path || item.url)}`, sub: joined([esc(sentence(item.kind || '')), esc((item.tags || []).join(', ')), item.sources?.[0]?.file ? esc(truncMid(item.sources[0].file, 44)) : '']) }), { open: true }),
    section('pages', 'Pages', scan.pages || [], (page) => row({ title: esc(page.title || page.url), sub: code(page.url), meta: esc(page.status || '') })),
    section('scripts', 'Scripts', scan.scripts || [], (script) => row({ title: code(script.url || script.id), sub: joined([esc(sentence(script.kind)), fmtBytes(script.size), script.lines ? plural(script.lines, 'line') : '']) })),
    section('forms', 'Forms', scan.forms || [], (form) => row({ title: `<span class="method">${esc(form.method || 'GET')}</span>${code(form.action || form.pageUrl)}`, sub: esc((form.inputs || []).map((input) => `${input.name || 'unnamed'} (${input.hidden ? 'hidden' : input.type})`).join(', ')), meta: form.hasPassword ? tag('Password') : '' })),
    section('samples', 'Observed API traffic', scan.apiSamples || [], (sample) => `<details class="fold" data-key="sample-${esc(sample.method)}-${esc(sample.url)}"><summary><span class="fold-title"><span><span class="method">${esc(sample.method || 'GET')}</span>${code(sample.url)}</span><small>${esc(sample.status || '')} ${esc(String(sample.contentType || '').split(';')[0])}</small></span></summary><div class="fold-body">${sample.requestBodyPreview ? `<h3>Request</h3><pre class="code">${esc(sample.requestBodyPreview)}</pre>` : ''}<h3>Response</h3><pre class="code">${esc(sample.responsePreview || 'No preview')}</pre></div></details>`),
    tech && (tech.technologies?.length || tech.waf?.detected) ? fold('tech', 'Technology', `${tech.waf?.detected ? callout(`Protected by ${(tech.waf.providers || []).join(', ')}${tech.waf.challenge ? '. A challenge page was detected.' : '.'}`, 'warn') : ''}<div class="tags">${(tech.technologies || []).map((item) => tag(`${item.name}${item.version ? ` ${item.version}` : ''}`)).join('')}</div>${tech.apiDocs?.length ? `<h3>API documentation</h3>${tech.apiDocs.map((url) => `<p>${code(url)}</p>`).join('')}` : ''}${tech.researchQueries?.length ? `<h3>Research ideas</h3><ul class="bullets">${tech.researchQueries.map((query) => `<li>${esc(query)}</li>`).join('')}</ul>` : ''}`, { count: tech.technologies?.length || 0 }) : '',
    patterns.length ? fold('patterns', 'Input patterns', `<div class="rows">${patterns.map(([name, info]) => row({ title: esc(name), sub: (info.samples || []).slice(0, 2).map(code).join('<br>'), meta: esc(info.count) })).join('')}</div>`, { count: patterns.length, sub: 'Grouped by attack pattern' }) : '',
    section('interactions', 'Interactions', scan.interactions || [], (item) => row({ title: `${esc(String(item.tag || '').toLowerCase())} ${esc(item.text || '')}`, sub: `${code(item.pageUrl || '')}<br>${joined([item.urlChanged ? 'Changed page' : 'Same page', item.newScripts ? plural(item.newScripts, 'new script') : '', item.newApiCalls ? plural(item.newApiCalls, 'new API call') : ''])}` })),
    section('probes', 'Read-only probes', scan.probes || [], (probe) => row({ title: code(probe.url), sub: esc(probe.reason || ''), meta: esc(probe.status) }), { sub: 'GET requests, bodies are never stored' }),
    section('hardening', 'Hardening notes', scan.hardening || [], (item) => row({ title: esc(item.title), sub: item.evidence?.file ? code(item.evidence.file) : esc(item.type || '') }), { sub: 'Best practice, not vulnerabilities' }),
    section('maps', 'Source maps', scan.sourceMaps || [], (item) => row({ title: code(item.url), sub: plural(item.sourcesCount || 0, 'source'), meta: item.exposed ? tag('Exposed', 'warn') : esc(item.status || 'Not found') })),
    section('storage', 'Browser storage', storage, (item) => row({ title: `<span class="mono">${esc(item.key)}</span>`, sub: `${esc(sentence(item.place))}, ${plural(String(item.value || '').length, 'character')}`, meta: tag('Hidden') }), { sub: 'Values are masked' }),
    section('cookies', 'Cookies', scan.cookies || [], (item) => row({ title: `<span class="mono">${esc(item.name)}</span>`, sub: `${item.secure ? 'Secure' : 'Not secure'}, ${item.httpOnly ? 'HttpOnly' : 'readable by scripts'}, SameSite ${esc(item.sameSite || 'unset')}` })),
    section('headers', 'Response headers', headers, ([name, value]) => row({ title: `<span class="mono">${esc(name)}</span>`, sub: code(String(value).slice(0, 220)) })),
    (scan.warnings || []).length ? fold('warnings', 'Crawl warnings', `<ul class="bullets">${scan.warnings.map((text) => `<li>${esc(text)}</li>`).join('')}</ul>`, { count: scan.warnings.length }) : '',
  ].filter(Boolean);
  const access = card(`${facts([['Login', auth.ok ? 'Signed in' : auth.configured ? 'Not confirmed' : 'Not used'], ['Method', auth.mode && auth.mode !== 'none' ? auth.mode : ''], ['Login page', auth.loginUrl || ''], ['Read-only probes', scan.config?.auth?.allowProbes ? 'Allowed' : 'Off']])}${auth.note ? `<p class="note">${esc(auth.note)}</p>` : ''}`, { title: 'Access' });
  return `${access}${parts.length ? `<div class="folds">${parts.join('')}</div>` : empty('No surface data', 'Pages, endpoints and scripts are listed during the assessment.')}`;
}

function activityTab(scan) {
  const outcome = (item) => item.ok ? tag('OK', 'good') : tag(item.timedOut ? 'Timed out' : item.exitCode !== undefined ? `Exit ${item.exitCode}` : 'Failed', 'bad');
  const newest = (items) => [...(items || [])].reverse();
  const output = (text) => text ? `<pre class="code">${esc(text)}</pre>` : '<p class="note">No output.</p>';
  const runs = (key, title, items, name, render) => items.length ? fold(key, title, `<div class="folds">${items.slice(0, ui.expanded.has(key) ? 1000 : 15).map((item, index) => `<details class="fold" data-key="${key}-${esc(item.id || `${item.at}-${items.length - index}`)}"><summary><span class="fold-title">${name(item)}<small>${esc(item.at ? fmtTime(item.at) : '')}${item.durationMs !== undefined ? `, ${(item.durationMs / 1000).toFixed(1)} s` : ''}</small></span>${outcome(item)}</summary><div class="fold-body">${item.reason ? `<p>${esc(item.reason)}</p>` : ''}${render(item)}</div></details>`).join('')}${items.length > 15 && !ui.expanded.has(key) ? `<button type="button" class="row row-link" data-action="expand" data-id="${key}">Show ${items.length - 15} more</button>` : ''}</div>`, { count: items.length }) : '';
  const research = newest(scan.research);
  const requests = newest(scan.requests);
  const knowledge = newest(scan.kbReferences);
  const sections = [
    runs('tools', 'Kali tools', newest(scan.toolRuns), (item) => `<span>${esc(item.tool)}</span>`, (item) => `${code(item.target || '')}${output(item.outputPreview)}`),
    runs('browser', 'Browser actions', newest(scan.browserActions), (item) => `<span>${esc(sentence(String(item.tool || '').replace('browser_', '')))}</span>`, (item) => output(item.summary || item.input)),
    runs('shell', 'Shell commands', newest(scan.shellRuns), (item) => code(truncMid(item.command || '', 90)), (item) => `<pre class="code">${esc(item.command || '')}</pre>${output(item.outputPreview)}`),
    requests.length ? fold('requests', 'HTTP requests', capped('requests', requests, (item) => row({ title: `<span class="method">${esc(item.method || 'GET')}</span>${code(item.url)}`, sub: esc(item.reason || ''), meta: esc(item.status || '') })), { count: requests.length }) : '',
    research.length ? fold('research', 'Web research', capped('research', research, (item) => item.kind === 'search' ? row({ title: esc(item.query || ''), sub: (item.results || []).slice(0, 3).map((result) => esc(result.title || result.url || '')).join('<br>'), meta: esc(plural((item.results || []).length, 'result')) }) : row({ title: esc(item.title || item.url || ''), sub: code(item.url || ''), meta: esc(item.status || '') })), { count: research.length }) : '',
    knowledge.length ? fold('knowledge', 'Knowledge lookups', capped('knowledge', knowledge, (item) => row({ title: esc(item.query), sub: (item.results || []).slice(0, 3).map((result) => esc(result.title)).join('<br>'), meta: esc(sentence(item.agent || '')) })), { count: knowledge.length }) : '',
  ].filter(Boolean).join('');
  return `${auditLog(scan, 500)}${sections ? `<div class="folds">${sections}</div>` : ''}`;
}

function reportTab(scan) {
  const synthesis = scan.synthesis;
  const preview = state.reportPreview;
  const list = (title, items) => items?.length ? `<h3>${title}</h3><ul class="bullets">${items.map((item) => `<li>${markdown(item)}</li>`).join('')}</ul>` : '';
  const exports = card(`<p class="note">Secrets are masked in every format. Choose what is included in Setup.</p><div class="actions actions-equal">${download('PDF', scan.id, 'pdf', 'primary')}${download('Markdown', scan.id, 'md')}${download('JSON', scan.id, 'json')}</div>${button('Copy report text', 'report-copy', { kind: 'quiet', disabled: !preview.text })}`, { title: 'Export' });
  const extra = synthesis && (synthesis.coverageGaps?.length || synthesis.recommendations?.length)
    ? card(`${list('Recommendations', synthesis.recommendations)}${list('Coverage gaps', synthesis.coverageGaps)}`, { title: 'Next steps' }) : '';
  const body = preview.id === scan.id && preview.text ? `<div class="paper prose">${renderMarkdown(preview.text)}</div>` : skeleton(4);
  return `<div class="report">${exports}${extra}<section class="group"><div class="group-head"><h2>Preview</h2></div>${body}</section></div>`;
}

export function setupState(scan) {
  if (ui.setup?.id === scan.id) return ui.setup;
  const report = scan.config?.report && typeof scan.config.report === 'object' ? scan.config.report : {};
  const oob = scan.config?.oob && typeof scan.config.oob === 'object' ? scan.config.oob : {};
  ui.setup = {
    id: scan.id,
    pattern: '',
    report: {
      title: '', client: '', preparedBy: '', assessmentType: 'Web Application', scopeNotes: '',
      includeCandidates: true, includeLeads: true, includeSurface: true, includeMethodology: true, includeScreenshots: true, ...report,
    },
    oob: { enabled: oob.enabled !== false, server: oob.server || '', token: '', waitSeconds: oob.waitSeconds ?? 15 },
    account: { label: '', role: '', username: '', password: '', cookies: '', headers: '' },
  };
  return ui.setup;
}

function setupTab(scan) {
  const setup = setupState(scan);
  const config = scan.config || {};
  const patterns = (items, kind, none) => items?.length
    ? items.map((pattern) => `<div class="row"><span class="row-text"><span class="row-title">${code(pattern)}</span></span>${iconButton('close', `Remove ${pattern}`, 'scope-remove', { kind, pattern })}</div>`).join('')
    : `<div class="row"><span class="row-sub">${none}</span></div>`;
  const accounts = config.accounts || [];
  const changes = [...(scan.scopeChanges || [])].reverse().slice(0, 12);
  const scope = `${group('In scope', patterns(config.scopeInclude, 'include', 'Target host only'))}
    ${group('Excluded', patterns(config.scopeExclude, 'exclude', 'No exclusions'))}
    ${card(`${field('Pattern', 'setup.pattern', setup.pattern, { mono: true, placeholder: '*.example.com', hint: 'A host, wildcard host, URL pattern or regular expression. Changes apply immediately.' })}<div class="actions">${button('Add to scope', 'scope-add', { kind: 'primary', values: { kind: 'include' }, busy: ui.busy.has('scope') })}${button('Exclude', 'scope-add', { values: { kind: 'exclude' }, busy: ui.busy.has('scope') })}</div>`, { title: 'Scope rules' })}
    ${changes.length ? `<div class="folds">${fold('scope-changes', 'Scope history', `<div class="rows">${changes.map((item) => row({ title: esc(sentence(item.action || 'Changed')), sub: `${(item.patterns || []).map(code).join('<br>')}${item.reason ? `<br>${esc(item.reason)}` : ''}`, meta: esc(fmtTime(item.at)) })).join('')}</div>`, { count: changes.length })}</div>` : ''}`;
  const people = `${group('Test accounts', accounts.length
    ? accounts.map((account) => `<div class="row"><span class="row-text"><span class="row-title">${esc(account.label)}</span>${account.role ? `<span class="row-sub">${esc(account.role)}</span>` : ''}</span>${iconButton('close', `Remove ${account.label}`, 'account-remove', { label: account.label })}</div>`).join('')
    : '<div class="row"><span class="row-sub">Two accounts are required for cross-account access tests.</span></div>')}
    <div class="folds">${fold('account-form', 'Add an account', `<div class="form">${field('Name', 'setup.account.label', setup.account.label, { placeholder: 'user-a' })}${field('Role', 'setup.account.role', setup.account.role, { placeholder: 'Member' })}${field('Username', 'setup.account.username', setup.account.username)}${field('Password', 'setup.account.password', setup.account.password, { type: 'password' })}${field('Cookie header', 'setup.account.cookies', setup.account.cookies, { mono: true, placeholder: 'session=abc' })}${area('Headers', 'setup.account.headers', setup.account.headers, { mono: true, rows: 2, placeholder: 'Authorization: Bearer token', hint: 'One per line. Credentials never appear in reports.' })}</div>${button('Save account', 'account-save', { kind: 'primary', busy: ui.busy.has('account') })}`)}</div>`;
  const callbacks = card(`<div class="rows flat">${toggle('Interactsh callbacks', 'setup.oob.enabled', setup.oob.enabled, 'Confirms blind issues such as SSRF.', true)}</div>${setup.oob.enabled ? `<div class="form">${field('Server', 'setup.oob.server', setup.oob.server, { placeholder: 'oast.pro', hint: 'Leave empty to use the public servers.' })}${field('Server token', 'setup.oob.token', setup.oob.token, { type: 'password', hint: 'Leave empty to keep the saved token.' })}${field('Wait time in seconds', 'setup.oob.waitSeconds', setup.oob.waitSeconds, { type: 'number', min: 3, max: 45 })}</div>` : ''}${button('Save callbacks', 'oob-save', { kind: 'primary', busy: ui.busy.has('oob') })}`, { title: 'Out-of-band callbacks', note: 'Applies to the next run' });
  const report = card(`<div class="form">${field('Title', 'setup.report.title', setup.report.title, { placeholder: 'Security Assessment Report' })}${field('Client', 'setup.report.client', setup.report.client)}${field('Prepared by', 'setup.report.preparedBy', setup.report.preparedBy)}${field('Assessment type', 'setup.report.assessmentType', setup.report.assessmentType)}${area('Scope notes', 'setup.report.scopeNotes', setup.report.scopeNotes)}</div>
    <div class="rows flat">${toggle('Candidates', 'setup.report.includeCandidates', setup.report.includeCandidates !== false, 'Listed separately from verified findings')}${toggle('Leads', 'setup.report.includeLeads', setup.report.includeLeads !== false)}${toggle('Attack surface', 'setup.report.includeSurface', setup.report.includeSurface !== false)}${toggle('Method and audit trail', 'setup.report.includeMethodology', setup.report.includeMethodology !== false)}${toggle('Screenshots', 'setup.report.includeScreenshots', setup.report.includeScreenshots !== false)}</div>${button('Save report settings', 'report-save', { kind: 'primary', busy: ui.busy.has('report') })}`, { title: 'Report' });
  return `<div class="split"><div>${scope}${callbacks}</div><div>${people}${report}</div></div>`;
}

const VIEWS = { overview: overviewTab, findings: findingsTab, agents: agentsTab, surface: surfaceTab, map: mapTab, activity: activityTab, report: reportTab, setup: setupTab };

const WITH_LOG = new Set(['findings', 'agents', 'surface', 'map', 'report', 'setup']);

export function scanView(id, tab) {
  const scan = state.scan?.id === id ? state.scan : null;
  const back = 'back';
  if (!scan) {
    const body = ui.scanMissing ? empty('Could not open this assessment', ui.scanMissing, button('Back to assessments', 'open', { values: { path: 'scans' } })) : skeleton(4);
    return pane({ key: `scan-${id}`, title: 'Assessment', back, body });
  }
  const verified = allScanFindings(scan).filter(isValidFindingUi).length;
  const tabs = `<nav class="tabs" data-key="tabs-${esc(id)}" aria-label="Assessment sections">${TABS.map(([key, label]) => `<button type="button" class="${tab === key ? 'on' : ''}" data-action="scan-tab" data-id="${key}"${tab === key ? ' aria-current="page"' : ''}>${label}${key === 'findings' && verified ? ` <span>${verified}</span>` : ''}</button>`).join('')}</nav>`;
  const shared = {
    title: shortTarget({ target: scan.config?.target || scan.target }),
    sub: `<span class="line">${statusText(scan.status)}<b></b>${esc(timeAgo(scan.createdAt))}</span>`,
    back,
    actions: iconButton('more', 'More actions', 'scan-menu'),
    top: tabs,
  };
  if (tab === 'chat') return pane({ key: `scan-${id}-chat`, ...shared, ...chatView({ scan }) });
  return pane({ key: `scan-${id}-${tab}`, ...shared, body: (VIEWS[tab] || overviewTab)(scan) + (WITH_LOG.has(tab) ? auditLog(scan) : '') });
}