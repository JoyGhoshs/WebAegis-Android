import { esc, LLM_ROLES } from '/core.js';
import { initNewScan, resolveScanLlmSelection } from '/views-home.js';
import { state, ui, modelStatus, modelName } from '/m/store.js';
import { pane, button, field, area, select, toggle, callout, fold, facts, plural, card, MODE_LABEL } from '/m/parts.js';
import { icon } from '/m/dom.js';

const STEPS = ['Target', 'Mode & AI', 'Authentication', 'Deep scan', 'Review'];
const MODES = [
  ['swarm', 'Agent swarm', 'Specialist agents with adaptive planning and replan rounds. Full coverage.'],
  ['solo', 'Solo review', 'Single planning pass with judge triage. Lower token usage.'],
  ['offline', 'Offline', 'Deterministic checks only. No AI model required.'],
];
const LOGINS = [['none', 'None'], ['api-json', 'API login, JSON body'], ['api-form', 'API login, form body'], ['browser-form', 'Browser login form']];
const LIMITS = [
  ['maxPages', 'Pages', 1, 50], ['maxDepth', 'Link depth', 0, 6], ['maxInteractions', 'Interactions per page', 0, 30],
  ['maxSteps', 'Steps per agent', 2, 20], ['maxLlmCalls', 'AI calls', 6, 200], ['swarmConcurrency', 'Parallel agents', 1, 6],
  ['maxToolRuns', 'Kali tool runs', 0, 40], ['maxShellRuns', 'Shell commands (0 = unlimited)', 0, 500], ['maxBrowserActions', 'Browser actions', 1, 300],
  ['maxRequests', 'HTTP requests', 1, 500], ['probeLimit', 'Read-only probes', 1, 200],
];

export function limitsForm(prefix, values, names = LIMITS.map(([name]) => name)) {
  return `<div class="form form-pairs">${LIMITS.filter(([name]) => names.includes(name)).map(([name, label, min, max]) => field(label, `${prefix}.${name}`, values[name], { type: 'number', min, max, hint: `${min} to ${max}` })).join('')}</div>`;
}

export function behaviorToggles(prefix, values) {
  return `<div class="rows">${toggle('Deep crawl', `${prefix}.deepScan`, values.deepScan !== false, 'Exercises links, tabs and controls to reveal routes')}${toggle('Active Kali scanners', `${prefix}.activeTools`, values.activeTools !== false, 'nuclei, ffuf, dalfox, sqlmap, nikto and katana')}${toggle('Headless browser', `${prefix}.useBrowser`, values.useBrowser !== false, 'Chromium crawling with HTTP fallback')}${toggle('Source maps', `${prefix}.sourceMaps`, values.sourceMaps !== false, 'Analyzes original source when exposed')}</div>`;
}

function targetStep(form) {
  return `<h2 class="step-title">Target</h2><p class="lead">Entry URL and authorization for the assessment.</p>
    <div class="form">${field('Target URL', 'new.target', form.target, { type: 'url', placeholder: 'https://app.example.com', mono: true })}</div>
    <label class="consent"><input type="checkbox" data-bind="new.authorized" data-live="1"${form.authorized ? ' checked' : ''}><i>${icon('check', 16)}</i><span><strong>Authorization confirmed</strong>I own this target, hold written permission, or it is within the scope of a bug bounty program.</span></label>
    <div class="folds">${fold('extra-targets', 'Additional targets', `<div class="form">${area('Target URLs', 'new.extraTargets', form.extraTargets, { mono: true, placeholder: 'https://api.example.com', hint: 'One URL per line. Added to the scope automatically.' })}</div>`, { open: Boolean(form.extraTargets) })}</div>`;
}

function modelStep(form) {
  const profiles = state.llmProfiles;
  if (form.mode === 'offline') return '';
  if (!profiles.length) return callout('No AI model configured. Add a model or select offline mode.', 'warn', button('Add a model', 'model-add', { kind: 'primary' }));
  const { selected } = resolveScanLlmSelection(form);
  const status = selected ? modelStatus(selected.id) : {};
  const options = profiles.map((profile) => [profile.id, `${modelName(profile)}${profile.model && profile.model !== modelName(profile) ? `, ${profile.model}` : ''}`]);
  const roles = LLM_ROLES.map((id) => select(state.config?.roles?.find((role) => role.id === id)?.name || id, `new.llmRoleMap.${id}`, form.llmRoleMap?.[id] || '', [['', 'Default model'], ...options])).join('');
  return `<div class="form">${select('AI model', 'new.llmProfileId', selected?.id || '', options)}</div>
    ${status.state === 'error' ? callout(`Connection failed: ${status.error}`, 'bad', button('Edit connection', 'model-edit', { values: { id: selected.id } })) : ''}
    <div class="folds">${fold('role-models', 'Model per agent', `<div class="rows flat">${toggle('Assign a model per role', 'new.usePerRole', form.usePerRole, '', true)}</div>${form.usePerRole ? `<div class="form form-pairs">${roles}</div>` : ''}`, { open: form.usePerRole })}</div>`;
}

function approachStep(form) {
  return `<h2 class="step-title">Mode and AI</h2><p class="lead">Agent strategy and the model that drives it.</p>
    <div class="options" role="radiogroup" aria-label="Mode">${MODES.map(([id, title, text]) => `<button type="button" role="radio" aria-checked="${form.mode === id}" class="${form.mode === id ? 'on' : ''}" data-action="mode" data-id="${id}"><i></i><span><strong>${title}</strong>${text}</span></button>`).join('')}</div>${modelStep(form)}`;
}

function loginStep(form) {
  const auth = form.auth;
  const browser = auth.mode === 'browser-form';
  const details = browser
    ? [['Username selector', 'usernameSelector'], ['Password selector', 'passwordSelector'], ['Submit selector', 'submitSelector'], ['Success URL contains', 'successUrlIncludes']]
    : [['Username field', 'usernameField'], ['Password field', 'passwordField'], ['Token field', 'tokenField']];
  return `<h2 class="step-title">Authentication</h2><p class="lead">Optional. Enables testing of protected pages and access control.</p>
    <div class="form">${select('Login method', 'new.auth.mode', auth.mode, LOGINS)}
    ${auth.mode === 'none' ? '' : `${field('Username or email', 'new.auth.username', auth.username)}${field('Password', 'new.auth.password', auth.password, { type: 'password' })}${field('Login URL', 'new.auth.loginUrl', auth.loginUrl, { mono: true, placeholder: 'Auto-detected' })}`}</div>
    <div class="folds">${auth.mode === 'none' ? '' : fold(`login-details-${browser ? 'browser' : 'api'}`, 'Login details', `<div class="form">${details.map(([label, name]) => field(label, `new.auth.${name}`, auth[name], { mono: true, placeholder: 'Auto-detected' })).join('')}</div>`)}
    ${fold('session', 'Existing session', `<div class="form">${area('Headers', 'new.auth.headersText', auth.headersText, { mono: true, rows: 2, placeholder: 'Authorization: Bearer token', hint: 'One per line.' })}${area('Cookie header', 'new.auth.cookies', auth.cookies, { mono: true, rows: 2, placeholder: 'session=abc' })}</div>`, { open: Boolean(auth.headersText || auth.cookies) })}</div>
    <div class="rows">${toggle('Read-only access probes', 'new.auth.allowProbes', auth.allowProbes, 'Logged GET requests that confirm access boundaries')}</div>
    <p class="note">Credentials are held in memory and never written to reports.</p>`;
}

function depthStep(form) {
  return `<h2 class="step-title">Deep scan</h2><p class="lead">Crawling, scanners, budgets and scope.</p>
    ${behaviorToggles('new', form)}
    <div class="folds">${fold('limits', 'Budgets and limits', limitsForm('new', form))}
    ${fold('scope', 'Scope rules', `<div class="form">${area('Include', 'new.scopeInclude', form.scopeInclude, { mono: true, placeholder: '*.example.com', hint: 'One host, wildcard or regular expression per line.' })}${area('Exclude', 'new.scopeExclude', form.scopeExclude, { mono: true, placeholder: '/logout', hint: 'Never requested. One pattern per line.' })}</div>`, { open: Boolean(form.scopeInclude || form.scopeExclude) })}
    ${fold('instructions', 'Agent instructions', `<div class="form">${area('Instructions', 'new.customInstructions', form.customInstructions, { rows: 5, placeholder: 'Focus on the checkout flow. Do not touch billing.' })}</div>`, { open: Boolean(form.customInstructions) })}</div>`;
}

function reviewStep(form) {
  const { selected, roleMap } = resolveScanLlmSelection(form);
  const others = new Set(Object.values(roleMap).filter((id) => id && id !== selected?.id)).size;
  const session = form.auth.cookies || form.auth.headersText;
  const login = form.auth.mode === 'none' ? (session ? 'Existing session' : 'None') : `${LOGINS.find(([id]) => id === form.auth.mode)[1]}${form.auth.username ? ` as ${form.auth.username}` : ''}`;
  const count = (text) => String(text || '').split('\n').filter((line) => line.trim()).length;
  const edit = (step) => button('Edit', 'step', { kind: 'text', values: { step } });
  return `<h2 class="step-title">Review</h2><p class="lead">Verify the configuration before launch.</p>
    ${card(facts([['URL', form.target], ['More targets', count(form.extraTargets) || ''], ['Authorization', form.authorized ? 'Confirmed' : 'Not confirmed']]), { title: 'Target', side: edit(1) })}
    ${card(facts([['Mode', MODE_LABEL[form.mode]], ['AI model', form.mode === 'offline' ? 'Not used' : `${modelName(selected)}${others ? ` and ${plural(others, 'other')}` : ''}`]]), { title: 'Mode & AI', side: edit(2) })}
    ${card(facts([['Method', login], ['Access probes', form.auth.allowProbes ? 'Allowed' : 'Off']]), { title: 'Authentication', side: edit(3) })}
    ${card(facts([['Deep crawl', form.deepScan ? 'On' : 'Off'], ['Kali scanners', form.activeTools ? 'All' : 'Passive only'], ['Browser', form.useBrowser ? 'Chromium' : 'Off'], ['Limits', `${form.maxPages} pages, ${form.maxLlmCalls} AI calls, ${form.maxToolRuns} tool runs`], ['Scope rules', count(form.scopeInclude) + count(form.scopeExclude) || 'Target only'], ['Instructions', form.customInstructions ? 'Added' : 'None']]), { title: 'Deep scan', side: edit(4) })}`;
}

export function createView() {
  if (!state.newScan) initNewScan();
  const form = state.newScan;
  const step = Math.min(5, Math.max(1, Number(form.step) || 1));
  const body = [targetStep, approachStep, loginStep, depthStep, reviewStep][step - 1](form);
  const error = form.error ? `<p class="form-error" role="alert">${esc(form.error)}</p>` : '';
  const next = step < 5 ? button('Next', 'step-next', { kind: 'primary' }) : button('Start scan', 'launch', { kind: 'primary', busy: ui.busy.has('launch') });
  return pane({
    key: `new-${step}`, title: 'New assessment', back: 'back', cls: 'pane-narrow',
    sub: `Step ${step} of 5`,
    top: `<nav class="steps" aria-label="Steps">${STEPS.map((name, index) => `<button type="button" class="${index + 1 === step ? 'on' : index + 1 < step ? 'done' : ''}" data-action="step" data-step="${index + 1}"${index + 1 === step ? ' aria-current="step"' : ''}><b>${index + 1}</b>${esc(name)}</button>`).join('')}</nav>`,
    body: `<div class="wizard">${body}</div>`,
    foot: `<footer class="foot foot-column">${error}<div class="actions">${step > 1 ? button('Back', 'step', { values: { step: step - 1 } }) : ''}${next}</div></footer>`,
  });
}
