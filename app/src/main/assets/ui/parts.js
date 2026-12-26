import { esc, SEV_ORDER, validationStateOf, isValidFindingUi, CAT_LABELS, sevRank } from '/core.js';
import { icon } from '/m/dom.js';
import { state, ui } from '/m/store.js';

export const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export const MODE_LABEL = { offline: 'Offline', solo: 'Solo review', swarm: 'Agent swarm' };
const STATUS_LABEL = { queued: 'Queued', running: 'Running', complete: 'Complete', error: 'Failed', cancelled: 'Cancelled' };
const VALIDATION_LABEL = { confirmed: 'Verified', observed: 'Observed', failed: 'Not reproduced', unproven: 'Unproven' };

export const isRunning = (scan) => scan?.status === 'running' || scan?.status === 'queued';
export const plural = (count, word, many = `${word}s`) => `${count} ${count === 1 ? word : many}`;
export const sentence = (text) => {
  const value = String(text || '').replace(/[-_]/g, ' ');
  return value.charAt(0).toUpperCase() + value.slice(1);
};
export const scanPath = (id, tab = '') => `scan/${encodeURIComponent(id)}${tab ? `/${tab}` : ''}`;

export function data(values = {}) {
  return Object.entries(values).map(([key, value]) => ` data-${key}="${esc(value)}"`).join('');
}

export function button(label, action, { kind = 'plain', values = {}, disabled = false, busy = false, wide = false, lead = '' } = {}) {
  return `<button type="button" class="btn btn-${kind}${wide ? ' btn-wide' : ''}" data-action="${action}"${data(values)}${disabled || busy ? ' disabled' : ''}>${busy ? '<span class="spinner"></span>' : lead ? icon(lead, 18) : ''}<span>${esc(label)}</span></button>`;
}

export function iconButton(name, label, action, values = {}) {
  return `<button type="button" class="icon-btn" data-action="${action}"${data(values)} aria-label="${esc(label)}" title="${esc(label)}">${icon(name)}</button>`;
}

export function download(label, scanId, format, kind = 'plain') {
  return `<a class="btn btn-${kind}" href="/api/scans/${encodeURIComponent(scanId)}/export?format=${format}" download><span>${esc(label)}</span></a>`;
}

export function sevMark(severity) {
  return `<i class="sev-mark sev-${esc(severity || 'info')}"></i>`;
}

export function severityText(severity) {
  return `<span class="sev-text">${sevMark(severity)}${esc(SEV_LABEL[severity] || sentence(severity))}</span>`;
}

export function statusText(status) {
  return `<span class="status status-${esc(status)}">${esc(STATUS_LABEL[status] || sentence(status))}</span>`;
}

export function tag(text, tone = '') {
  return `<span class="tag${tone ? ` tag-${tone}` : ''}">${esc(text)}</span>`;
}

export function validationTag(finding) {
  const state = validationStateOf(finding);
  const tone = isValidFindingUi(finding) ? 'good' : state === 'failed' ? 'bad' : 'warn';
  return tag(VALIDATION_LABEL[state] || sentence(state), tone);
}

export function card(body, { title = '', note = '', side = '', key = '' } = {}) {
  const head = title ? `<div class="card-head"><div><h2>${esc(title)}</h2>${note ? `<p class="note">${esc(note)}</p>` : ''}</div>${side}</div>` : '';
  return `<section class="card"${key ? ` data-key="${esc(key)}"` : ''}>${head}${body}</section>`;
}

export function group(title, rows, { note = '', side = '' } = {}) {
  return `<section class="group">${title || side ? `<div class="group-head"><h2>${esc(title)}</h2>${side}</div>` : ''}<div class="rows">${rows}</div>${note ? `<p class="group-note">${esc(note)}</p>` : ''}</section>`;
}

export function row({ title, sub = '', meta = '', lead = '', action = '', values = {}, chevron = false, tone = '', key = '', selected = false, mono = false }) {
  const inner = `${lead ? `<span class="row-lead">${lead}</span>` : ''}<span class="row-text"><span class="row-title${mono ? ' mono' : ''}">${title}</span>${sub ? `<span class="row-sub">${sub}</span>` : ''}</span>${meta ? `<span class="row-meta">${meta}</span>` : ''}${chevron ? `<span class="row-chevron">${icon('next', 16)}</span>` : ''}`;
  const cls = `row${tone ? ` row-${tone}` : ''}${selected ? ' row-selected' : ''}`;
  const id = key ? ` data-key="${esc(key)}"` : '';
  return action
    ? `<button type="button" class="${cls}"${id} data-action="${action}"${data(values)}>${inner}</button>`
    : `<div class="${cls}"${id}>${inner}</div>`;
}

export function facts(pairs) {
  return `<dl class="facts">${pairs.filter(([, value]) => value !== '' && value !== null && value !== undefined).map(([name, value]) => `<div><dt>${esc(name)}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`;
}

export function numbers(items) {
  return `<div class="numbers">${items.map(([label, value]) => `<div><strong>${esc(value)}</strong><span>${esc(label)}</span></div>`).join('')}</div>`;
}

export function empty(title, text, actions = '') {
  return `<div class="empty"><h2>${esc(title)}</h2><p>${esc(text)}</p>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
}

export function skeleton(count = 3) {
  return `<div class="skeletons" aria-label="Loading">${'<div class="skeleton"></div>'.repeat(count)}</div>`;
}

export function callout(text, tone = '', actions = '') {
  return `<div class="callout${tone ? ` callout-${tone}` : ''}"><p>${esc(text)}</p>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;
}

export function fold(key, title, body, { count = '', open = false, sub = '' } = {}) {
  return `<details class="fold" data-key="${esc(key)}"${open ? ' open' : ''}><summary><span class="fold-title">${esc(title)}${sub ? `<small>${esc(sub)}</small>` : ''}</span>${count !== '' ? `<span class="fold-count">${esc(count)}</span>` : ''}${icon('next', 16)}</summary><div class="fold-body">${body}</div></details>`;
}

export function capped(key, items, render, limit = 20) {
  const all = ui.expanded.has(key);
  const shown = all ? items : items.slice(0, limit);
  const rest = items.length - shown.length;
  return `<div class="rows">${shown.map(render).join('')}${rest > 0 ? `<button type="button" class="row row-link" data-action="expand" data-id="${esc(key)}">Show ${rest} more</button>` : ''}</div>`;
}

export function chips(items, active, action, values = {}) {
  return `<div class="chips" role="group">${items.map(([id, label, count]) => `<button type="button" class="chip${active === id ? ' chip-on' : ''}" data-action="${action}" data-id="${esc(id)}"${data(values)} aria-pressed="${active === id}">${esc(label)}${count !== undefined ? `<span>${esc(count)}</span>` : ''}</button>`).join('')}</div>`;
}

export function segments(items, active, action) {
  return `<div class="segments" role="group">${items.map(([id, label]) => `<button type="button" class="${active === id ? 'on' : ''}" data-action="${action}" data-id="${esc(id)}" aria-pressed="${active === id}">${esc(label)}</button>`).join('')}</div>`;
}

export function field(label, bind, value, { type = 'text', hint = '', placeholder = '', min = '', max = '', live = false, mono = false } = {}) {
  const range = type === 'number' ? ` inputmode="numeric" min="${min}" max="${max}"` : '';
  const secret = type === 'password' ? ' autocomplete="new-password"' : ' autocomplete="off"';
  const shown = ui.revealed.has(bind);
  const eye = type === 'password' ? `<button type="button" class="eye" data-action="reveal-field" data-id="${bind}" aria-label="${shown ? 'Hide' : 'Show'} ${esc(label.toLowerCase())}">${icon(shown ? 'hide' : 'eye', 20)}</button>` : '';
  return `<label class="field"><span class="field-label">${esc(label)}</span>${eye ? '<span class="secret">' : ''}<input class="input${mono ? ' mono' : ''}" type="${eye && shown ? 'text' : type}" data-bind="${bind}"${live ? ' data-live="1"' : ''}${range}${secret} autocapitalize="off" spellcheck="false" placeholder="${esc(placeholder)}" value="${esc(value ?? '')}">${eye ? `${eye}</span>` : ''}${hint ? `<span class="field-hint">${esc(hint)}</span>` : ''}</label>`;
}

export function area(label, bind, value, { hint = '', placeholder = '', rows = 3, mono = false } = {}) {
  return `<label class="field"><span class="field-label">${esc(label)}</span><textarea class="input${mono ? ' mono' : ''}" rows="${rows}" data-bind="${bind}" autocapitalize="off" spellcheck="false" placeholder="${esc(placeholder)}">${esc(value ?? '')}</textarea>${hint ? `<span class="field-hint">${esc(hint)}</span>` : ''}</label>`;
}

export function select(label, bind, value, options, { hint = '', live = true } = {}) {
  return `<label class="field"><span class="field-label">${esc(label)}</span><span class="select"><select class="input" data-bind="${bind}"${live ? ' data-live="1"' : ''}>${options.map(([id, text]) => `<option value="${esc(id)}"${id === value ? ' selected' : ''}>${esc(text)}</option>`).join('')}</select>${icon('next', 16)}</span>${hint ? `<span class="field-hint">${esc(hint)}</span>` : ''}</label>`;
}

export function toggle(title, bind, on, sub = '', live = false) {
  return `<label class="row toggle"><span class="row-text"><span class="row-title">${esc(title)}</span>${sub ? `<span class="row-sub">${esc(sub)}</span>` : ''}</span><input type="checkbox" role="switch" data-bind="${bind}"${live ? ' data-live="1"' : ''}${on ? ' checked' : ''}><i></i></label>`;
}

export function searchBox(bind, value, placeholder) {
  return `<label class="search">${icon('search', 18)}<input type="search" data-bind="${bind}" data-live="1" placeholder="${esc(placeholder)}" aria-label="${esc(placeholder)}" autocapitalize="off" spellcheck="false" value="${esc(value || '')}"></label>`;
}

export function severityBar(counts) {
  const total = SEV_ORDER.reduce((sum, key) => sum + (counts[key] || 0), 0);
  const parts = SEV_ORDER.filter((key) => counts[key]).map((key) => `<i class="sev-${key}" style="flex-grow:${counts[key]}" title="${SEV_LABEL[key]}: ${counts[key]}"></i>`).join('');
  return `<div class="sev-bar" role="img" aria-label="${total} verified findings by severity">${parts || '<i class="sev-none"></i>'}</div><ul class="sev-legend">${SEV_ORDER.map((key) => `<li>${sevMark(key)}<span>${SEV_LABEL[key]}</span><strong>${counts[key] || 0}</strong></li>`).join('')}</ul>`;
}

function shortPlace(place, scanId) {
  const scan = state.scan?.id === scanId ? state.scan : state.scans.find((entry) => entry.id === scanId);
  try {
    const { origin } = new URL(scan.config?.target || scan.target);
    return place.startsWith(`${origin}/`) ? place.slice(origin.length) : place;
  } catch {
    return place;
  }
}

export function findingRow(finding, scanId, selected = false) {
  const evidence = finding.evidence || {};
  const place = `${evidence.endpoint || evidence.file || ''}${evidence.line ? `:${evidence.line}` : ''}`;
  const triaged = { confirmed: 'Confirmed', false_positive: 'False positive', fixed: 'Fixed' }[finding.status];
  return row({
    key: `finding-${finding.id}`,
    lead: sevMark(finding.severity),
    title: esc(finding.title),
    sub: `${place ? `<span class="path">${esc(shortPlace(place, scanId))}</span>` : ''}<span class="line">${esc(SEV_LABEL[finding.severity] || 'Info')}<b></b>${esc(CAT_LABELS[finding.category] || sentence(finding.category))}${isValidFindingUi(finding) ? '' : `<b></b>${esc(VALIDATION_LABEL[validationStateOf(finding)] || 'Unproven')}`}${triaged ? `<b></b>${esc(triaged)}` : ''}</span>`,
    action: 'finding-open',
    values: { scan: scanId, id: finding.id },
    chevron: true,
    selected,
  });
}

export function bySeverity(list) {
  return [...list].sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
}

export function severityChips(list, active, action) {
  const count = (key) => list.filter((item) => item.severity === key).length;
  const items = [['all', 'All', list.length], ...SEV_ORDER.filter((key) => count(key) || active === key).map((key) => [key, SEV_LABEL[key], count(key)])];
  return chips(items, active, action);
}

export function pane({ key, title, large = false, back = '', actions = '', sub = '', top = '', body, foot = '', cls = '', stick = false }) {
  return `<section class="pane ${cls}" data-key="pane-${esc(key)}">
    <header class="bar${large ? ' bar-large' : ''}">${back ? iconButton('back', 'Back', back) : ''}<div class="bar-title"><h1>${esc(title)}</h1>${sub ? `<div class="bar-sub">${sub}</div>` : ''}</div><div class="bar-actions">${actions}</div></header>
    ${top}
    <div class="scroll" data-key="scroll-${esc(key)}"${stick ? ' data-stick="1"' : ''}><div class="content">${body}</div></div>
    ${foot}
  </section>`;
}
