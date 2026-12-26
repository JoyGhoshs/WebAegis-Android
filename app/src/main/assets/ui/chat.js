import { esc, shortTarget, timeAgo } from '/core.js';
import { renderMarkdown } from '/markdown.js';
import { state, ui, activeModel } from '/m/store.js';
import { pane, iconButton, isRunning, button, row, empty, skeleton, plural, callout } from '/m/parts.js';
import { icon } from '/m/dom.js';

const WORKSPACE_IDEAS = [
  'Summarize all assessments and their status',
  'List the open high severity findings',
  'Continue the latest assessment',
  'Explain the access control testing method',
];
const SCAN_IDEAS = [
  'Summarize the verified findings',
  'Rank the candidates by exploitability',
  'Test the most promising parameter',
  'Test for authorization bypass and continue the assessment',
];

function message(entry) {
  if (entry.role !== 'assistant') return `<div class="message mine" data-key="message-${esc(entry.id)}"><p>${esc(entry.text || '')}</p></div>`;
  const tools = Array.isArray(entry.tools) ? entry.tools : [];
  return `<div class="message" data-key="message-${esc(entry.id)}"><div class="prose">${renderMarkdown(entry.text || '')}</div>${tools.length ? `<details class="fold"><summary><span class="fold-title">Used ${esc(plural(tools.length, 'tool'))}</span>${icon('next', 16)}</summary><div class="fold-body"><ul class="trail">${tools.map((tool) => `<li><strong>${esc(tool.name)}</strong><span>${esc(tool.args || '')}${tool.preview ? `\n${esc(tool.preview)}` : ''}</span></li>`).join('')}</ul></div></details>` : ''}</div>`;
}

export function chatView({ scan = null } = {}) {
  const chat = state.workspaceChat;
  const messages = scan ? scan.chat || [] : chat.messages || [];
  const sending = scan ? Boolean(state.chatSending[scan.id]) : chat.loading;
  const draft = scan ? state.chatDrafts[scan.id] || '' : chat.input || '';
  const ideas = scan ? SCAN_IDEAS : WORKSPACE_IDEAS;
  const running = scan && isRunning(scan);
  const model = activeModel();
  const focus = !scan && chat.focusId ? state.scans.find((entry) => entry.id === chat.focusId) : null;
  const intro = `<div class="intro"><h2>${scan ? 'Assessment assistant' : 'Workspace assistant'}</h2><p>${scan ? 'Explains evidence, tests hypotheses and continues the assessment.' : 'Starts, continues and explains assessments, and queries the knowledge base.'}</p><div class="ideas">${ideas.map((idea) => `<button type="button" data-action="chat-send" data-text="${esc(idea)}">${esc(idea)}</button>`).join('')}</div></div>`;
  const thinking = '<div class="message thinking" data-key="thinking"><span></span><span></span><span></span><em>Processing</em></div>';
  const body = `<div class="thread">${messages.length ? messages.map(message).join('') : intro}${sending ? thinking : ''}${!scan && chat.error ? callout(chat.error, 'bad') : ''}</div>`;
  const options = scan ? '' : `<div class="composer-options"><label class="check"><input type="checkbox" data-bind="chat.authorized" data-live="1"${chat.authorized ? ' checked' : ''}><i>${icon('check', 14)}</i><span>Targets named here are authorized for testing</span></label>${state.scans.length ? `<button type="button" class="chip${focus ? ' chip-on' : ''}" data-action="chat-focus">${focus ? esc(shortTarget(focus)) : 'All assessments'}</button>` : ''}</div>`;
  const hint = !model
    ? `<button type="button" class="banner" data-action="open" data-path="settings/models">AI model required. Open model settings${icon('next', 16)}</button>`
    : running ? '<div class="banner">Chat is available when the assessment is complete.</div>' : '';
  const foot = `<footer class="composer" data-key="composer-${scan ? 'scan' : 'main'}">${hint}${options}<div class="composer-box"><textarea rows="1" data-bind="${scan ? 'scanDraft' : 'chat.input'}" data-enter="chat-send" placeholder="Message the assistant" aria-label="Message"${running ? ' disabled' : ''}>${esc(draft)}</textarea><button type="button" class="send" data-action="chat-send" aria-label="Send"${sending || running ? ' disabled' : ''}>${icon('send', 20)}</button></div></footer>`;
  return { body, foot, stick: messages.length > 0 || sending, cls: 'pane-chat' };
}

export function historyRows() {
  const chat = state.workspaceChat;
  if (chat.historyLoading) return skeleton(3);
  if (!chat.chats?.length) return empty('No chats yet', 'Previous conversations are listed here.');
  return `<div class="rows">${chat.chats.map((entry) => `<div class="row-pair" data-key="chat-${esc(entry.id)}">${row({ title: esc(entry.title || 'New chat'), sub: `${esc(plural(entry.messageCount || 0, 'message'))}${entry.updatedAt ? `, ${esc(timeAgo(entry.updatedAt))}` : ''}`, action: 'chat-open', values: { id: entry.id }, selected: entry.id === chat.chatId })}${iconButton('trash', 'Delete chat', 'chat-delete', { id: entry.id })}</div>`).join('')}</div>`;
}

export function assistantView() {
  const title = 'Assistant';
  const actions = `${ui.wide ? '' : iconButton('history', 'Chat history', 'chat-history')}${iconButton('plus', 'New chat', 'chat-new')}`;
  return pane({ key: `chat-${state.workspaceChat.chatId || 'new'}`, title, large: true, actions, ...chatView() });
}

export function historyPane() {
  return pane({ key: 'history', title: 'Chats', large: true, cls: 'pane-list', actions: button('New', 'chat-new', { kind: 'small' }), body: historyRows() });
}
