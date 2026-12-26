import { esc, LLM_ROLES } from '/core.js';
import { renderMarkdown } from '/markdown.js';
import { state, ui, modelStatus, modelName, activeModel } from '/m/store.js';
import { behaviorToggles, limitsForm } from '/m/create.js';
import {
  pane, group, row, card, button, field, area, select, segments, chips, tag, empty, skeleton, callout, fold, facts, plural, searchBox, capped, sentence, toggle,
} from '/m/parts.js';

const LOCAL = /^https?:\/\/(127\.0\.0\.1|localhost)/i;
const SKILL_SAMPLE = '---\nname: my-skill\ndescription: What it does and when to use it\nroles: assessor, exploiter\ntags: api, authz\n---\n# My skill\n\n## Workflow\n1. Gather evidence.\n2. Test the idea and record the result.\n\n## Required evidence\n- The request and response that prove it';

function modelTag(id) {
  const status = modelStatus(id);
  return { connected: tag('Connected', 'good'), testing: tag('Testing'), error: tag('Failed', 'bad') }[status.state] || tag('Not tested');
}

function modelsSection() {
  const list = state.llmProfiles.map((profile) => {
    const status = modelStatus(profile.id);
    const active = activeModel()?.id === profile.id;
    return row({
      key: `model-${profile.id}`,
      title: esc(modelName(profile)),
      sub: `${esc(profile.model || 'No model chosen')}${active ? '<b></b>Default' : ''}${status.state === 'error' ? `<br><span class="bad">${esc(String(status.error).slice(0, 160))}</span>` : ''}`,
      meta: modelTag(profile.id),
      action: 'model-menu',
      values: { id: profile.id },
      chevron: true,
    });
  }).join('');
  return `${state.llmProfiles.length ? group('', list, { note: 'The default model applies to every agent without an override in Agent models.' }) : empty('No AI model configured', 'Supports any provider with an OpenAI or Anthropic compatible API.')}
    <div class="actions">${button('Add a model', 'model-add', { kind: 'primary', lead: 'plus' })}${state.llmProfiles.length ? button('Test all', 'model-check-all', { busy: ui.busy.has('check-all') }) : ''}</div>
    <p class="note">API keys are stored on this device and sent only to the configured provider.</p>`;
}

function rolesSection() {
  if (!state.llmProfiles.length) return empty('No AI model configured', 'Add a model to assign it to agents.', button('Add a model', 'model-add', { kind: 'primary' }));
  const options = [['', 'Default model'], ...state.llmProfiles.map((profile) => [profile.id, modelName(profile)])];
  return `<p class="lead">Assign a model per agent role. Unassigned roles use the default model.</p>${card(`<div class="form">${LLM_ROLES.map((id) => {
    const role = state.config?.roles?.find((entry) => entry.id === id);
    return select(role?.name || sentence(id), `roles.${id}`, state.llmRoleMap[id] || '', options, { hint: role?.title || '' });
  }).join('')}</div>`)}`;
}

function modelEditor() {
  const profile = state.llmEditing;
  if (!profile) return empty('No model selected', 'Select a model from the list.');
  const presets = (state.config?.providers || []).filter((preset) => preset.id === 'custom' || !LOCAL.test(preset.baseUrl));
  const result = state.llmTestResult;
  return `<div class="field"><span class="field-label">Provider</span>${chips(presets.map((preset) => [preset.id, preset.id === 'custom' ? 'Other' : preset.label]), profile.presetId, 'model-preset')}</div>
    <div class="form">
      ${field('Name', 'llm.label', profile.label, { placeholder: 'My model' })}
      ${profile.presetId === 'custom' ? `<div class="field"><span class="field-label">API type</span>${segments([['openai', 'OpenAI'], ['anthropic', 'Anthropic']], profile.wire, 'model-wire')}</div>` : ''}
      ${field('API address', 'llm.baseUrl', profile.baseUrl, { type: 'url', mono: true, placeholder: 'https://api.example.com/v1' })}
      ${field('API key', 'llm.apiKey', profile.apiKey, { type: 'password', mono: true })}
      ${field('Model', 'llm.model', profile.model, { mono: true, placeholder: 'Model name' })}
    </div>
    ${button('Browse provider models', 'model-list', { kind: 'quiet', busy: ui.busy.has('model-list') })}
    <div class="folds">${fold('model-advanced', 'Advanced', `<div class="form">${area('Extra headers', 'llm.headersText', profile.headersText, { mono: true, rows: 2, hint: 'JSON, or one header per line.' })}${field('Temperature', 'llm.temperature', profile.temperature, { type: 'text' })}${field('Maximum output tokens', 'llm.maxTokens', profile.maxTokens, { type: 'number', min: 256, max: 200000 })}</div>`)}</div>
    ${result ? callout(result.ok ? `Connected to ${result.model} in ${result.latencyMs} ms.` : result.error || 'Connection failed.', result.ok ? 'good' : 'bad') : ''}`;
}

function defaultsSection() {
  const defaults = state.settings.defaults;
  return `<p class="lead">Applied to every new assessment. Values can be changed per assessment.</p>
    <div class="field"><span class="field-label">Mode</span>${segments([['swarm', 'Agent swarm'], ['solo', 'Solo review']], defaults.mode === 'solo' ? 'solo' : 'swarm', 'default-mode')}</div>
    ${behaviorToggles('defaults', defaults)}
    ${card(limitsForm('defaults', defaults), { title: 'Limits' })}
    ${card(area('Instructions', 'defaults.customInstructions', defaults.customInstructions, { rows: 4, placeholder: 'Focus on authorization and business logic.', hint: 'Added to every agent prompt.' }), { title: 'Agent instructions' })}
    ${button('Restore defaults', 'defaults-reset')}`;
}

function promptsSection() {
  const keys = state.prompts?.keys;
  if (!keys) return skeleton(5);
  return `<p class="lead">Override the system prompt per agent. Empty prompts use the built-in version.</p>${group('', keys.map((key) => row({ title: esc(key.name), sub: `<span class="clamp">${esc(key.description || '')}</span>`, meta: key.isCustom ? tag('Custom', 'good') : '', action: 'open', values: { path: `settings/prompt-${key.id}` }, chevron: true })).join(''))}`;
}

function promptEditor(id) {
  const key = state.prompts?.keys?.find((entry) => entry.id === id);
  if (!key) return { title: 'Prompt', body: skeleton(2) };
  const draft = state.promptDrafts[id] ?? key.custom ?? '';
  return {
    title: key.name,
    body: `<p class="lead">${esc(key.description || '')}</p>${area(id === 'global' ? 'Added to every agent prompt' : 'Your prompt', `prompts.${id}`, draft, { rows: 14, mono: true, placeholder: id === 'global' ? 'Never touch billing endpoints.' : 'Leave empty to use the built-in prompt.', hint: id === 'global' ? '' : 'You can use {{target}} and {{role}}.' })}${key.default ? `<div class="folds">${fold('builtin', 'Built-in prompt', `<pre class="code">${esc(key.default)}</pre>`)}</div>` : ''}`,
    foot: `<footer class="foot">${button('Reset', 'prompt-reset', { values: { id }, disabled: !key.isCustom && !draft })}${button('Save', 'prompt-save', { kind: 'primary', values: { id }, busy: ui.busy.has('prompt') })}</footer>`,
  };
}

function skillsSection() {
  const skills = state.config?.skills || [];
  const words = ui.skillQuery.trim().toLowerCase();
  const list = skills.filter((skill) => !words || `${skill.name} ${skill.description} ${(skill.tags || []).join(' ')}`.toLowerCase().includes(words)).sort((a, b) => Number(b.custom) - Number(a.custom));
  return `<p class="lead">Skills are selected automatically by target and role. Custom skills are added as text or a zip file.</p>
    <div class="folds">${fold('skill-add', 'Add a skill', `${area('Skill text', 'ui.skillDraft', ui.skillDraft, { rows: 8, mono: true, placeholder: SKILL_SAMPLE, hint: 'Front matter with name and description, followed by the workflow.' })}<div class="actions">${button('Add skill', 'skill-install', { kind: 'primary', busy: ui.busy.has('skill') })}${button('Choose a zip file', 'skill-file', { busy: ui.busy.has('skill') })}</div>`)}</div>
    ${searchBox('ui.skillQuery', ui.skillQuery, `Search ${skills.length} skills`)}
    ${list.length ? capped(`skills-${words}`, list, (skill) => row({ title: esc(skill.name || skill.id), sub: `<span class="clamp">${esc(skill.description || '')}</span>`, meta: skill.custom ? tag('Custom', 'good') : '', action: 'skill-open', values: { id: skill.id }, chevron: true }), 25) : empty('No matches', 'Refine the search term.')}`;
}

function knowledgeSection() {
  const kb = state.config?.kb || {};
  if (!kb.available) return empty('The knowledge base is missing', 'It was not included in this build.');
  const found = ui.knowledge;
  return `<p class="lead">${esc(plural(kb.documents, 'document'))} on testing methods, available offline.</p>
    <div class="search-row">${searchBox('ui.knowledgeQuery', ui.knowledgeQuery, 'Search methods, such as IDOR')}${button('Search', 'knowledge-search', { kind: 'primary', busy: ui.busy.has('knowledge') })}</div>
    ${found ? found.length ? `<div class="rows">${found.map((item) => row({ title: esc(item.title), sub: `<span class="clamp">${esc(item.excerpt || '')}</span>`, action: 'knowledge-open', values: { id: item.id }, chevron: true })).join('')}</div>` : empty('No results', 'Use a broader term.') : ''}`;
}

function lessonsSection() {
  const lessons = state.lessons?.lessons;
  if (!lessons) return skeleton(3);
  const tone = { stable: 'good', validated: 'warn', rejected: 'bad' };
  return `<p class="lead">Techniques proposed by agents. A lesson is used only after validation and approval.</p>${lessons.length ? `<div class="folds">${lessons.map((lesson) => `<details class="fold" data-key="lesson-${esc(lesson.id)}"><summary><span class="fold-title">${esc(lesson.title)}<small>${esc(sentence(lesson.class))}</small></span>${tag(sentence(lesson.status), tone[lesson.status])}</summary><div class="fold-body"><div class="prose">${renderMarkdown(lesson.technique || '')}</div><div class="actions">${lesson.status === 'draft' ? button('Validate', 'lesson', { kind: 'primary', values: { id: lesson.id, step: 'validate' } }) : ''}${lesson.status === 'validated' ? button('Approve', 'lesson', { kind: 'primary', values: { id: lesson.id, step: 'promote' } }) : ''}${lesson.status === 'draft' || lesson.status === 'validated' ? button('Reject', 'lesson', { values: { id: lesson.id, step: 'reject' } }) : ''}</div></div></details>`).join('')}</div>` : empty('No lessons', 'Proposed lessons are listed here for review.')}`;
}

function toolsSection() {
  const health = state.toolsHealth;
  const catalog = health?.catalog || state.config?.tools?.catalog || [];
  const shell = health?.shell || state.config?.capabilities?.shell || {};
  const browser = state.config?.browser;
  const ready = catalog.filter((tool) => tool.available).length;
  const list = (title, items) => items.length ? group(title, items.map((tool) => row({ title: esc(tool.id), sub: esc(tool.title), meta: tool.available ? tag('Ready', 'good') : health ? tag('Missing', 'bad') : tag('Testing') })).join('')) : '';
  return `${health && !health.ok ? callout(health.configured ? `The Kali tools are not responding. ${health.error || ''}` : 'The Kali tools are not running.', 'bad') : ''}
    ${card(facts([['Kali scanners', health ? `${ready} of ${catalog.length} ready` : 'Testing'], ['Installed programs', health ? (health.available || []).length : ''], ['Browser', browser?.available ? 'Chromium' : 'Not available'], ['Shell', shell.platform || 'Available'], ['Package manager', (shell.packageManagers || []).join(', ')]]), { side: button('Refresh', 'tools-refresh', { kind: 'text', busy: ui.busy.has('tools') }), title: 'Status' })}
    ${list('Passive scanners', catalog.filter((tool) => tool.risk !== 'active'))}${list('Active scanners', catalog.filter((tool) => tool.risk === 'active'))}
    <p class="note">Web research, HTTP requests, shell and knowledge base require no setup and remain scope limited.</p>`;
}

function pluginsSection() {
  const info = state.pluginInfo;
  if (!info) return skeleton(3);
  const docs = state.pluginDocs || {};
  const plugins = info.plugins || [];
  const source = (key, title, text) => text ? fold(key, title, `<pre class="code">${esc(text)}</pre>${button('Copy', 'plugin-copy', { kind: 'quiet', values: { id: key } })}`) : '';
  return `<p class="lead">Plugins register additional tools for the agents.</p>${callout('Plugins run inside the engine with full access. Install trusted code only.', 'warn')}
    <div class="rows">${toggle('Overwrite existing plugin', 'ui.pluginOverwrite', ui.pluginOverwrite)}</div>
    <div class="actions">${button('Add a plugin', 'plugin-file', { kind: 'primary', busy: ui.busy.has('plugin') })}${button('Reload', 'plugin-reload', { busy: ui.busy.has('plugin-reload') })}</div>
    ${(info.errors || []).map((error) => callout(`${error.file}: ${error.error}`, 'bad')).join('')}
    ${plugins.length ? `<div class="folds">${plugins.map((plugin) => `<details class="fold" data-key="plugin-${esc(plugin.id)}"><summary><span class="fold-title">${esc(plugin.name || plugin.id)}<small>Version ${esc(plugin.version || '0.1.0')}, ${esc(plural((plugin.tools || []).length, 'tool'))}</small></span></summary><div class="fold-body"><p>${esc(plugin.description || '')}</p><div class="rows">${(plugin.tools || []).map((tool) => row({ title: `<span class="mono">${esc(tool.name)}</span>`, sub: esc(tool.description || '') })).join('')}</div>${plugin.roles?.length ? `<p class="note">Used by ${esc(plugin.roles.join(', '))}</p>` : ''}${plugin.id === 'example-jwt-inspect' ? '<p class="note">Included example</p>' : button('Remove', 'plugin-delete', { kind: 'danger', values: { id: plugin.id } })}</div></details>`).join('')}</div>` : empty('No plugins', 'Add a .js, .mjs or .zip file.')}
    <div class="folds">${docs.markdown ? fold('plugin-guide', 'Plugin guide', `<div class="prose">${renderMarkdown(docs.markdown)}</div>`) : ''}${source('template', 'Starter template', docs.template)}${source('example', 'Example source', docs.example)}</div>`;
}

function aboutSection() {
  const config = state.config || {};
  return `${card(facts([['Version', config.version], ['Developed by', 'Abdur Rahman Maheer'], ['Browser', config.browser?.available ? 'Chromium' : 'Not available'], ['Knowledge base', config.kb?.available ? plural(config.kb.documents, 'document') : 'Missing']]))}
    ${card('<ul class="bullets"><li>Test only targets you own or have written permission to assess.</li><li>Processing runs on this device. External traffic is limited to the target, web research and the AI provider.</li><li>A finding is verified only after an executed proof.</li><li>Credentials are removed from stored data and reports.</li><li>Validate every finding manually before submission.</li></ul>', { title: 'Terms of use' })}
    ${card(`<p class="note">Removes AI models, API keys and default values. Assessments are retained.</p>${button('Clear preferences', 'preferences-clear', { kind: 'danger' })}`, { title: 'Reset' })}`;
}

const SECTIONS = {
  models: ['AI models', modelsSection],
  roles: ['Agent models', rolesSection],
  defaults: ['Assessment defaults', defaultsSection],
  prompts: ['Agent prompts', promptsSection],
  skills: ['Skills', skillsSection],
  knowledge: ['Knowledge base', knowledgeSection],
  lessons: ['Lessons', lessonsSection],
  tools: ['Tools', toolsSection],
  plugins: ['Plugins', pluginsSection],
  about: ['About', aboutSection],
};

export function settingsIndex(active = '') {
  const connected = state.llmProfiles.filter((profile) => modelStatus(profile.id).state === 'connected').length;
  const waiting = (state.lessons?.lessons || []).filter((lesson) => lesson.status === 'draft' || lesson.status === 'validated').length;
  const link = (id, meta = '') => row({ title: SECTIONS[id][0], meta: esc(meta), action: 'open', values: { path: `settings/${id}` }, chevron: true, selected: active === id });
  return pane({
    key: 'settings', title: 'Settings', large: true, cls: 'pane-list',
    body: `${group('AI', link('models', state.llmProfiles.length ? `${connected} of ${state.llmProfiles.length} connected` : 'Not connected') + link('roles') + link('prompts'))}
      ${group('Assessments', link('defaults') + link('skills', (state.config?.skills || []).length || '') + link('knowledge') + link('lessons', waiting ? `${waiting} to review` : ''))}
      ${group('Tools', link('tools') + link('plugins') + row({ title: 'Browser mode', sub: 'Mobile or desktop profile', action: 'native', values: { target: 'device' }, chevron: true }))}
      ${group('App', row({ title: 'Lock app', action: 'native', values: { target: 'lock' } }) + link('about'))}`,
  });
}

export function settingsView(section) {
  if (section === 'model') {
    const isNew = state.llmEditing?._isNew;
    return pane({
      key: 'settings-model', title: isNew ? 'Add a model' : 'Edit model', back: ui.wide ? '' : 'back', body: `<div class="wizard">${modelEditor()}</div>`,
      foot: state.llmEditing ? `<footer class="foot">${button('Test', 'model-test', { busy: ui.busy.has('model-test') })}${button('Save', 'model-save', { kind: 'primary' })}</footer>` : '',
    });
  }
  if (section.startsWith('prompt-')) return pane({ key: `settings-${section}`, back: 'back', ...promptEditor(section.slice(7)) });
  const [title, view] = SECTIONS[section] || SECTIONS.models;
  return pane({ key: `settings-${section}`, title, back: ui.wide ? '' : 'back', body: `<div class="wizard">${view()}</div>` });
}
