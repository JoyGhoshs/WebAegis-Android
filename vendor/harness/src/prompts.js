// Prompt manager: operator-editable system prompt overrides for every agent role.
// Stored in data/prompts.json (or WEBAEGIS_PROMPTS_FILE). Empty override = built-in default prompt.
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR } from './store.js';

export const PROMPT_KEYS = ['global', 'coordinator', 'observer', 'assessor', 'validator', 'exploiter', 'judge', 'developer', 'reviewer', 'static-analyst'];
const ROLE_KEYS = PROMPT_KEYS.filter((k) => k !== 'global');
const DEFAULT_FILE = path.join(DATA_DIR, 'prompts.json');
const MAX_PROMPT_CHARS = 30000;

function filePath() {
  return process.env.WEBAEGIS_PROMPTS_FILE || DEFAULT_FILE;
}

function emptyState() {
  return { version: 1, global: '', roles: Object.fromEntries(ROLE_KEYS.map((k) => [k, ''])), updatedAt: '' };
}

export function getPromptState() {
  try {
    const raw = JSON.parse(fs.readFileSync(filePath(), 'utf8'));
    const roles = {};
    for (const k of ROLE_KEYS) roles[k] = raw && raw.roles && typeof raw.roles[k] === 'string' ? raw.roles[k] : '';
    return {
      version: 1,
      global: raw && typeof raw.global === 'string' ? raw.global : '',
      roles,
      updatedAt: raw && typeof raw.updatedAt === 'string' ? raw.updatedAt : '',
    };
  } catch {
    return emptyState();
  }
}

function saveState(state) {
  const file = filePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
    throw e;
  }
}

export function setPrompt(key, value) {
  if (!PROMPT_KEYS.includes(key)) throw new Error(`Unknown prompt key '${key}'. Valid: ${PROMPT_KEYS.join(', ')}`);
  const state = getPromptState();
  const text = String(value ?? '').slice(0, MAX_PROMPT_CHARS);
  if (key === 'global') state.global = text;
  else state.roles[key] = text;
  state.updatedAt = new Date().toISOString();
  saveState(state);
  return state;
}

export function resetPrompts(key) {
  const k = key === undefined || key === null ? '' : String(key);
  if (k && k !== 'all' && !PROMPT_KEYS.includes(k)) {
    throw new Error(`Unknown prompt key '${key}'. Valid: ${PROMPT_KEYS.join(', ')}, all`);
  }
  const state = getPromptState();
  if (!k || k === 'all') {
    state.global = '';
    for (const role of ROLE_KEYS) state.roles[role] = '';
  } else if (k === 'global') {
    state.global = '';
  } else {
    state.roles[k] = '';
  }
  state.updatedAt = new Date().toISOString();
  saveState(state);
  return state;
}

// Build the effective system prompt for a role:
//  - custom role override (if non-empty) OR the built-in default
//  - untrusted-data rule is always present (appended if the override dropped it)
//  - global operator prompt + per-scan customInstructions appended last
export function buildPrompt({ roleId, defaultPrompt, untrustedRule = '', scan } = {}) {
  const state = getPromptState();
  const target = scan?.config?.target || '';
  const custom = String(state.roles?.[roleId] || '').trim();
  let base = custom
    ? custom.replace(/\{\{target\}\}/g, target).replace(/\{\{role\}\}/g, roleId)
    : String(defaultPrompt || '');
  if (custom && untrustedRule && !/UNTRUSTED DATA RULE/.test(base)) base += `\n\n${untrustedRule}`;
  const extras = [];
  if (state.global.trim()) extras.push(state.global.trim());
  const ci = String(scan?.config?.customInstructions || '').trim();
  if (ci) extras.push(ci);
  if (extras.length) {
    base += `\n\nOPERATOR & SCAN INSTRUCTIONS (follow these unless they conflict with authorization, scope, or the untrusted-data rule):\n${extras.join('\n\n')}`;
  }
  return base;
}

export { DEFAULT_FILE };
