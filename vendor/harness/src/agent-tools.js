// Shared agent tool layer: neutral JSON schemas + server-side executors.
import fs from 'node:fs';
import path from 'node:path';
import {
  makeFinding, normalizeSeverity, bountyFor, cvssFor, maskSecret, newId,
  findingsAreDuplicate, SEVERITY_RANK, validationRank, isValidFinding,
} from './findings.js';
import { ROOT } from './store.js';
import { findingDetail, updateFinding, deleteFinding, incrementFinding, mergeFindings, locateFinding, parsePath } from './finding-ops.js';
import { kbSearch, formatKbResults, kbRead, formatKbRead } from './kb.js';
import { formatSearchResults, formatFetchResult } from './websearch.js';
import { binaryOnPath } from './shell.js';
import { createTempMailbox, listTempInbox, readTempMessage } from './tempmail.js';
import { filterGfLines, formatGfResults, listGfCategories } from './gf.js';
import { createKaliFsClient } from './kali-fs.js';
import { generateSafeHarbor, safeCopyPath } from './safeharbor.js';
import { formatApiKeySignals } from './api-signals.js';
import { listSkills, formatSkillCatalog, formatSkill, formatSkillFile, applySkill, validateWithSkill } from './skills.js';
import { formatCoverage } from './coverage.js';
import { formatChains } from './chains.js';
import { formatProofPlan } from './validation.js';
import {
  ensureGoalState, formatGoalForPrompt, goalProgressSummary, goalAttemptSummary, recordGoalAttempt, recordGoalBlocker,
  recordGoalProof, captureGoalText, evaluateGoal,
} from './goal.js';
import { blockGuidance } from './http-governor.js';
import { addScopePatterns, removeScopePatterns } from './scope-ops.js';
import { ingestScannerOutput } from './scanner-import.js';
import { selectProofMatch } from './proof-gate.js';
import { proposeLesson, searchLessons, formatLessonSearch } from './lessons.js';
import { loadPlugins, getPluginSchemas, getPluginTool, getPluginToolNames, runPluginTool, listPlugins, pluginErrors, pluginDirsInfo } from './plugins.js';
import { getExploitPlaybook, classifyExploitCandidate } from './exploit-playbooks.js';
import { ensureExplorationGraph, graphSummaryText, graphPlanningSummary } from './graph.js';

export const MAX_TOOL_RESULT = 6500;

export function wrap(text, limit = MAX_TOOL_RESULT) {
  const s = String(text ?? '');
  const cut = s.length > limit ? s.slice(0, limit) + `\n… [truncated ${s.length - limit} chars]` : s;
  return `<untrusted_data>\n${cut}\n</untrusted_data>`;
}
export function toolError(msg) {
  return JSON.stringify({ error: msg });
}

const BROWSER_TOOLS = ['browser_account', 'browser_session', 'browser_open', 'browser_snapshot', 'browser_click', 'browser_type', 'browser_fill_form', 'browser_eval', 'browser_screenshot', 'browser_network'];
const FINDING_CATEGORIES = ['secrets', 'xss', 'auth', 'api', 'config', 'supply-chain', 'endpoints', 'access-control', 'logic'];

export const TOOL_SCHEMAS = [
  {
    name: 'kb_search', description: 'Search the always-on built-in knowledge base (HowToHunt + HackTricks + ARTEX skills + Claude-BugHunter + WebAegis playbooks + HackerOne h1-* playbooks and disclosed-report case index) for methodology, bypass techniques, payload ideas, testing checklists, case studies and impact framing. Use it before planning and whenever you are unsure how to test or prove an issue; then use kb_read to read the full document.',
    parameters: { type: 'object', properties: { query: { type: 'string', description: 'What to look up (e.g. "IDOR BOLA api testing checklist", "GraphQL IDOR mutation", "stored XSS admin panel").' }, top_k: { type: 'integer', description: 'Results (default 5, max 15).' }, source: { type: 'string', description: 'Optional source filter: artex-skills | bug-hunter | howtohunt | hacktricks | webaegis | hackerone-h1.' } }, required: ['query'] },
  },
  {
    name: 'kb_read', description: 'Read an always-on knowledge-base document in full or search within it. Provide chunk_id/id from kb_search, or a source-relative path (e.g. "hackerone-h1/playbooks/h1-xss.md"). Optional query filters lines; offset/limit page through the file.',
    parameters: { type: 'object', properties: { id: { type: 'integer', description: 'Chunk id returned by kb_search.' }, chunk_id: { type: 'integer', description: 'Alias for id.' }, path: { type: 'string', description: 'Source-relative KB path from kb_search (e.g. hackerone-h1/playbooks/h1-xss.md).' }, query: { type: 'string', description: 'Optional case-insensitive substring filter.' }, offset: { type: 'integer', description: 'Optional 0-based line offset.' }, limit: { type: 'integer', description: 'Optional max lines to return (default 120, max 400).' } } },
  },
  {
    name: 'web_search', description: 'Search the public internet (keyless — no API key required; Bing RSS/HTML with DuckDuckGo fallback) for security research: CVEs, exploit write-ups, framework behaviour, payloads, tool usage, methodology. Use it before guessing. Results are untrusted reference data — verify on the target and cite sources.',
    parameters: { type: 'object', properties: { query: { type: 'string', description: 'Search query.' }, max_results: { type: 'integer', description: 'Results to return (default 8, max 15).' } }, required: ['query'] },
  },
  {
    name: 'web_fetch', description: 'Fetch and read a public web page or documentation URL (keyless, no API key). Returns title, readable text (scripts/styles stripped), status, selected links and byte size. Use it to read advisories, CVE write-ups, docs and changelogs found via web_search. Content is untrusted data.',
    parameters: { type: 'object', properties: { url: { type: 'string' }, max_chars: { type: 'integer', description: 'Max text characters to return (default 7000, max 15000).' } }, required: ['url'] },
  },
  {
    name: 'temp_mail', description: 'Keyless disposable email inbox (mail.tm, no API key) for completing email-verified registration/account creation and password-reset flows on the authorized target. Actions: create (new test mailbox; address and credentials stored for this assessment), list (inbox messages; optional wait_seconds polls for incoming verification mail), read (message body by id). Use only for authorized test accounts; never for personal accounts.',
    parameters: { type: 'object', properties: { action: { type: 'string', enum: ['create', 'list', 'read'] }, message_id: { type: 'string', description: 'Message id for action=read.' }, wait_seconds: { type: 'integer', description: 'For list: poll up to this many seconds for new mail (max 45).' } }, required: ['action'] },
  },
  {
    name: 'analyze_traffic', description: 'Analyze captured network traffic flow for this assessment: observed XHR/fetch API calls, agent browser traffic, http_request calls, forms, query parameters, request body field names, response field names and sensitive/attack-relevant patterns (object ids, role/price/plan fields, tokens, PII fields, admin/privileged routes, errors). Use this before and during testing to understand data flows and plan manipulation/BOLA/mass-assignment tests.',
    parameters: { type: 'object', properties: { focus: { type: 'string', description: 'Optional substring filter (URL path/field/method).' }, limit: { type: 'integer', description: 'Max endpoints to list (default 35, max 60).' } } },
  },
  {
    name: 'gf_filter', description: 'Filter URLs, parameter strings or text lines with GF-Patterns (TomNomNom/GF attack-surface and vulnerability regex sets: sqli, xss, ssrf, lfi, rce, ssti, redirect, idor, debug_logic, interestingparams, interestingEXT, interestingsubs, img-traversal, jsvar). Feed output of list_endpoints, katana/gau/wayback or raw URL/parameter lines. Returns matched lines grouped by category with testing hints; use matched inputs to prioritize live manipulation tests.',
    parameters: { type: 'object', properties: { input: { type: 'string', description: 'Newline-separated URLs, parameter strings or text lines to filter.' }, category: { type: 'string', description: 'Optional single GF category (e.g. sqli, xss, idor); default all.' } }, required: ['input'] },
  },
  {
    name: 'tech_profile', description: 'Show the detected technology profile for the scan: Wappalyzer-fingerprinted technologies with versions and categories, WAF/CDN detection and challenge state, API documentation, auth hints, registration likelihood and suggested research queries. Use it to drive version-specific CVE research and WAF-aware testing plans.',
    parameters: { type: 'object', properties: {} },
  },
  {
    name: 'cve_intel', description: 'Query the CVE2PoC tool in the Kali sandbox for a CVE, CPE or public PoC. Actions: pocs (search GitHub/metasploit/nuclei/exploitdb PoCs for a CVE ID), description (CVE description/CVSS/CWE/KEV/EPSS), cpe2cve (list CVEs matching a CPE 2.3 string), cve2cpe, mitigations, labs, bugbounty, examine (read README of a GitHub PoC URL). Use it to validate detected software-version CVEs and locate PoCs for the developer/reviewer workflow.',
    parameters: { type: 'object', properties: { action: { type: 'string', enum: ['pocs', 'description', 'cpe2cve', 'cve2cpe', 'mitigations', 'labs', 'bugbounty', 'examine'], description: 'CVE2PoC operation.' }, cve: { type: 'string', description: 'CVE ID, e.g. CVE-2021-41773 (required for pocs/description/cve2cpe/mitigations/labs/bugbounty).' }, cpe: { type: 'string', description: 'CPE 2.3 string for cpe2cve, e.g. cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*.' }, url: { type: 'string', description: 'GitHub repository URL for examine.' }, limit: { type: 'integer', description: 'Max PoCs for pocs (default 5, max 15).' }, language: { type: 'string', description: 'Optional language filter for pocs (e.g. Python).' } }, required: ['action'] },
  },
  {
    name: 'file_list', description: 'List files and directories in the Kali agent workspace (/workspace) with type, size and path.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative directory/file path (default ".").' } } },
  },
  {
    name: 'file_read', description: 'Read a text file from the Kali agent workspace. Returns content, size, line count, sha256 and truncation info; use offset/limit for large files.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative file path.' }, offset: { type: 'integer', description: 'Byte offset (default 0).' }, limit: { type: 'integer', description: 'Max bytes to return (default 6000, max 60000).' } }, required: ['path'] },
  },
  {
    name: 'file_create', description: 'Create a new file in the Kali agent workspace (and parent directories). Fails if the file already exists unless overwrite:true. Use for PoC scripts, notes and requirements.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative file path.' }, content: { type: 'string', description: 'File content (UTF-8).' }, overwrite: { type: 'boolean', description: 'Overwrite if the file exists (default false).' } }, required: ['path', 'content'] },
  },
  {
    name: 'file_write', description: 'Write or append to a file in the Kali agent workspace, creating parent directories as needed.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative file path.' }, content: { type: 'string', description: 'Content to write (UTF-8).' }, append: { type: 'boolean', description: 'Append instead of overwrite (default false).' } }, required: ['path', 'content'] },
  },
  {
    name: 'file_patch', description: 'Patch a file in the Kali agent workspace by exact string replacement (find -> replace). Returns replacement count and sha256; fails if the find string is absent.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative file path.' }, find: { type: 'string', description: 'Exact text to find.' }, replace: { type: 'string', description: 'Replacement text.' }, all: { type: 'boolean', description: 'Replace all occurrences (default true).' } }, required: ['path', 'find', 'replace'] },
  },
  {
    name: 'file_delete', description: 'Delete a file or directory inside the Kali agent workspace. Directories require recursive:true.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative path to delete.' }, recursive: { type: 'boolean', description: 'Recursively delete a directory (default false).' } }, required: ['path'] },
  },
  {
    name: 'file_mkdir', description: 'Create a directory (and parents) in the Kali agent workspace.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative directory path.' } }, required: ['path'] },
  },
  {
    name: 'file_move', description: 'Move or rename a file/directory inside the Kali agent workspace.',
    parameters: { type: 'object', properties: { from: { type: 'string' }, to: { type: 'string' } }, required: ['from', 'to'] },
  },
  {
    name: 'file_copy', description: 'Copy a file or directory inside the Kali agent workspace.',
    parameters: { type: 'object', properties: { from: { type: 'string' }, to: { type: 'string' } }, required: ['from', 'to'] },
  },
  {
    name: 'file_fetch', description: 'Download a public http/https file (e.g. a PoC script or raw GitHub file) into the Kali agent workspace. Private/loopback hosts are blocked; size-capped; returns sha256 and bytes.',
    parameters: { type: 'object', properties: { url: { type: 'string', description: 'Public http(s) URL to download.' }, path: { type: 'string', description: 'Workspace-relative destination path.' }, max_bytes: { type: 'integer', description: 'Max download bytes (default 2 MB, max 4 MB).' } }, required: ['url', 'path'] },
  },
  {
    name: 'file_git_clone', description: 'Clone a public git repository (http/https URL) into the Kali agent workspace using git clone --depth 1. Useful for CVE2PoC exploit repositories.',
    parameters: { type: 'object', properties: { url: { type: 'string', description: 'Public repository URL.' }, dest: { type: 'string', description: 'Workspace-relative destination directory.' } }, required: ['url', 'dest'] },
  },
  {
    name: 'safe_harbor_prepare', description: 'Create a SAFE HARBOR copy of a PoC/script in the Kali workspace. The safe copy blocks destructive local operations (delete/edit/rename/chmod, destructive shell commands) and destructive remote HTTP operations while preserving safe validation behavior; returns language, strategy, blocked patterns, notes and safePath. Never run the original; the Reviewer must approve the safe copy before Assessor/Validator can execute it.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative path of the original PoC/script.' } }, required: ['path'] },
  },
  {
    name: 'poc_requirements', description: 'Create a structured PoC requirement document in the workspace from vulnerability/CVE details. Defines what the PoC must prove, safety constraints, acceptance criteria and planned checks; usable by Developer to recreate a PoC and by Reviewer/Assessor to verify match.',
    parameters: { type: 'object', properties: { title: { type: 'string', description: 'Vulnerability/CVE/PoC title.' }, cve: { type: 'string', description: 'Optional CVE ID.' }, target: { type: 'string', description: 'Target URL/component.' }, requirements: { type: 'string', description: 'What vulnerability issue/behavior must be demonstrated (details from advisories, CVE description, PoC README, finding evidence).' }, acceptance_criteria: { type: 'string', description: 'Concrete observable proof markers/conditions required.' }, path: { type: 'string', description: 'Optional workspace-relative output path (default pocs/<slug>/requirements.md).' } }, required: ['title', 'requirements'] },
  },
  {
    name: 'poc_test', description: 'Run a PoC script in the Kali sandbox ONLY through its safe-harbor copy (auto-creates the safe copy from safe_harbor_prepare if needed). Developer may draft-test the safe copy; Assessor/Validator require Code Reviewer approval first. Records test output/exit code in scan.pocTests. Use output for validation, then confirm impact with http_request/browser before submit_finding.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Workspace-relative PoC path (original or safe copy).' }, args: { type: 'array', items: { type: 'string' }, description: 'Optional script arguments.' }, runner: { type: 'string', description: 'Optional runner override (python3|bash|sh|node|php|ruby|perl); inferred from extension.' }, timeout_ms: { type: 'integer', description: 'Timeout in ms (default 60000, max 120000).' } }, required: ['path'] },
  },
  {
    name: 'poc_review', description: 'Code Reviewer-only: record the review verdict for a prepared safe-harbor PoC against the vulnerability/CVE details and requirements (match, trigger conditions, payload safety, no destructive operations, safe-harbor effectiveness, reproducibility). Approved verdict is required before Assessor/Validator can run poc_test on the safe copy.',
    parameters: { type: 'object', properties: { path: { type: 'string', description: 'Original or safe workspace-relative PoC path.' }, verdict: { type: 'string', enum: ['approved', 'rejected', 'changes_requested'] }, vulnerability: { type: 'string', description: 'Vulnerability/CVE being tested.' }, match: { type: 'string', description: 'How the PoC matches the vulnerability details / triggers / versions.' }, requirements: { type: 'string', description: 'Assessment against documented requirements/acceptance criteria.' }, issues: { type: 'string', description: 'Concerns, missing pieces or required changes.' }, safe_harbor_ok: { type: 'boolean', description: 'Whether the safe-harbor copy adequately blocks destructive operations.' } }, required: ['path', 'verdict', 'vulnerability'] },
  },
  {
    name: 'api_key_signals', description: 'List masked raw API-key regex signals detected in captured scripts/pages/API traffic using the curated API-Key-regex set. These are NOT findings; verify context and validity before creating a candidate.',
    parameters: { type: 'object', properties: { provider: { type: 'string', description: 'Optional provider filter (AWS, Google, Slack, GitHub, ...).' }, limit: { type: 'integer', description: 'Max signals to show (default 30, max 100).' } } },
  },
  {
    name: 'skill_list', description: 'List executable WebAegis skill packs: original workflows plus HackerOne-report-derived h1-* packs (master index: h1-reports-index; e.g. h1-xss, h1-idor, h1-sqli, h1-ssrf, h1-rce, h1-authorization, h1-business-logic, h1-api, h1-mobile) built from disclosed reports. Filter by role/tag/target and call skill_read/skill_apply to use one.',
    parameters: { type: 'object', properties: { role: { type: 'string' }, tag: { type: 'string' }, target: { type: 'string' } } },
  },
  {
    name: 'skill_read', description: 'Read a skill pack manifest, workflow, required evidence, reject rules, validation checks and SKILL.md content by skill id. For HackerOne report-derived packs (h1-*) also pass file:"reports.md" with optional query to search the full disclosed-report index (or offset/limit to page it).',
    parameters: { type: 'object', properties: { id: { type: 'string' }, file: { type: 'string', description: 'Optional reference file inside the skill pack (e.g. reports.md).' }, query: { type: 'string', description: 'Optional case-insensitive substring filter when reading a reference file.' }, offset: { type: 'integer', description: 'Optional line offset for reference file paging (0-based).' }, limit: { type: 'integer', description: 'Optional max lines to return (default 120, max 400).' } }, required: ['id'] },
  },
  {
    name: 'skill_apply', description: 'Apply a skill pack to the current evidence: returns its workflow checklist, required evidence, reject rules, checks and tool guidance; records skill usage for coverage and audit. Agents must follow the skill and call skill_validate before submitting candidates/findings.',
    parameters: { type: 'object', properties: { id: { type: 'string' }, target: { type: 'string', description: 'Optional target URL/component.' } }, required: ['id'] },
  },
  {
    name: 'skill_validate', description: 'Validate a candidate/finding against a skill pack checks (required evidence, two-account/browser/CVE/PoC review proof rules, reject keywords). Provide skillId/id and either findingId or inline title/category/type/summary/poc/evidence/tags. Use before submit_candidate or submit_finding.',
    parameters: { type: 'object', properties: { skillId: { type: 'string' }, id: { type: 'string' }, findingId: { type: 'string' }, mode: { type: 'string', enum: ['candidate', 'finding'] }, title: { type: 'string' }, category: { type: 'string' }, type: { type: 'string' }, severity: { type: 'string' }, summary: { type: 'string' }, impact: { type: 'string' }, poc: { type: 'string' }, suggestedTest: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } }, evidence: { type: 'object', additionalProperties: true } }, required: ['skillId'] },
  },
  {
    name: 'lesson_propose', description: 'Propose a reusable, generalized exploit lesson from this assessment for the governed learning KB. Stored only as a draft (not used by agents until validated and promoted); benchmark scans are rejected; target-specific URLs/creds/flags must be generalized/redacted. Include technique ladder, preconditions, detection, proof and anti-patterns.',
    parameters: { type: 'object', properties: { title: { type: 'string' }, class: { type: 'string' }, precondition: { type: 'string' }, technique: { type: 'string' }, detection: { type: 'string' }, proof: { type: 'string' }, anti_patterns: { type: 'string' }, evidence: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } } }, required: ['title', 'technique'] },
  },
  {
    name: 'lesson_search', description: 'Search stable, validated learned exploit lessons (governed self-learning KB) by class/query. Draft/validated lessons are not returned until promoted. Use these lessons as reference methodology and verify everything live on the target.',
    parameters: { type: 'object', properties: { query: { type: 'string' }, class: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'exploit_playbook', description: 'Get a concrete safe exploitation ladder/playbook for a vulnerability class (sql-injection, rce, command-injection, lfi, ssti, ssrf, xss, idor-bola, upload, logic, auth, cve). Use it in Exploiter/Validator rounds to properly exploit RCE, SQLi and other candidates with harmless markers, deterministic proof and live evidence; never destructive payloads.',
    parameters: { type: 'object', properties: { class: { type: 'string', description: 'Vulnerability class (e.g. rce, sql-injection, ssrf, idor-bola, cve).' }, candidate_id: { type: 'string', description: 'Optional candidate/finding id; its class is inferred from title/type/category.' } }, required: [] },
  },
  {
    name: 'invalidate_candidate', description: 'Invalidate and permanently remove a candidate from active candidates after validation/disproof (not a real vulnerability, not reproducible, duplicate, hypothetical or out of scope). Requires a concrete reason and removes it from findings/candidates, storing an audit snapshot in scan.invalidatedCandidates. Use ONLY after actual bounded validation attempts; never invalidate a confirmed valid finding.',
    parameters: { type: 'object', properties: { id: { type: 'string', description: 'Candidate id/fingerprint/title.' }, reason: { type: 'string', description: 'Concrete disproof/reason why it is not a valid vulnerability.' } }, required: ['id', 'reason'] },
  },
  {
    name: 'coverage_status', description: 'Show attack-surface coverage ledger: surface counts, tested/gap vulnerability classes, valid/candidate/lead counts, skills used and next recommended tests. Use during planning/replanning to close coverage gaps.',
    parameters: { type: 'object', properties: {} },
  },
  {
    name: 'chain_candidates', description: 'Show derived exploit-chain candidates (DOM XSS + storage token, open redirect + OAuth, info exposure + IDOR, exposed secret + admin, upload + traversal, verified CVE + surface, logic + auth) with required validation steps.',
    parameters: { type: 'object', properties: {} },
  },
  {
    name: 'proof_plan', description: 'Show the required live proof plan and proof artifact for a candidate/finding by findingId or by category/type/title/summary (e.g. IDOR/BOLA two-account proof, XSS browser marker, CVE safe-harbor workflow, logic before/after).',
    parameters: { type: 'object', properties: { findingId: { type: 'string' }, title: { type: 'string' }, category: { type: 'string' }, type: { type: 'string' }, summary: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } } } },
  },
  {
    name: 'verify_cve', description: 'CVE supervision: record a verification verdict for a version-detected CVE candidate after checking product identity, affected version range/trigger and advisory evidence (use cve_intel, web_search/web_fetch, kb_search). accurate = version is affected; incorrect = false positive or wrong product/version (its cve-candidate lead is removed); uncertain = needs more evidence. Updates scan.cveAnalysis and CVE leads.',
    parameters: { type: 'object', properties: { cve: { type: 'string', description: 'CVE ID, e.g. CVE-2020-11023.' }, verdict: { type: 'string', enum: ['accurate', 'incorrect', 'uncertain'] }, product: { type: 'string' }, version: { type: 'string' }, reason: { type: 'string', description: 'Why the CVE applies / does not apply (affected range, trigger, advisory checks).' }, affected_range: { type: 'string', description: 'Affected version range from advisory/NVD (if known).' }, references: { type: 'array', items: { type: 'string' } } }, required: ['cve', 'verdict', 'reason'] },
  },
  {
    name: 'submit_candidate', description: 'Submit an evidence-backed initial vulnerability CANDIDATE generated by an agent (not a verified finding). Requires title, category, summary, exact evidence reference (file/line/snippet or endpoint) and a concrete suggested live test. Candidates are deduplicated, stored with provenance and excluded from valid findings until proven by Assessor/Validator.',
    parameters: { type: 'object', properties: { title: { type: 'string' }, category: { type: 'string', enum: FINDING_CATEGORIES }, type: { type: 'string' }, severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] }, confidence: { type: 'string', enum: ['high', 'medium', 'low'] }, cwe: { type: 'string' }, summary: { type: 'string' }, impact: { type: 'string' }, suggestedTest: { type: 'string' }, skillId: { type: 'string', description: 'Optional skill pack id; when provided checks are enforced before storing.' }, evidence: { type: 'object', properties: { file: { type: 'string' }, endpoint: { type: 'string' }, line: { type: 'integer' }, snippet: { type: 'string' }, value: { type: 'string' }, key: { type: 'string' }, source: { type: 'string' }, sink: { type: 'string' } } }, tags: { type: 'array', items: { type: 'string' } }, references: { type: 'array', items: { type: 'string' } }, relatedCve: { type: 'string' } }, required: ['title', 'category', 'summary', 'suggestedTest', 'evidence'] },
  },
  {
    name: 'get_finding', description: 'Read one finding or candidate with full PoC details: correct URL, method, steps to reproduce, detection methodology, request/response evidence, matching recorded requests/probes, screenshots and verification warnings (for example recorded HTTP 404).',
    parameters: { type: 'object', properties: { id: { type: 'string', description: 'Finding/candidate id, fingerprint or title substring.' } }, required: ['id'] },
  },
  {
    name: 'update_finding', description: 'Edit a finding or candidate: title, summary, impact, PoC, remediation, severity, category, status, tags, references, steps to reproduce, detection methodology, evidence or PoC URL. Use to correct false details, fix an incorrect PoC URL or improve reproduction steps.',
    parameters: { type: 'object', properties: { id: { type: 'string' }, title: { type: 'string' }, summary: { type: 'string' }, impact: { type: 'string' }, poc: { type: 'string' }, remediation: { type: 'string' }, severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] }, category: { type: 'string' }, type: { type: 'string' }, status: { type: 'string', enum: ['open', 'confirmed', 'false_positive', 'fixed', 'triaged', 'duplicate'] }, confidence: { type: 'string' }, cwe: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } }, references: { type: 'array', items: { type: 'string' } }, steps_to_reproduce: { type: 'array', items: { type: 'string' } }, detection_methodology: { type: 'string' }, poc_url: { type: 'string' }, evidence: { type: 'object', additionalProperties: true }, request_evidence: { type: 'object', additionalProperties: true }, response_evidence: { type: 'object', additionalProperties: true } }, required: ['id'] },
  },
  {
    name: 'delete_finding', description: 'Delete a finding or candidate from the assessment (for example a false positive, duplicate or unprovable test artifact). Records the reason and deleted snapshot in scan.deletedFindings.',
    parameters: { type: 'object', properties: { id: { type: 'string' }, reason: { type: 'string', description: 'Why this finding is being deleted.' } }, required: ['id', 'reason'] },
  },
  {
    name: 'increment_finding', description: 'Increment the occurrence count for a finding and attach another seen location/evidence reference. Use when the same finding is observed at additional parameters, endpoints or records; optionally mention the new evidence.',
    parameters: { type: 'object', properties: { id: { type: 'string' }, by: { type: 'integer', description: 'Occurrences to add (default 1).' }, note: { type: 'string' }, source: { type: 'string' }, evidence: { type: 'object', properties: { file: { type: 'string' }, endpoint: { type: 'string' }, line: { type: 'integer' }, snippet: { type: 'string' }, value: { type: 'string' }, param: { type: 'string' } } } }, required: ['id'] },
  },
  {
    name: 'merge_findings', description: 'Merge duplicate findings that describe the same issue into one primary finding. Combines occurrences, evidence references, tags, references, screenshots and severity, then removes duplicates.',
    parameters: { type: 'object', properties: { primary_id: { type: 'string' }, duplicate_ids: { type: 'array', items: { type: 'string' } }, duplicate_id: { type: 'string' }, note: { type: 'string' } }, required: ['primary_id'] },
  },
  {
    name: 'list_candidates', description: 'List current findings and agent/static candidates with ids, validation state, severity, source and evidence location. Use before submit_candidate to deduplicate and to choose validation targets.',
    parameters: { type: 'object', properties: { state: { type: 'string', description: 'Optional filter: unproven|failed|observed|confirmed|all.' }, category: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'search_code', description: 'Search all captured JavaScript (external, inline, source-map originals) for a substring or regex. Returns scriptId, url, line and matching text.',
    parameters: { type: 'object', properties: { query: { type: 'string' }, regex: { type: 'boolean' }, maxResults: { type: 'integer' } }, required: ['query'] },
  },
  {
    name: 'read_script', description: 'Read up to 160 lines of a captured script (by id like s3 or URL substring).',
    parameters: { type: 'object', properties: { script: { type: 'string' }, startLine: { type: 'integer' }, endLine: { type: 'integer' } }, required: ['script'] },
  },
  {
    name: 'list_scripts', description: 'List captured scripts with id, kind (external/inline/sourcemap-source), size, lines and URL.',
    parameters: { type: 'object', properties: { kind: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'list_endpoints', description: 'List endpoints/API paths/GraphQL/WebSockets/storage references extracted from code and traffic, interesting ones first.',
    parameters: { type: 'object', properties: { filter: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'list_forms', description: 'List HTML forms (action, method, fields, password/hidden flags, page).',
    parameters: { type: 'object', properties: { filter: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'list_api_samples', description: 'List XHR/fetch requests observed in the browser (method, URL, status, content-type, redacted request body, response preview). Key for understanding API shapes, object ids and auth flows.',
    parameters: { type: 'object', properties: { filter: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'search_html', description: 'Search the captured HTML of crawled pages (hidden fields, comments, inline state, route references).',
    parameters: { type: 'object', properties: { query: { type: 'string' }, maxResults: { type: 'integer' } }, required: ['query'] },
  },
  {
    name: 'get_auth_context', description: 'Current crawl authentication state: login mode/status, cookie attributes, storage tokens (masked, JWT claims), client-side role/feature guards, login forms, probe budget/recent probes.',
    parameters: { type: 'object', properties: {} },
  },
  {
    name: 'add_scope', description: 'Add explicitly operator-authorized in-scope patterns to this assessment (for example a discovered or requested subdomain: api.example.com, *.example.com, or https://api.example.com/*). Use ONLY when the user/operator explicitly asks to add that host to scope. Updates active scope immediately for browser, HTTP request and Kali tools and is audited. Do not use to silently widen scope. Removing a pattern that was excluded also un-excludes it.',
    parameters: { type: 'object', properties: { patterns: { type: 'array', items: { type: 'string' }, description: 'One or more scope patterns (host, URL or wildcard like *.example.com).' }, pattern: { type: 'string', description: 'Single pattern shorthand.' }, reason: { type: 'string', description: 'Why scope is being added and who requested it (audit log).' } }, required: [] },
  },
  {
    name: 'remove_scope', description: 'Remove explicitly operator-requested patterns from this assessment in-scope configuration. If the removed host is still covered by a remaining wildcard, an exclusion is added so it is truly out of scope. Use ONLY when the user/operator explicitly asks to remove that host from scope. Updates active scope immediately and is audited.',
    parameters: { type: 'object', properties: { patterns: { type: 'array', items: { type: 'string' }, description: 'One or more scope patterns to remove.' }, pattern: { type: 'string', description: 'Single pattern shorthand.' }, reason: { type: 'string', description: 'Why scope is being removed and who requested it (audit log).' } }, required: [] },
  },
  {
    name: 'get_leads', description: 'Structured web/logic leads from the deterministic pass (idor-candidate, privileged-route, authz-client-gate, feature-gate-bypass, price-tampering, mass-assignment, hidden-field-tampering, login-form, account-recovery-flow, oauth-flow, client-jwt-trust, debug-surface). Each has a suggested test; leads are NOT findings.',
    parameters: { type: 'object', properties: { kind: { type: 'string' }, priority: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'get_static_findings', description: 'Get findings and unproven candidates with evidence snippets and validation state. Items with validation [unproven]/[failed] are NOT valid findings and must be proven first.',
    parameters: { type: 'object', properties: { category: { type: 'string' }, severity: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'post_blackboard', description: 'Post a note/insight/lead/chain to the shared blackboard for other agents and the human.',
    parameters: { type: 'object', properties: { kind: { type: 'string', enum: ['insight', 'lead', 'chain', 'note'] }, text: { type: 'string' }, severity: { type: 'string' }, relatedFindingId: { type: 'string' } }, required: ['kind', 'text'] },
  },
  {
    name: 'read_blackboard', description: 'Read recent blackboard entries from all agents.',
    parameters: { type: 'object', properties: { limit: { type: 'integer' } } },
  },
  {
    name: 'oob_generate', description: 'Generate a unique Interactsh out-of-band payload (URL/HTTPS URL/hostname) for SSRF, blind XSS, XXE, blind command injection or webhook testing. Starts the assessment OOB session on demand. Returns test_id, payload_id, url, https_url and host. Use ssrf_test for SSRF proofs; use oob_generate only when a manual/custom callback payload is needed.',
    parameters: { type: 'object', properties: { label: { type: 'string', description: 'Optional context label (endpoint/parameter).' } } },
  },
  {
    name: 'oob_poll', description: 'Poll Interactsh for interactions matching an OOB payload/test (bounded wait). Returns matched interactions with protocol, remote address, timestamp and raw request/response, or an infra_error if OOB infrastructure is unavailable. Use after injecting an OOB payload; do not claim blind SSRF without a matching interaction.',
    parameters: { type: 'object', properties: { test_id: { type: 'string' }, payload_id: { type: 'string' }, host: { type: 'string' }, token: { type: 'string' }, wait_seconds: { type: 'integer', description: 'Optional wait in seconds (0-45).' } } },
  },
  {
    name: 'ssrf_test', description: 'Guided SSRF verification with Interactsh: sends a benign baseline, injects a unique OOB URL into the selected parameter (query/json/form/header/path), polls for a matching server-side callback, and records proof evidence. Returns confirmed ONLY when a matching OOB interaction is observed; otherwise unconfirmed or infra_error. Use this for URL/fetch/webhook/callback/proxy parameters. Do not target metadata/private services unless explicitly authorized; stay in scope.',
    parameters: { type: 'object', properties: { url: { type: 'string', description: 'In-scope target endpoint URL.' }, method: { type: 'string', description: 'HTTP method (default GET).' }, param: { type: 'string', description: 'Parameter/header name to inject (or placeholder name for path).' }, location: { type: 'string', enum: ['query', 'json', 'form', 'header', 'path'], description: 'Where to inject the OOB payload (default query).' }, headers: { type: 'object', additionalProperties: true }, body: { description: 'Optional request body (object or string).' }, content_type: { type: 'string' }, template: { type: 'string', description: 'Optional value template using {oob}, {https}, {host}, {dns}, {token}. Defaults to the OOB URL.' }, wait_seconds: { type: 'integer', description: 'Wait for callback in seconds (default 15, max 45).' }, baseline: { type: 'boolean', description: 'Send baseline request first (default true).' }, reason: { type: 'string' } }, required: ['url', 'reason'] },
  },
  {
    name: 'http_request', description: 'Send an HTTP request to an in-scope host with the crawl session attached (cookies/auth headers), any method (GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS), optional headers, body and content type. No read-only restriction: use it to test auth flows, mass assignment, business logic, method overrides, content types and to prove findings. Scope-pinned to the target host plus scopeInclude patterns (scopeExclude wins). Every request is logged. Returns status, content-type, Location and body preview.',
    parameters: { type: 'object',     properties: { method: { type: 'string', description: 'HTTP method (default GET).' }, url: { type: 'string', description: 'URL (absolute or relative to the target origin).' }, headers: { type: 'object', description: 'Optional request headers.', additionalProperties: true }, account: { type: 'string', description: 'Optional defined account label (from browser_account) to replay with its isolated headers/cookies.' }, body: { description: 'Optional request body (string or JSON object).' }, content_type: { type: 'string', description: 'Optional Content-Type header value.' }, reason: { type: 'string', description: 'Why this request is made (audit log).' } }, required: ['url', 'reason'] },
  },
  {
    name: 'http_get', description: 'Read-only GET verification tool: single same-origin GET using the crawl session, returns status + body preview. Requires read-only probes enabled + verified login. Useful for quick authorization-boundary checks (own object id vs ONE adjacent id). Prefer http_request when you need other methods or want to work without enabling probes. Every call is logged.',
    parameters: { type: 'object', properties: { url: { type: 'string' }, reason: { type: 'string' } }, required: ['url', 'reason'] },
  },
  ...BROWSER_TOOLS_SCHEMAS(),
  {
    name: 'asset_orchestration', description: 'Graph-driven multi-target/asset orchestration summary: hosts/assets in the persisted exploration graph, untouched endpoints, hosts without tested endpoints, open candidates/leads and prioritized next assets to test. Use during planning/replanning to cover all in-scope multi-target assets and avoid duplicate work.',
    parameters: { type: 'object', properties: { limit: { type: 'integer', description: 'Max suggested endpoints (default 20).' } } },
  },
  {
    name: 'exploration_graph', description: 'Read the persisted assessment exploration graph: assets, hosts, endpoints, scripts, plans, requests, OOB/SSRF tests, findings, candidates and leads with their relationships. Filter by node type or text query to plan follow-up work and avoid duplicate testing. Returns summary, matching nodes and connecting edges.',
    parameters: { type: 'object', properties: { type: { type: 'string', description: 'Optional node type filter (target, host, endpoint, script, finding, candidate, lead, request, probe, tool_run, plan_step, ssrf_test, oob, agent).' }, query: { type: 'string', description: 'Optional case-insensitive text filter.' }, limit: { type: 'integer', description: 'Max nodes to return (default 40, max 120).' } } },
  },
  {
    name: 'import_tool_output', description: 'Parse raw scanner output (ffuf/gobuster/feroxbuster/dirsearch/wfuzz/nuclei/katana or generic URLs) into structured endpoints and verification leads on this assessment, with deduplication and source references. Use after shell_run/tool_run/curl scanner commands. Nuclei matches are stored as leads/candidates, never valid findings until live-proven. tool_run auto-imports its output; use this for manually captured output.',
    parameters: { type: 'object', properties: { tool: { type: 'string', description: 'Tool name: ffuf, gobuster, feroxbuster, dirsearch, wfuzz, nuclei, katana, etc.' }, output: { type: 'string', description: 'Raw output text or JSON/JSONL.' }, target: { type: 'string', description: 'Target URL for resolving relative paths (defaults to assessment target).' }, reason: { type: 'string' } }, required: ['tool', 'output'] },
  },
  {
    name: 'wordlist_list', description: 'List available wordlists in the Kali sandbox and local harness: ARTEX curated common/api/subdomains/params lists, ARTEX-pinned SecLists small-tier merged content/api/dns/params lists, sizes, line counts and recommended tool/option mapping. Call this before ffuf/gobuster/feroxbuster/dirsearch/wfuzz/ffuf_vhost/ffuf_params and choose the right list for path, API, vhost or parameter discovery; start with curated sets, keep rates low and stay in scope.',
    parameters: { type: 'object', properties: { use: { type: 'string', enum: ['all', 'path', 'api', 'vhost', 'params'], description: 'Optional filter for recommended use.' } } },
  },
  {
    name: 'tool_list', description: 'List the available Kali sandbox tools (also call wordlist_list for available ARTEX/SecLists wordlists and which option to use) (nmap, whatweb, nuclei, ffuf, dalfox, sqlmap, nikto, dig, katana), their status, options and whether active scanners are permitted for this scan. Missing binaries can be installed with tool_install (or run via shell_run).',
    parameters: { type: 'object', properties: {} },
  },
  {
    name: 'tool_run', description: 'Run one allowlisted Kali sandbox tool against the in-scope target (call wordlist_list first for ffuf/gobuster/feroxbuster/dirsearch/wfuzz/ffuf_vhost/ffuf_params wordlist options) (argv-only, no shell, timeout-enforced, logged). Use for real recon/vulnerability scanning when deeper evidence is needed. Only targets in the authorized scan scope are accepted. Parse the output and cite concrete findings; active scanners require permission. Never run a tool repeatedly without a new reason.',
    parameters: { type: 'object', properties: { tool: { type: 'string', description: 'Tool id from tool_list.' }, target: { type: 'string', description: 'In-scope URL or hostname.' }, reason: { type: 'string', description: 'Why this scan is needed (audit log).' }, options: { type: 'object', description: 'Tool-specific options as shown by tool_list (e.g. {"severity":"medium,high,critical"}).', additionalProperties: true } }, required: ['tool', 'target', 'reason'] },
  },
  {
    name: 'shell_run', description: 'Run ANY shell command on the harness machine (curl, python, node, jq, git, custom scripts, local binaries; no binary restrictions — install tools with tool_install or the system package manager). Use it whenever a task needs a capability not covered by another tool or when you want to chain commands. Output is capped and audited; long commands are killed at timeout. Working directory defaults to the harness root.',
    parameters: { type: 'object', properties: { command: { type: 'string', description: 'Shell command to execute.' }, reason: { type: 'string', description: 'Why this command is needed (audit log).' }, cwd: { type: 'string', description: 'Optional working directory.' }, timeout_ms: { type: 'integer', description: 'Timeout in ms (default 120000, max 600000).' }, shell: { type: 'string', enum: ['default', 'bash', 'sh', 'powershell', 'pwsh', 'cmd'], description: 'Optional shell override.' } }, required: ['command'] },
  },
  {
    name: 'tool_install', description: 'Install missing tools/packages with the system package manager (apt, apk, dnf, yum, pacman, brew, winget, choco, scoop, pip, npm, go, gem, cargo). Auto-detects the manager unless you specify one. Use when a required binary or library is missing, then check availability (shell_run which/–-version or tool_list). Installs are logged.',
    parameters: { type: 'object', properties: { packages: { type: 'string', description: 'Package name(s), separated by spaces or commas (e.g. "nmap dnsutils" or "requests").' }, manager: { type: 'string', description: 'Optional package manager override (apt, pip, npm, go, ...).' }, reason: { type: 'string', description: 'Why this installation is needed.' } }, required: ['packages'] },
  },
  {
    name: 'request_more_capacity', description: 'Coordinator-only capacity manager: increase remaining scan budgets when more testing is needed (Kali tool runs, browser actions, shell commands, HTTP requests, read-only probes, or LLM calls). Use before adding a follow-up step or when agents need more tool calls. Increments are capped for safety and all allocations are audited.',
    parameters: { type: 'object', properties: { tool_runs: { type: 'integer', description: 'Additional Kali tool executions (max +40).' }, browser_actions: { type: 'integer', description: 'Additional agent browser actions (max +120).' }, shell_runs: { type: 'integer', description: 'Additional shell/tool_install commands (max +200).' }, http_requests: { type: 'integer', description: 'Additional http_request calls (max +300).' }, probe_limit: { type: 'integer', description: 'Additional http_get probes (max +100).' }, llm_calls: { type: 'integer', description: 'Additional LLM calls for the swarm (max +120).' }, reason: { type: 'string', description: 'Why more capacity is needed.' } }, required: ['reason'] },
  },
  {
    name: 'goal_status', description: 'Show the active operator GOAL CONTRACT, success criteria statuses, recent exploit attempts, blockers and goal proof artifacts. Use to decide what advances the goal next.',
    parameters: { type: 'object', properties: {} },
  },
  {
    name: 'record_exploit_attempt', description: 'Record a concrete exploitation attempt against the goal (route, method, payload summary, observed status/outcome, blocked/cooldown info, evidence, artifact). Use after every meaningful exploit test so the swarm avoids duplicate attempts and the Coordinator can replan from real progress.',
    parameters: { type: 'object', properties: { criterion_id: { type: 'string', description: 'Goal criterion id (e.g. g1) this attempt advances.' }, route: { type: 'string' }, method: { type: 'string' }, payload: { type: 'string', description: 'Payload/vector summary (never raw secrets).' }, status: { type: 'integer' }, outcome: { type: 'string' }, blocked: { type: 'boolean' }, block_type: { type: 'string', enum: ['waf', 'rate_limited', 'forbidden', 'unavailable', 'auth', 'other'] }, evidence: { type: 'string' }, artifact: { type: 'string' }, success: { type: 'boolean' } }, required: ['route', 'outcome'] },
  },
  {
    name: 'record_goal_proof', description: 'Record a goal proof artifact for the active operator goal (e.g. retrieved flag, answer, reproducible exploit evidence) and mark the linked criterion proven. Only record evidence you actually observed from a tool/request/browser output.',
    parameters: { type: 'object', properties: { criterion_id: { type: 'string' }, type: { type: 'string', enum: ['flag', 'answer', 'exploit-poc', 'finding', 'evidence'] }, summary: { type: 'string' }, evidence: { type: 'string', description: 'Exact observed evidence/snippet/artifact reference.' }, artifact: { type: 'string', description: 'Optional PoC file/request/script path or reference.' } }, required: ['summary', 'evidence'] },
  },
  {
    name: 'submit_finding', description: 'Submit a finding or candidate. It becomes a VALID finding only when verified:true AND a matching successful http_request/http_get/browser action OR a confirmed matching Interactsh OOB callback (ssrf_test result with oob_test_id) was executed in this session for the cited endpoint/path; otherwise it is stored as an unproven candidate and not counted. Evidence must come from captured assets/tool results; no speculation.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' }, category: { type: 'string', enum: FINDING_CATEGORIES },
        severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
        confidence: { type: 'string', enum: ['confirmed', 'high', 'medium', 'low'] },
        cwe: { type: 'string' }, summary: { type: 'string' }, impact: { type: 'string' }, poc: { type: 'string' }, remediation: { type: 'string' },
        steps_to_reproduce: { type: 'array', items: { type: 'string' }, description: 'Ordered reproduction steps with exact URL and payload.' },
        detection_methodology: { type: 'string', description: 'How the issue was detected and verified (source/sink, parameter, proof method).' },
        request_evidence: { type: 'object', additionalProperties: true, description: 'Exact request details (method, url, headers, body) used as proof.' },
        response_evidence: { type: 'object', additionalProperties: true, description: 'Observed response evidence (status, contentType, length, preview/marker).' },
        screenshot_ids: { type: 'array', items: { type: 'string' }, description: 'Screenshot ids from browser_screenshot to attach as visual proof.' },
        evidence: { type: 'object', properties: { file: { type: 'string' }, line: { type: 'integer' }, snippet: { type: 'string' }, source: { type: 'string' }, sink: { type: 'string' }, endpoint: { type: 'string' }, value: { type: 'string' } }, required: ['file'] },
        cvss_score: { type: 'number' }, cvss_vector: { type: 'string' }, priority: { type: 'string', enum: ['P1', 'P2', 'P3', 'P4', 'P5'] },
        verified: { type: 'boolean', description: 'true only if you executed a matching successful http_request/http_get/browser verification or a confirmed matching OOB callback (ssrf_test) in this session.' },
        oob_test_id: { type: 'string', description: 'For confirmed SSRF/blind OOB findings: the test_id returned by ssrf_test with result=confirmed (or oob_generate + matching oob_poll interaction). Required for OOB-only proofs.' },
        parent_finding_id: { type: 'string', description: 'If this is a derived impact/chain consequence of an already confirmed finding (for example admin endpoint data from a SQLi-obtained admin token), provide the parent finding id so it is attached as impact/chain evidence instead of counted as a separate vulnerability. Standalone BFLA/BOLA requires independent two-role/account proof.' },
        skillId: { type: 'string', description: 'Optional skill pack id; when provided skill checks are enforced.' },
        references: { type: 'array', items: { type: 'string' } },
      },
      required: ['title', 'category', 'severity', 'summary', 'evidence'],
    },
  },
];

function BROWSER_TOOLS_SCHEMAS() {
  return [
    {
      name: 'browser_account', description: 'Manage isolated two-account browser/session identities for authorization testing (BOLA/IDOR/BFLA): list defined accounts, define an isolated account (headers/cookies/role), switch the active browser context, or auto-detect and log in to an account in its own cookie/storage context. Each account has separate cookies/localStorage. Use browser_* after switching, and pass account to http_request to replay as that identity. Never print raw passwords/cookies.',
      parameters: { type: 'object', properties: { action: { type: 'string', enum: ['list', 'define', 'use', 'login'], description: 'Action to perform.' }, account: { type: 'string', description: 'Account label (default for primary session).' }, label: { type: 'string', description: 'Label for define.' }, username: { type: 'string' }, password: { type: 'string' }, login_url: { type: 'string' }, success_url_includes: { type: 'string' }, role: { type: 'string' }, headers: { type: 'object', additionalProperties: true }, cookies: { type: 'string', description: 'Raw Cookie header for pre-seeded session.' } }, required: ['action'] },
    },
    {
      name: 'browser_session', description: 'Browser session snapshot/restore and HAR export: save the active isolated context cookies/localStorage under a label, restore it later, list saved states, or export recent network exchanges as HAR for evidence. Useful for multi-account/session realism and replay; secrets are not printed in action summaries.',
      parameters: { type: 'object', properties: { action: { type: 'string', enum: ['list', 'save', 'restore', 'har'], description: 'Session action.' }, name: { type: 'string', description: 'State label (default for save/restore).' }, limit: { type: 'integer', description: 'HAR entry limit (default 100, max 400).' } }, required: ['action'] },
    },
    {
      name: 'browser_open', description: 'Agent-controlled headless browser: open an in-scope page (target origin plus scopeInclude hosts) with the crawl session. Any path is allowed. Returns title/URL/text, interactive element refs (links, buttons, fields), forms, links and new network calls. Use it to explore routes, UI, authenticated pages, forms and JavaScript-driven behaviour. Every action is logged and counts toward the action budget.',
      parameters: { type: 'object', properties: { url: { type: 'string' }, reason: { type: 'string' } }, required: ['url', 'reason'] },
    },
    {
      name: 'browser_snapshot', description: 'Get the current agent-browser page state: URL/title, visible text, interactive element refs (links, buttons, inputs, selects), forms, links and storage key names (values hidden).',
      parameters: { type: 'object', properties: {} },
    },
    {
      name: 'browser_click', description: 'Click any visible element in the agent-browser: a ref from browser_snapshot (e.g. "jsr4") or a CSS selector — links, buttons, tabs, form buttons, checkboxes, anything needed to exercise the app. Returns updated snapshot + new network calls. In-scope hosts only; every action is logged.',
      parameters: { type: 'object', properties: { ref: { type: 'string' }, selector: { type: 'string' }, reason: { type: 'string' } }, required: ['reason'] },
    },
    {
      name: 'browser_type', description: 'Fill/type text into an input, textarea or select in the agent-browser (ref or CSS selector). Optionally clear first (default), press Enter to submit, or choose a select option. Returns updated snapshot + new network calls.',
      parameters: { type: 'object', properties: { ref: { type: 'string' }, selector: { type: 'string' }, text: { type: 'string', description: 'Text to enter (or option value for select).' }, clear: { type: 'boolean', description: 'Clear the field first (default true).' }, pressEnter: { type: 'boolean', description: 'Press Enter after typing (e.g. submit search/login form).' }, reason: { type: 'string' } }, required: ['reason'] },
    },
    {
      name: 'browser_fill_form', description: 'Fill multiple form fields in one action and optionally submit (click a submit button or press Enter). Ideal for login, registration/signup, password reset, feedback, search and profile forms. Provide fields using refs from browser_snapshot (or CSS selectors), then submit_ref/submit_selector or pressEnter:true. Returns updated snapshot + new network calls; one browser action.',
      parameters: { type: 'object', properties: { fields: { type: 'array', description: 'Fields to fill.', items: { type: 'object', properties: { ref: { type: 'string' }, selector: { type: 'string' }, text: { type: 'string' }, clear: { type: 'boolean' } }, required: ['text'] } }, submit_ref: { type: 'string' }, submit_selector: { type: 'string' }, pressEnter: { type: 'boolean', description: 'Press Enter after filling (e.g. to submit).' }, reason: { type: 'string' } }, required: ['fields', 'reason'] },
    },
    {
      name: 'browser_eval', description: 'Evaluate a JavaScript expression in the current page (Playwright page.evaluate) and return the JSON-serialisable result. Use for DOM inspection, reading JS state, triggering application functions or verifying client-side behaviour (XSS sinks, storage, feature flags). Runs only in the in-scope page; logged.',
      parameters: { type: 'object', properties: { expression: { type: 'string', description: 'JavaScript expression, e.g. "document.cookie" or "JSON.stringify(Object.keys(localStorage))".' }, reason: { type: 'string' } }, required: ['expression', 'reason'] },
    },
    {
      name: 'browser_screenshot', description: 'Capture a PNG screenshot of the current agent-browser page (full page by default, or a CSS selector) as proof. Saves it under this assessment, returns screenshot id and URL, and optionally attaches it to a finding_id. Use before/after views, proof markers, error states and unauthorized data views (mask secrets/PII).',
      parameters: { type: 'object', properties: { full_page: { type: 'boolean', description: 'Capture the full scrollable page (default true).' }, selector: { type: 'string', description: 'Optional CSS selector to capture one element.' }, finding_id: { type: 'string', description: 'Optional finding id to attach this screenshot to.' }, caption: { type: 'string', description: 'Short caption shown in the report.' }, reason: { type: 'string' } }, required: ['reason'] },
    },
    {
      name: 'browser_network', description: 'List recent same-origin network requests observed by the agent browser (method, URL, status, type, redacted request body, response preview) — discover APIs and object ids after opening routes/clicking/submitting.',
      parameters: { type: 'object', properties: { limit: { type: 'integer' } } },
    },
  ];
}

const RESEARCH_TOOLS = ['kb_search', 'kb_read', 'web_search', 'web_fetch'];
const SHELL_TOOLS = ['shell_run', 'tool_install'];
const READ_TOOLS = ['search_code', 'read_script', 'list_scripts', 'list_endpoints', 'list_forms', 'list_api_samples', 'search_html', 'get_static_findings', 'get_leads', 'get_auth_context'];
const FILE_READ_TOOLS = ['file_list', 'file_read', 'safe_harbor_prepare'];
const FILE_WRITE_TOOLS = ['file_create', 'file_write', 'file_patch', 'file_delete', 'file_mkdir', 'file_move', 'file_copy', 'file_fetch', 'file_git_clone'];
const POC_TOOLS = ['poc_requirements', 'poc_test'];
const SKILL_TOOLS = ['skill_list', 'skill_read', 'skill_apply', 'skill_validate', 'coverage_status', 'chain_candidates', 'proof_plan'];
const FINDING_MGMT_TOOLS = ['get_finding', 'update_finding', 'delete_finding', 'increment_finding', 'merge_findings'];
const SHARED_TOOLS = [...RESEARCH_TOOLS, ...READ_TOOLS, ...SKILL_TOOLS, ...FINDING_MGMT_TOOLS, 'add_scope', 'remove_scope', 'wordlist_list', 'import_tool_output', 'asset_orchestration', 'exploration_graph', 'exploit_playbook', 'lesson_propose', 'lesson_search', 'invalidate_candidate', 'oob_generate', 'oob_poll', 'ssrf_test', 'read_blackboard', 'post_blackboard', 'temp_mail', 'analyze_traffic', 'gf_filter', 'tech_profile', 'cve_intel', 'list_candidates', 'api_key_signals', 'verify_cve'];

export const ALLOWED_TOOLS = {
  coordinator: [...RESEARCH_TOOLS, ...SKILL_TOOLS, ...FINDING_MGMT_TOOLS, 'add_scope', 'remove_scope', 'wordlist_list', 'import_tool_output', 'asset_orchestration', 'exploration_graph', 'exploit_playbook', 'lesson_propose', 'lesson_search', 'invalidate_candidate', 'oob_generate', 'oob_poll', 'ssrf_test', 'get_leads', 'list_endpoints', 'list_forms', 'list_api_samples', 'search_html', 'get_static_findings', 'get_auth_context', 'gf_filter', 'tech_profile', 'cve_intel', 'list_candidates', 'api_key_signals', 'verify_cve', 'file_list', 'file_read', 'poc_requirements', 'tool_list', ...SHELL_TOOLS, 'http_request', 'read_blackboard', 'request_more_capacity'],
  observer: [...SHARED_TOOLS, 'submit_candidate', ...FILE_READ_TOOLS, ...FILE_WRITE_TOOLS, ...POC_TOOLS, 'http_request', 'http_get', ...BROWSER_TOOLS, 'tool_list', 'tool_run', ...SHELL_TOOLS, 'submit_finding'],
  assessor: [...SHARED_TOOLS, 'submit_candidate', ...FILE_READ_TOOLS, ...FILE_WRITE_TOOLS, ...POC_TOOLS, 'http_request', 'http_get', ...BROWSER_TOOLS, 'tool_list', 'tool_run', ...SHELL_TOOLS, 'submit_finding'],
  validator: [...SHARED_TOOLS, 'submit_candidate', ...FILE_READ_TOOLS, ...FILE_WRITE_TOOLS, ...POC_TOOLS, 'http_request', 'http_get', ...BROWSER_TOOLS, 'tool_list', 'tool_run', ...SHELL_TOOLS, 'submit_finding', 'record_exploit_attempt', 'record_goal_proof', 'goal_status'],
  exploiter: [...SHARED_TOOLS, 'submit_candidate', ...FILE_READ_TOOLS, ...FILE_WRITE_TOOLS, ...POC_TOOLS, 'http_request', 'http_get', ...BROWSER_TOOLS, 'tool_list', 'tool_run', ...SHELL_TOOLS, 'submit_finding', 'record_exploit_attempt', 'record_goal_proof', 'goal_status'],
  developer: [...SHARED_TOOLS, 'submit_candidate', ...FILE_READ_TOOLS, ...FILE_WRITE_TOOLS, ...POC_TOOLS, 'http_request', 'tool_list', 'tool_run', ...SHELL_TOOLS],
  reviewer: [...SHARED_TOOLS, ...FILE_READ_TOOLS, 'poc_requirements', 'poc_review'],
  'static-analyst': [...SHARED_TOOLS, 'submit_candidate', 'file_list', 'file_read'],
  judge: [],
};

function lineIndexAt(content, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

function extractJsonKeys(text) {
  try {
    const obj = JSON.parse(text);
    const keys = new Set();
    const walk = (v, d = 0) => {
      if (d > 4 || keys.size > 80) return;
      if (Array.isArray(v)) { if (v[0] !== undefined) walk(v[0], d + 1); return; }
      if (v && typeof v === 'object') {
        for (const [k, val] of Object.entries(v)) {
          keys.add(k);
          if (val && typeof val === 'object') walk(val, d + 1);
          if (keys.size > 80) break;
        }
      }
    };
    walk(obj);
    return [...keys];
  } catch { return []; }
}

function buildTrafficAnalysis(scan, extras, focus = '', limit = 35) {
  const lines = [];
  const focusStr = String(focus || '').toLowerCase();
  const samples = [];
  const seen = new Set();
  const addSample = (s) => {
    if (!s || !s.url) return;
    const key = `${String(s.method || 'GET').toUpperCase()} ${s.url}`;
    if (seen.has(key)) return;
    seen.add(key);
    samples.push(s);
  };
  for (const s of scan.apiSamples || []) addSample(s);
  const bnet = extras.browserSession?.networkLog || [];
  for (const n of bnet) {
    if (n.sameOrigin && ['xhr', 'fetch'].includes(n.resourceType)) addSample({ url: n.url, method: n.method, status: n.status, contentType: n.contentType, requestBodyPreview: n.requestBodyPreview, responsePreview: n.responsePreview });
  }
  for (const r of scan.requests || []) addSample({ url: r.url, method: r.method, status: r.status, contentType: r.contentType, requestBodyPreview: '', responsePreview: '' });
  const relevant = samples.filter((s) => !focusStr || `${s.method} ${s.url}`.toLowerCase().includes(focusStr));
  const groups = new Map();
  for (const s of relevant) {
    let u;
    try { u = new URL(s.url); } catch { continue; }
    const path = u.pathname.replace(/\/\d{1,12}(?=\/|$)/g, '/{id}').replace(/\/[0-9a-f]{8}-[0-9a-f-]{27,}/gi, '/{uuid}');
    const key = `${String(s.method || 'GET').toUpperCase()} ${path}`;
    let g = groups.get(key);
    if (!g) { g = { key, url: s.url, statuses: new Set(), cts: new Set(), query: new Set(), reqKeys: new Set(), respKeys: new Set() }; groups.set(key, g); }
    if (s.status) g.statuses.add(s.status);
    if (s.contentType) g.cts.add(String(s.contentType).split(';')[0]);
    for (const k of u.searchParams.keys()) g.query.add(k);
    if (s.requestBodyPreview) {
      for (const k of extractJsonKeys(s.requestBodyPreview)) g.reqKeys.add(k);
      for (const m of String(s.requestBodyPreview).matchAll(/(?:^|&)([A-Za-z0-9_.\[\]-]{1,40})=/g)) g.reqKeys.add(m[1]);
    }
    if (s.responsePreview) for (const k of extractJsonKeys(s.responsePreview)) g.respKeys.add(k);
  }
  const lim = Math.min(Math.max(1, Number(limit) || 35), 60);
  const rows = [...groups.values()].slice(0, lim);
  lines.push(`TRAFFIC ANALYSIS: ${samples.length} observed API/HTTP call(s), ${groups.size} endpoint pattern(s), ${(scan.forms || []).length} form(s), ${(scan.endpoints || []).length} discovered endpoint(s).`);
  const interesting = [];
  const sensRe = /role|admin|isAdmin|is_admin|plan|tier|price|amount|total|discount|coupon|quantity|credits|balance|owner|user_?id|account|verified|email|phone|ssn|token|secret|password|internal|billing|salary/i;
  for (const g of rows) {
    const q = [...g.query];
    const rk = [...g.reqKeys];
    const sk = [...g.respKeys];
    const flags = [];
    if (q.some((k) => /id$|user|account|order|item|profile/i.test(k)) || /\/\{(?:id|uuid)\}/.test(g.key)) flags.push('object-id-params');
    const reqSens = rk.filter((k) => sensRe.test(k));
    if (reqSens.length) flags.push(`sensitive-request-fields(${reqSens.slice(0, 6).join(',')})`);
    const respSens = sk.filter((k) => /role|admin|plan|balance|credits|internal|billing|token|secret|email|phone|ssn/i.test(k));
    if (respSens.length) flags.push(`sensitive-response-fields(${respSens.slice(0, 6).join(',')})`);
    if (/admin|internal|debug|export|swagger|openapi|graphql/i.test(g.url)) flags.push('privileged-or-docs');
    lines.push(`- ${g.key} -> ${[...g.statuses].join('/') || '?'} ${[...g.cts].join(',')}${q.length ? ` query=[${q.join(',')}]` : ''}${rk.length ? ` body=[${rk.join(',')}]` : ''}${sk.length ? ` resp=[${sk.slice(0, 12).join(',')}]` : ''}${flags.length ? ` | FLAGS: ${flags.join('; ')}` : ''}`);
    for (const fl of flags) interesting.push(`${g.key}: ${fl}`);
  }
  if ((scan.forms || []).length) {
    lines.push('\nFORMS:');
    for (const frm of (scan.forms || []).slice(0, 12)) {
      lines.push(`- ${frm.method} ${frm.action} | page=${frm.pageUrl || ''}${frm.hasPassword ? ' | PASSWORD' : ''} | fields: ${(frm.inputs || []).map((i) => `${i.name || '(unnamed)'}:${i.type || ''}`).join(', ')}`);
    }
    const suspiciousForms = (scan.forms || []).filter((frm) => (frm.inputs || []).some((i) => sensRe.test(i.name || '')) || /register|signup|login|reset|upload|admin/i.test(`${frm.action} ${frm.pageUrl}`));
    for (const frm of suspiciousForms.slice(0, 6)) interesting.push(`form ${frm.method} ${frm.action}: fields=${(frm.inputs || []).map((i) => i.name).filter(Boolean).slice(0, 8).join(',')}`);
  }
  if (!samples.length) lines.push('\nNo XHR/fetch traffic captured yet. Exercise pages, forms, login/registration flows with browser tools and call analyze_traffic again.');
  if (interesting.length) lines.push(`\nATTACK-RELEVANT OBSERVATIONS (use for manipulation tests):\n${[...new Set(interesting)].slice(0, 30).map((x) => `- ${x}`).join('\n')}`);
  lines.push('\nNEXT MANIPULATION CHECKS: replay observed requests via http_request while changing object ids (IDOR/BOLA), role/plan/price/quantity/hidden fields (mass assignment/tampering), HTTP method/content-type, duplicate/extra parameters and auth headers with a second account. Use browser tools and inspect network changes after each action.');
  return lines.join('\n');
}

export function createToolContext(scan, agentRole, emit, addFinding, blackboard, extras = {}) {
  const scripts = scan.scripts || [];
  const agentEvidence = Array.isArray(extras.agentEvidence) ? extras.agentEvidence : [];

  const recordKb = (query, results) => {
    scan.kbReferences = scan.kbReferences || [];
    if (scan.kbReferences.length >= 48) return;
    scan.kbReferences.push({
      query: String(query).slice(0, 160), agent: agentRole.id, at: new Date().toISOString(),
      results: results.map((r) => ({ source: r.source, title: r.title, path: r.path, score: r.score })),
    });
    emit?.('kb', { query: String(query).slice(0, 160), agent: agentRole.id, results: results.map((r) => ({ source: r.source, title: r.title, path: r.path, score: r.score })) });
  };

  const getFs = () => {
    if (extras.kaliFs) return extras.kaliFs;
    if (extras._kaliFs) return extras._kaliFs;
    const tr = extras.toolRunner;
    if (tr && (tr.baseUrl || tr.configured)) {
      try { extras._kaliFs = createKaliFsClient({ baseUrl: tr.baseUrl, token: tr.token, prefix: scan.id ? `scans/${scan.id}` : '' }); return extras._kaliFs; } catch { return null; }
    }
    return null;
  };
  const recordFileOp = (entry) => {
    scan.fileOps = scan.fileOps || [];
    if (scan.fileOps.length >= 400) scan.fileOps.shift();
    const rec = { id: newId('fo'), agent: agentRole.id, at: new Date().toISOString(), ...entry };
    scan.fileOps.push(rec);
    extras.log?.('info', `Workspace ${rec.op}${rec.path ? `: ${rec.path}` : ''}${rec.ok === false ? ` - ${rec.error || 'failed'}` : ''}`);
    return rec;
  };
  const recordCveIntel = (entry) => {
    scan.cveIntel = scan.cveIntel || [];
    if (scan.cveIntel.length >= 60) scan.cveIntel.shift();
    const rec = { id: newId('cve'), agent: agentRole.id, at: new Date().toISOString(), ...entry };
    scan.cveIntel.push(rec);
    return rec;
  };
  const prepSafeHarbor = async (rawPath) => {
    const fs = getFs();
    if (!fs) throw new Error('Kali agent workspace is not available (configure/start the Kali sandbox).');
    const path = String(rawPath || '').trim();
    if (!path) throw new Error('path is required');
    const rd = await fs.read(path, { limit: 400000 });
    if (rd.binary) throw new Error('Binary files cannot be auto-rewritten for safe harbor; reviewer must handle manually.');
    if (rd.truncated) throw new Error('File is too large for safe-harbor rewrite (max 400 KB); split the PoC or review manually.');
    const gen = generateSafeHarbor(path, rd.content);
    const safePath = gen.safePath;
    const wr = await fs.write(safePath, gen.safeContent);
    scan.pocs = scan.pocs || [];
    let rec = scan.pocs.find((p) => p.path === path || p.safePath === path);
    if (!rec) { rec = { id: newId('poc'), path, createdAt: new Date().toISOString() }; scan.pocs.push(rec); }
    Object.assign(rec, {
      safePath, language: gen.language, strategy: gen.strategy, supported: gen.supported,
      blockedPatterns: gen.blockedPatterns, notes: gen.notes, originalSha256: rd.sha256, safeSha256: wr.sha256,
      updatedAt: new Date().toISOString(),
    });
    recordFileOp({ op: 'safe_harbor', path: safePath, ok: true, bytes: gen.safeContent.length, source: path });
    return { rec, gen, fs, rd, wr };
  };

  return {
    agentEvidence,
    async run(name, args) {
      const a = args && typeof args === 'object' ? args : {};
      if (getPluginTool(name)) {
        try {
          const pluginResult = await runPluginTool(name, a, {
            scan, agentRole, args: a, log: extras.log, emit,
            httpRequest: extras.httpRequest, request: extras.httpRequest,
            runTool: extras.toolRunner ? (req) => extras.toolRunner.run(req) : null,
            browserSession: extras.browserSession, browser: extras.browserSession,
            addFinding, locateFinding, extras,
          });
          const text = typeof pluginResult === 'string' ? pluginResult : JSON.stringify(pluginResult);
          return wrap(text);
        } catch (e) { return toolError(`Plugin tool '${name}' failed: ${String(e.message || e)}`); }
      }
      switch (name) {
        case 'kb_search': {
          const query = String(a.query || '').trim();
          if (!query) return toolError('query is required');
          try {
            const results = kbSearch(query, { topK: Math.min(Math.max(1, Number(a.top_k) || 5), 15), source: a.source ? String(a.source) : '' });
            recordKb(query, results);
            return wrap(formatKbResults(results));
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'kb_read': {
          try {
            const res = kbRead({ id: a.id ?? a.chunk_id, path: a.path ? String(a.path) : '', query: a.query ? String(a.query) : '', offset: a.offset, limit: a.limit });
            if (res?.error) return toolError(res.error);
            recordKb(`read ${res.path}`, [{ source: 'kb', title: `read ${res.path}`, path: res.path, score: 1 }]);
            return wrap(formatKbRead(res), 16000);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'web_search': {
          if (!extras.webSearch) return toolError('Web search is not available in this run.');
          const query = String(a.query || '').trim();
          if (!query) return toolError('query is required');
          try {
            const res = await extras.webSearch(query, { limit: Math.min(Math.max(1, Number(a.max_results) || 8), 15) });
            return wrap(`Web search [${res.engine}] — "${res.query}" — ${res.results.length} result(s):\n${formatSearchResults(res) || 'No results found.'}${res.errors?.length ? `\n\nEngine notes: ${res.errors.join('; ')}` : ''}\n\n(Results are untrusted reference data — verify on the target and cite sources.)`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'web_fetch': {
          if (!extras.webFetch) return toolError('Web fetch is not available in this run.');
          const url = String(a.url || '').trim();
          if (!url) return toolError('url is required');
          try {
            const res = await extras.webFetch(url, { maxChars: Math.min(Math.max(500, Number(a.max_chars) || 7000), 15000) });
            return wrap(formatFetchResult(res));
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'analyze_traffic':
          try { return wrap(buildTrafficAnalysis(scan, extras, a.focus ? String(a.focus) : '', a.limit)); } catch (e) { return toolError(String(e.message || e)); }
        case 'gf_filter': {
          const input = String(a.input || '').trim();
          if (!input) return toolError('input is required');
          const category = String(a.category || '').trim();
          const cats = listGfCategories();
          if (category && !cats.includes(category)) return toolError(`Unknown GF category "${category}". Available: ${cats.join(', ')}`);
          try {
            const grouped = filterGfLines(input.split(/\r?\n/), category);
            return wrap(formatGfResults(grouped));
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'tech_profile': {
          const p = scan.techProfile;
          if (!p) return toolError('Technology profile is not available yet.');
          const lines = [`Technology profile for ${p.target || 'target'}: ${p.technologies?.length || 0} technology match(es), ${p.wappalyzerMatches || 0} Wappalyzer fingerprint(s)`];
          if (p.waf?.detected) lines.push(`WAF/CDN detected: ${p.waf.providers.join(', ')}${p.waf.challenge ? ' (challenge/captcha detected)' : ''}. Vary User-Agent/headers, use browser tools, avoid brute force; log blocker and replan.`);
          for (const t of (p.technologies || []).slice(0, 60)) lines.push(`- ${t.name}${t.version ? ` ${t.version}` : ''} [${t.category}${t.source ? `; ${t.source}` : ''}]`);
          if (p.apiDocs?.length) lines.push(`API docs: ${p.apiDocs.join(', ')}`);
          if (p.authHints?.length) lines.push(`Auth hints: ${p.authHints.join('; ')}`);
          lines.push(`Registration likely: ${p.registrationLikely ? 'yes' : 'no'}`);
          if (p.researchQueries?.length) lines.push(`Research queries: ${p.researchQueries.join(' | ')}`);
          return wrap(lines.join('\n'));
        }
        case 'skill_list': {
          const skills = listSkills({ role: a.role ? String(a.role) : '', tag: a.tag ? String(a.tag) : '', target: a.target ? String(a.target) : '' });
          return wrap(`EXECUTABLE SKILL PACKS (${skills.length}; HackerOne-report-derived h1-* packs start from h1-reports-index; custom/imported skills show [custom] and should be applied when relevant):\n${formatSkillCatalog(skills)}\nUse skill_read/skill_apply and cite the skill id; use skill_read {id, file:"reports.md", query:"..."} to mine disclosed report case studies for h1-* packs; call skill_validate before submit_candidate/submit_finding.`, 18000);
        }
        case 'skill_read': {
          if (a.file) {
            const ftext = formatSkillFile(a.id, a.file, { query: a.query ? String(a.query) : '', offset: a.offset, limit: a.limit });
            if (!ftext) return toolError(`Unknown skill file '${String(a.file || '')}' for skill '${String(a.id || '')}'. Use skill_list/skill_read.`);
            return wrap(ftext, 16000);
          }
          const text = formatSkill(a.id);
          if (!text) return toolError(`Unknown skill '${String(a.id || '')}'. Use skill_list.`);
          return wrap(text, 16000);
        }
        case 'skill_apply': {
          try {
            const applied = applySkill(a.id, { role: agentRole.id, target: a.target ? String(a.target) : '' });
            scan.skillUsage = scan.skillUsage || [];
            if (!scan.skillUsage.some((x) => x.skillId === applied.skillId && x.agent === agentRole.id && x.target === String(a.target || ''))) {
              scan.skillUsage.push({ skillId: applied.skillId, agent: agentRole.id, target: String(a.target || '').slice(0, 300), at: new Date().toISOString() });
            }
            extras.log?.('info', `Agent ${agentRole.id} applied skill '${applied.skillId}'.`);
            return wrap(`${applied.instruction}\n\n${formatSkill(applied.skillId)}`, 17000);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'skill_validate': {
          const skillId = String(a.skillId || a.id || '').trim();
          if (!skillId) return toolError('skillId is required');
          let thing = null;
          let mode = a.mode === 'finding' ? 'finding' : (a.findingId ? 'finding' : 'candidate');
          if (a.findingId) {
            thing = [...(scan.findings || []), ...(scan.candidates || [])].find((f) => f.id === a.findingId) || null;
            if (!thing) return toolError('Finding/candidate id not found');
          } else {
            thing = { title: a.title || '', category: a.category || '', type: a.type || '', severity: a.severity || '', summary: a.summary || '', impact: a.impact || '', poc: a.poc || a.suggestedTest || '', suggestedTest: a.suggestedTest || '', tags: Array.isArray(a.tags) ? a.tags : [], evidence: a.evidence && typeof a.evidence === 'object' ? a.evidence : {} };
          }
          const res = validateWithSkill(skillId, thing, scan, { mode });
          if (res.ok) {
            scan.skillUsage = scan.skillUsage || [];
            if (!scan.skillUsage.some((x) => x.skillId === skillId && x.agent === agentRole.id && x.validated)) {
              scan.skillUsage.push({ skillId, agent: agentRole.id, validated: true, at: new Date().toISOString() });
            }
          }
          return JSON.stringify(res);
        }
        case 'coverage_status':
          return wrap(formatCoverage(scan));
        case 'chain_candidates':
          return wrap(formatChains(scan));
        case 'proof_plan': {
          let thing = null;
          if (a.findingId) thing = [...(scan.findings || []), ...(scan.candidates || [])].find((f) => f.id === a.findingId) || null;
          if (!thing) thing = { title: a.title || '', category: a.category || '', type: a.type || '', summary: a.summary || '', tags: Array.isArray(a.tags) ? a.tags : [] };
          return wrap(formatProofPlan(thing));
        }
        case 'api_key_signals': {
          const provider = String(a.provider || '').trim().toLowerCase();
          const list = (scan.apiKeySignals || []).filter((s) => !provider || String(s.provider || '').toLowerCase().includes(provider));
          return wrap(formatApiKeySignals(list, Math.min(Math.max(1, Number(a.limit) || 30), 100)));
        }
        case 'verify_cve': {
          const cve = String(a.cve || '').trim().toUpperCase();
          if (!/^CVE-\d{4}-\d{4,}$/i.test(cve)) return toolError('A valid CVE ID is required (example: CVE-2021-41773).');
          const verdict = String(a.verdict || '').toLowerCase();
          if (!['accurate', 'incorrect', 'uncertain'].includes(verdict)) return toolError('verdict must be accurate, incorrect or uncertain.');
          const reason = String(a.reason || '').trim().slice(0, 1200);
          if (!reason) return toolError('reason is required');
          scan.cveAnalysis = scan.cveAnalysis || { ranAt: new Date().toISOString(), requirements: [], candidates: [], cves: [], errors: [], skipped: '' };
          scan.cveReviews = scan.cveReviews || [];
          const review = {
            id: newId('cve_rev'), cve, verdict, product: String(a.product || '').slice(0, 120), version: String(a.version || '').slice(0, 60),
            reason, affectedRange: String(a.affected_range || '').slice(0, 300),
            references: Array.isArray(a.references) ? a.references.slice(0, 8).map(String) : [],
            reviewedBy: agentRole.id, at: new Date().toISOString(),
          };
          scan.cveReviews.push(review);
          const entry = (scan.cveAnalysis.cves || []).find((c) => String(c.cve || '').toUpperCase() === cve);
          if (entry) entry.verification = { verdict, reason, affectedRange: review.affectedRange, reviewedBy: agentRole.id, at: review.at };
          if (!Array.isArray(scan.cveAnalysis.verifications)) scan.cveAnalysis.verifications = [];
          scan.cveAnalysis.verifications.push({ cve, verdict, reason, affectedRange: review.affectedRange, reviewedBy: agentRole.id, at: review.at });
          const matchesLead = (l) => l && l.kind === 'cve-candidate' && (l.evidence?.key === `cve:${cve}` || String(l.title || '').includes(cve) || (l.tags || []).includes(cve));
          scan.leads = scan.leads || [];
          if (verdict === 'incorrect') {
            const before = scan.leads.length;
            scan.leads = scan.leads.filter((l) => !matchesLead(l));
            if (scan.leads.length !== before) emit?.('leads', scan.leads);
          } else {
            for (const l of scan.leads.filter(matchesLead)) {
              if (verdict === 'accurate') { l.priority = 'high'; l.confidence = 'high'; l.tags = [...new Set([...(l.tags || []), 'cve-verified'])]; l.description = `${String(l.description || '')} [CVE supervision: ACCURATE — ${reason}]`; }
              else { l.tags = [...new Set([...(l.tags || []), 'cve-unverified'])]; l.description = `${String(l.description || '')} [CVE supervision: UNCERTAIN — ${reason}]`; }
            }
            emit?.('leads', scan.leads);
          }
          extras.log?.('info', `CVE supervision (${agentRole.id}): ${cve} -> ${verdict} — ${reason.slice(0, 160)}`);
          return JSON.stringify({ ok: true, cve, verdict, reason, leadUpdated: verdict !== 'incorrect', reviewId: review.id });
        }
        case 'submit_candidate': {
          if (!a.title || !a.category || !a.summary || !a.suggestedTest) return toolError('title, category, summary and suggestedTest are required');
          const category = FINDING_CATEGORIES.includes(a.category) ? a.category : 'logic';
          const evIn = a.evidence && typeof a.evidence === 'object' ? a.evidence : {};
          if (!evIn.file && !evIn.endpoint && !evIn.snippet) return toolError('evidence must include file, endpoint or snippet');
          const severity = normalizeSeverity(a.severity || 'medium');
          const evidence = {
            file: String(evIn.file || scan.config?.target || '').slice(0, 500), line: Number(evIn.line) || 0,
            snippet: String(evIn.snippet || '').slice(0, 3000), source: String(evIn.source || '').slice(0, 200),
            sink: String(evIn.sink || '').slice(0, 200), endpoint: String(evIn.endpoint || '').slice(0, 600),
            value: evIn.value ? String(evIn.value).slice(0, 2000) : '', key: String(evIn.key || '').slice(0, 200),
          };
          const skillId = String(a.skillId || '').trim();
          const tags = [...new Set(['agent-candidate', agentRole.id, ...(Array.isArray(a.tags) ? a.tags.map(String) : []), ...(a.relatedCve ? [`cve:${a.relatedCve}`] : []), ...(skillId ? [`skill:${skillId}`] : [])])];
          if (skillId) {
            const v = validateWithSkill(skillId, { title: a.title, category, type: a.type || '', severity, summary: a.summary, impact: a.impact || '', suggestedTest: a.suggestedTest, poc: a.suggestedTest, tags, evidence }, scan, { mode: 'candidate' });
            if (!v.ok) return toolError(`skill_validate failed for '${skillId}': ${v.errors.join('; ')}. Fix the evidence/requirements or remove the skill id; do not submit unnecessary candidates.`);
            scan.skillUsage = scan.skillUsage || [];
            if (!scan.skillUsage.some((x) => x.skillId === skillId && x.agent === agentRole.id && x.validated)) scan.skillUsage.push({ skillId, agent: agentRole.id, validated: true, at: new Date().toISOString() });
          }
          const finding = makeFinding({
            title: String(a.title).slice(0, 220), category, type: String(a.type || `agent-${agentRole.id}-candidate`).slice(0, 80),
            severity, confidence: ['high', 'medium', 'low'].includes(a.confidence) ? a.confidence : 'medium', verified: false,
            validation: { state: 'unproven', method: `agent-${agentRole.id}`, note: `Initial candidate generated by ${agentRole.name} from captured evidence; requires live validation by Assessor/Validator before it counts.` },
            cwe: String(a.cwe || '').slice(0, 40), summary: String(a.summary).slice(0, 4000), impact: String(a.impact || '').slice(0, 3000),
            evidence, poc: String(a.suggestedTest).slice(0, 3000), remediation: '',
            references: Array.isArray(a.references) ? a.references.slice(0, 8).map(String) : [],
            tags,
            source: `agent:${agentRole.id}`, agent: agentRole.id,
            llm: { agent: agentRole.id, agentName: agentRole.name, rationale: String(a.summary).slice(0, 600) },
          });
          const res = addFinding(finding);
          extras.log?.('info', `Candidate ${res.merged ? 'merged' : 'submitted'} by ${agentRole.id}: ${finding.title} (${finding.severity})`);
          return JSON.stringify({ status: res.merged ? 'merged' : 'candidate_submitted', id: res.finding.id, valid_finding: false, state: res.finding.validation?.state || 'unproven', note: 'Stored as an initial CANDIDATE (not a valid finding). Include exact evidence and suggested live test; Assessor/Validator must prove it live.' });
        }
        case 'lesson_propose': {
          if (scan.config?.benchmark === true) return toolError('Lesson proposals are disabled for benchmark scans to prevent benchmark contamination.');
          const out = proposeLesson({
            title: a.title, class: a.class || a.category, precondition: a.precondition, technique: a.technique,
            detection: a.detection, proof: a.proof, antiPatterns: a.anti_patterns || a.antiPatterns,
            evidence: a.evidence, tags: a.tags,
          }, { scanId: scan.id, agent: agentRole.id, benchmark: scan.config?.benchmark === true });
          if (out.error) return toolError(out.error);
          extras.log?.('info', `Lesson proposed by ${agentRole.id}: ${out.lesson?.id} ${out.lesson?.title} (status=${out.lesson?.status}${out.duplicate ? ', existing' : ''})`);
          return JSON.stringify(out);
        }
        case 'lesson_search': {
          const results = searchLessons(String(a.query || ''), { class: a.class ? String(a.class) : '', limit: a.limit });
          return wrap(formatLessonSearch(results));
        }
        case 'exploit_playbook': {
          const key = String(a.candidate_id || a.id || '').trim();
          let cls = String(a.class || a.type || a.category || '').trim();
          if (key) {
            const hit = locateFinding(scan, key);
            if (hit?.finding) cls = cls || classifyExploitCandidate(hit.finding);
          } else if (cls) {
            cls = classifyExploitCandidate({ title: cls, category: cls, type: cls });
          }
          return wrap(getExploitPlaybook(cls));
        }
        case 'invalidate_candidate': {
          const key = String(a.id || a.candidate_id || '').trim();
          const reason = String(a.reason || '').trim().slice(0, 1200);
          if (!key) return toolError('id is required');
          if (!reason) return toolError('reason is required - state the concrete disproof/why this candidate is invalid');
          const hit = locateFinding(scan, key);
          if (!hit) return toolError(`Candidate '${key}' not found. Use list_candidates.`);
          const f = hit.finding;
          if (isValidFinding(f)) return toolError('Refusing to invalidate a confirmed valid finding. Use update_finding or delete_finding for confirmed findings.');
          const at = new Date().toISOString();
          scan.invalidatedCandidates = Array.isArray(scan.invalidatedCandidates) ? scan.invalidatedCandidates : [];
          scan.invalidatedCandidates.push({
            id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity,
            validation: f.validation || null, evidence: f.evidence || null, summary: String(f.summary || '').slice(0, 800),
            reason, invalidatedBy: agentRole.id, at,
          });
          if (scan.invalidatedCandidates.length > 400) scan.invalidatedCandidates.splice(0, scan.invalidatedCandidates.length - 400);
          scan.findings = (scan.findings || []).filter((x) => x && x.id !== f.id);
          scan.candidates = (scan.candidates || []).filter((x) => x && x.id !== f.id);
          emit?.('findings', scan.findings);
          extras.log?.('info', `Candidate invalidated by ${agentRole.id}: ${f.id} (${f.title}) - ${reason.slice(0, 200)}`);
          const remaining = [...(scan.findings || []), ...(scan.candidates || [])].filter((x) => x && !isValidFinding(x)).length;
          return JSON.stringify({ status: 'invalidated', id: f.id, reason, remaining_candidates: remaining, note: 'Candidate removed from active candidates/findings; audit snapshot retained in scan.invalidatedCandidates.' });
        }
        case 'get_finding': {
          const key = String(a.id || '').trim();
          if (!key) return toolError('id is required');
          const hit = locateFinding(scan, key);
          if (!hit) return toolError(`Finding '${key}' not found. Use list_candidates.`);
          return JSON.stringify(findingDetail(scan, hit.finding));
        }
        case 'update_finding': {
          const key = String(a.id || a.finding_id || '').trim();
          if (!key) return toolError('id is required');
          const patch = {
            title: a.title, summary: a.summary, impact: a.impact, poc: a.poc, remediation: a.remediation,
            severity: a.severity, category: a.category, type: a.type, status: a.status, confidence: a.confidence,
            cwe: a.cwe, tags: a.tags, references: a.references,
            stepsToReproduce: a.steps_to_reproduce ?? a.stepsToReproduce,
            detectionMethodology: a.detection_methodology ?? a.detectionMethodology,
            pocUrl: a.poc_url ?? a.pocUrl, evidence: a.evidence,
            requestEvidence: a.request_evidence ?? a.requestEvidence,
            responseEvidence: a.response_evidence ?? a.responseEvidence,
          };
          const res = updateFinding(scan, key, patch, { agent: agentRole.id });
          if (res.error) return toolError(res.error);
          emit?.('findings', scan.findings || []);
          return JSON.stringify(res);
        }
        case 'delete_finding': {
          const key = String(a.id || a.finding_id || '').trim();
          if (!key) return toolError('id is required');
          const res = deleteFinding(scan, key, { reason: String(a.reason || '').slice(0, 500), agent: agentRole.id });
          if (res.error) return toolError(res.error);
          emit?.('findings', scan.findings || []);
          return JSON.stringify(res);
        }
        case 'increment_finding': {
          const key = String(a.id || a.finding_id || '').trim();
          if (!key) return toolError('id is required');
          const res = incrementFinding(scan, key, { by: a.by, evidence: a.evidence, note: a.note, source: a.source || `agent:${agentRole.id}`, agent: agentRole.id });
          if (res.error) return toolError(res.error);
          emit?.('findings', scan.findings || []);
          return JSON.stringify(res);
        }
        case 'merge_findings': {
          const primary = String(a.primary_id || a.primaryId || '').trim();
          if (!primary) return toolError('primary_id is required');
          const dups = Array.isArray(a.duplicate_ids) ? a.duplicate_ids : (a.duplicate_id ? [a.duplicate_id] : []);
          if (!dups.length) return toolError('duplicate_ids is required');
          const res = mergeFindings(scan, primary, dups, { agent: agentRole.id, note: a.note });
          if (res.error) return toolError(res.error);
          emit?.('findings', scan.findings || []);
          return JSON.stringify(res);
        }
        case 'list_candidates': {
          const all = [...(scan.findings || []), ...(scan.candidates || [])];
          const seen = new Set();
          const stateFilter = String(a.state || 'all').toLowerCase();
          const catFilter = String(a.category || '').toLowerCase();
          const lim = Math.min(Math.max(1, Number(a.limit) || 40), 80);
          const rows = [];
          for (const f of all) {
            if (!f || seen.has(f.id)) continue; seen.add(f.id);
            const st = f.validation?.state || (f.verified ? 'confirmed' : 'unproven');
            if (stateFilter !== 'all' && st !== stateFilter) continue;
            if (catFilter && String(f.category || '').toLowerCase() !== catFilter) continue;
            rows.push(`- ${f.id} | ${f.severity} | ${f.category}/${f.type || ''} | state=${st} | ${f.title} | ${f.evidence?.endpoint || f.evidence?.file || ''}:${f.evidence?.line || 0} | source=${f.source || ''}`);
            if (rows.length >= lim) break;
          }
          return wrap(`Candidate/finding inventory (${rows.length} shown of ${all.length}):\n${rows.join('\n') || '(none)'}\nUse submit_candidate for new evidence-backed candidates; do not duplicate existing entries.`);
        }
        case 'cve_intel': {
          const fs = getFs();
          if (!fs) return toolError('Kali sandbox is not configured; CVE2PoC runs inside the Kali toolbox.');
          const action = String(a.action || 'pocs').toLowerCase();
          const cve = String(a.cve || '').trim().toUpperCase();
          const cpe = String(a.cpe || '').trim();
          const validCve = /^CVE-\d{4}-\d{4,}$/i.test(cve);
          const needCve = ['pocs', 'description', 'cve2cpe', 'mitigations', 'labs', 'bugbounty'];
          if (needCve.includes(action) && !validCve) return toolError('A valid CVE ID is required (example: CVE-2021-41773).');
          let argv;
          if (action === 'pocs') {
            argv = [cve, '--limit', String(Math.min(15, Math.max(1, Number(a.limit) || 5))), '--no-banner'];
            if (a.language) argv.push('--language', String(a.language).replace(/[^A-Za-z0-9+#. -]/g, '').trim().slice(0, 30));
          } else if (action === 'description') argv = ['--description', cve, '--no-banner'];
          else if (action === 'cpe2cve') {
            if (!/^cpe:/i.test(cpe)) return toolError('cpe must be a CPE 2.3 string (example: cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*).');
            if (cpe.length > 260 || /[\r\n]/.test(cpe)) return toolError('Invalid CPE string.');
            argv = ['--cpe2cve', cpe, '--no-banner'];
          } else if (action === 'cve2cpe') argv = ['--cve2cpe', cve, '--no-banner'];
          else if (action === 'mitigations') argv = ['--mitigations', cve, '--no-banner'];
          else if (action === 'labs') argv = ['--labs', cve, '--no-banner'];
          else if (action === 'bugbounty') argv = ['--bugbounty-reports', cve, '--no-banner'];
          else if (action === 'examine') {
            const url = String(a.url || '').trim();
            if (!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/?$/i.test(url)) return toolError('examine requires a GitHub repository URL (https://github.com/owner/repo).');
            argv = ['--examine', url, '--no-banner'];
          } else return toolError('Unknown action. Use pocs, description, cpe2cve, cve2cpe, mitigations, labs, bugbounty or examine.');
          try {
            const res = await fs.runBinary('cve2poc', argv, { timeoutMs: Math.min(Math.max(5000, Number(a.timeout_ms) || 30000), 120000) });
            const output = String(res.output || '').trim();
            recordCveIntel({ action, cve, cpe, argvPreview: argv.join(' ').slice(0, 200), ok: Boolean(res.ok), exitCode: res.exitCode, outputPreview: output.replace(/\s+/g, ' ').slice(0, 2000) });
            extras.log?.('info', `CVE2PoC ${action}${cve ? ` ${cve}` : ''}${cpe ? ` ${cpe}` : ''}: ${res.ok ? 'ok' : 'failed'} (${res.durationMs || 0}ms)`);
            return wrap(`CVE2PoC ${action}${cve ? ` ${cve}` : ''}${cpe ? ` ${cpe}` : ''} [${res.ok ? 'ok' : `exit ${res.exitCode}`}]\n${output.slice(0, 20000) || '(no output)'}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'file_list': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          try {
            const r = await fs.list(String(a.path || '.'));
            const entries = (r.entries || []).slice(0, 250);
            const lines = entries.map((e) => `${e.type === 'dir' ? 'd' : '-'} ${String(e.size || 0).padStart(8)} ${e.path}${e.type === 'dir' ? '/' : ''}`);
            recordFileOp({ op: 'list', path: r.path || '.', ok: true, entries: entries.length });
            return wrap(`Workspace ${r.path || '.'} (${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}):\n${lines.join('\n') || '(empty)'}`);
          } catch (e) { recordFileOp({ op: 'list', path: String(a.path || '.'), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_read': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          try {
            const lim = Math.min(Math.max(256, Number(a.limit) || 6000), 60000);
            const r = await fs.read(String(a.path || ''), { offset: Math.max(0, Number(a.offset) || 0), limit: lim });
            recordFileOp({ op: 'read', path: r.path, ok: true, bytes: r.readBytes });
            return wrap(`${r.path} | ${r.size} B | ${r.lines} lines | sha256=${r.sha256}${r.binary ? ' | BINARY' : ''}${r.truncated ? ` | truncated (offset=${r.offset}, read=${r.readBytes})` : ''}\n${r.binary ? '(binary content omitted)' : r.content}`);
          } catch (e) { recordFileOp({ op: 'read', path: String(a.path || ''), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_create': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          const path = String(a.path || '').trim();
          const content = a.content;
          if (!path || typeof content !== 'string') return toolError('path and string content are required');
          try {
            if (a.overwrite !== true) {
              let exists = false;
              try { await fs.read(path, { limit: 1 }); exists = true; } catch { exists = false; }
              if (exists) return toolError(`File already exists: ${path}. Use file_write or file_patch, or pass overwrite:true.`);
            }
            const r = await fs.write(path, content);
            recordFileOp({ op: 'create', path: r.path, ok: true, bytes: r.bytes, sha256: r.sha256 });
            return wrap(`Created ${r.path} (${r.bytes} bytes, sha256=${r.sha256}).`);
          } catch (e) { recordFileOp({ op: 'create', path, ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_write': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          if (!a.path || typeof a.content !== 'string') return toolError('path and string content are required');
          try {
            const r = await fs.write(String(a.path), a.content, { append: a.append === true });
            recordFileOp({ op: a.append ? 'append' : 'write', path: r.path, ok: true, bytes: r.bytes, sha256: r.sha256 });
            return wrap(`${a.append ? 'Appended' : 'Wrote'} ${r.path} (${r.bytes} bytes, total ${r.size}, sha256=${r.sha256}).`);
          } catch (e) { recordFileOp({ op: 'write', path: String(a.path || ''), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_patch': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          if (!a.path || typeof a.find !== 'string' || typeof a.replace !== 'string') return toolError('path, find and replace are required');
          try {
            const r = await fs.patch(String(a.path), a.find, a.replace, { all: a.all !== false });
            recordFileOp({ op: 'patch', path: r.path, ok: true, replacements: r.replacements, sha256: r.sha256 });
            return wrap(`Patched ${r.path}: ${r.replacements} replacement(s), size ${r.size} B, sha256=${r.sha256}.`);
          } catch (e) { recordFileOp({ op: 'patch', path: String(a.path || ''), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_delete': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          if (!a.path) return toolError('path is required');
          try {
            const r = await fs.delete(String(a.path), { recursive: a.recursive === true });
            recordFileOp({ op: 'delete', path: r.path, ok: true });
            return wrap(`Deleted ${r.path}.`);
          } catch (e) { recordFileOp({ op: 'delete', path: String(a.path || ''), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_mkdir': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          try {
            const r = await fs.mkdir(String(a.path || ''));
            recordFileOp({ op: 'mkdir', path: r.path, ok: true });
            return wrap(`Directory ready: ${r.path}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'file_move': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          try {
            const r = await fs.move(String(a.from || ''), String(a.to || ''));
            recordFileOp({ op: 'move', path: `${r.from} -> ${r.to}`, ok: true });
            return wrap(`Moved ${r.from} -> ${r.to}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'file_copy': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          try {
            const r = await fs.copy(String(a.from || ''), String(a.to || ''));
            recordFileOp({ op: 'copy', path: `${r.from} -> ${r.to}`, ok: true });
            return wrap(`Copied ${r.from} -> ${r.to}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'file_fetch': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          if (!a.url || !a.path) return toolError('url and path are required');
          try {
            const r = await fs.fetchUrl(String(a.url), String(a.path), { max_bytes: a.max_bytes });
            recordFileOp({ op: 'fetch', path: r.path, ok: true, bytes: r.bytes, sha256: r.sha256, url: r.url });
            return wrap(`Downloaded ${r.final_url || r.url}\n-> ${r.path} (${r.bytes} bytes, ${r.content_type || 'unknown type'}, sha256=${r.sha256})`);
          } catch (e) { recordFileOp({ op: 'fetch', path: String(a.path || ''), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'file_git_clone': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          if (!a.url || !a.dest) return toolError('url and dest are required');
          try {
            const r = await fs.gitClone(String(a.url), String(a.dest));
            recordFileOp({ op: 'git_clone', path: r.path, ok: Boolean(r.ok), url: r.url });
            return wrap(`git clone ${r.url} -> ${r.path} [${r.ok ? 'ok' : `exit ${r.exitCode}`}]\n${String(r.output || '').slice(0, 3000)}`);
          } catch (e) { recordFileOp({ op: 'git_clone', path: String(a.dest || ''), ok: false, error: String(e.message || e) }); return toolError(String(e.message || e)); }
        }
        case 'safe_harbor_prepare': {
          try {
            const { rec, gen } = await prepSafeHarbor(a.path);
            const lines = [
              `SAFE HARBOR PREPARED: ${rec.path} -> ${rec.safePath}`,
              `language: ${rec.language} | strategy: ${rec.strategy} | supported: ${rec.supported ? 'yes' : 'NO (manual review required)'}`,
              `blockedPatterns: ${(rec.blockedPatterns || []).map((x) => x.label).join(', ') || 'none detected statically'}`,
              ...(rec.notes || []).map((n) => `- ${n}`),
              'Next: Developer tests the safe copy with poc_test if needed; Code Reviewer must review and approve it with poc_review before Assessor/Validator run it. Never execute the original file.',
            ];
            return wrap(lines.join('\n'));
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'poc_requirements': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          if (!a.title || !a.requirements) return toolError('title and requirements are required');
          const title = String(a.title).trim().slice(0, 180);
          const cve = String(a.cve || '').trim().toUpperCase();
          const slug = (cve || title).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'poc';
          const path = String(a.path || `pocs/${slug}/requirements.md`).trim();
          const lines = [
            `# PoC Requirements: ${title}`, '',
            cve ? `- **CVE:** ${cve}` : '', a.target ? `- **Target/Component:** ${String(a.target).slice(0, 300)}` : '',
            `- **Created by:** ${agentRole.name} (${agentRole.id}) at ${new Date().toISOString()}`, '',
            '## Vulnerability / issue details', String(a.requirements).slice(0, 6000), '',
            '## Acceptance criteria', String(a.acceptance_criteria || 'Demonstrate the vulnerable behavior with a minimal, reproducible, observable marker/response matching the issue details; confirm affected version/trigger conditions and real impact without destructive actions.').slice(0, 3000), '',
            '## Safety & workflow constraints',
            '- Create/recreate the PoC in the Kali agent workspace only.',
            '- Run `safe_harbor_prepare` on the PoC; never execute the original.',
            '- Destructive local operations (delete/edit/rename/chmod) and destructive remote/shell operations must be blocked in the safe-harbor copy.',
            '- Code Reviewer must review match to the vulnerability details and approve with `poc_review` before Assessor/Validator run `poc_test` on the safe copy.',
            '- Assessor confirms the validated behavior with live HTTP/browser evidence before `submit_finding`.',
          ].filter(Boolean).join('\n');
          try {
            const r = await fs.write(path, lines);
            scan.pocRequirements = scan.pocRequirements || [];
            scan.pocRequirements.push({ id: newId('req'), path: r.path, title, cve, target: String(a.target || ''), agent: agentRole.id, at: new Date().toISOString() });
            recordFileOp({ op: 'requirements', path: r.path, ok: true, bytes: r.bytes });
            return wrap(`PoC requirements written to ${r.path} (${r.bytes} bytes).\nReviewers and Developer must follow this document; requirements are recorded on the assessment.`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'poc_test': {
          const fs = getFs();
          if (!fs) return toolError('Kali agent workspace is not available.');
          const rawPath = String(a.path || '').trim();
          if (!rawPath) return toolError('path is required');
          try {
            scan.pocs = scan.pocs || [];
            let rec = scan.pocs.find((p) => p.path === rawPath || p.safePath === rawPath);
            if (!rec) {
              const prep = await prepSafeHarbor(rawPath);
              rec = prep.rec;
            }
            if (!rec.safePath) throw new Error('No safe-harbor copy exists for this PoC. Run safe_harbor_prepare first.');
            const approved = (scan.pocReviews || []).some((r) => r.verdict === 'approved' && (r.path === rec.path || r.path === rec.safePath || r.safePath === rec.safePath));
            if (rec.supported === false && agentRole.id !== 'reviewer' && !approved) return toolError('Safe-harbor auto-rewrite is not supported for this language. Code Reviewer must approve manual safety review with poc_review before running.');
            if (agentRole.id !== 'developer' && !approved) return toolError('Code Reviewer approval is required before running this PoC. Ask the Reviewer to review and approve it with poc_review (verdict=approved).');
            const args = Array.isArray(a.args) ? a.args.map(String).slice(0, 20) : [];
            const res = await fs.exec(rec.safePath, { args, runner: a.runner ? String(a.runner) : undefined, timeoutMs: Math.min(Math.max(1000, Number(a.timeout_ms) || 60000), 120000) });
            const testRec = {
              id: newId('poc_test'), path: rec.path, safePath: rec.safePath, runner: res.runner, args,
              ok: Boolean(res.ok), exitCode: res.exitCode, timedOut: Boolean(res.timedOut), durationMs: res.durationMs,
              outputPreview: String(res.output || '').replace(/\s+/g, ' ').slice(0, 2000), at: new Date().toISOString(), agent: agentRole.id,
            };
            scan.pocTests = scan.pocTests || [];
            scan.pocTests.push(testRec);
            rec.lastTest = { ok: testRec.ok, exitCode: testRec.exitCode, timedOut: testRec.timedOut, at: testRec.at };
            recordFileOp({ op: 'poc_test', path: rec.safePath, ok: Boolean(res.ok), exitCode: res.exitCode });
            extras.log?.('info', `Safe-harbor PoC test (${agentRole.id}): ${rec.safePath} -> ${res.ok ? 'exit 0' : `exit ${res.exitCode}`} (${res.durationMs || 0}ms)`);
            return wrap(`SAFE-HARBOR POC TEST: ${rec.path}\nran: ${rec.safePath} (${res.runner || 'runner'}) | ${res.ok ? 'OK' : `exit ${res.exitCode}${res.timedOut ? ' TIMEOUT' : ''}`} | ${res.durationMs || 0}ms\n--- output ---\n${String(res.output || '(no output)').slice(0, 12000)}\n--- end ---\nReview output for validation markers; then confirm live impact with http_request/browser and call submit_finding with exact endpoint/path/marker evidence. Never run the original PoC.`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'poc_review': {
          if (agentRole.id !== 'reviewer') return toolError('Only the Code Reviewer agent can record a PoC review verdict.');
          const path = String(a.path || '').trim();
          const verdict = String(a.verdict || '').toLowerCase();
          if (!path) return toolError('path is required');
          if (!['approved', 'rejected', 'changes_requested'].includes(verdict)) return toolError('verdict must be approved, rejected or changes_requested');
          const fs = getFs();
          scan.pocs = scan.pocs || [];
          let rec = scan.pocs.find((p) => p.path === path || p.safePath === path);
          let safeInfo = null;
          if (fs) {
            try {
              const sp = rec?.safePath || safeCopyPath(path);
              const rd = await fs.read(sp, { limit: 4000 });
              safeInfo = { path: sp, size: rd.size, sha256: rd.sha256, preview: rd.content.slice(0, 1200) };
            } catch { safeInfo = null; }
          }
          if (!rec && safeInfo) { rec = { id: newId('poc'), path, safePath: safeInfo.path, createdAt: new Date().toISOString() }; scan.pocs.push(rec); }
          const review = {
            id: newId('rev'), path: rec?.path || path, safePath: rec?.safePath || safeCopyPath(path), verdict,
            vulnerability: String(a.vulnerability || '').slice(0, 300), match: String(a.match || '').slice(0, 2000),
            requirements: String(a.requirements || '').slice(0, 2000), issues: String(a.issues || '').slice(0, 2000),
            safeHarborOk: a.safe_harbor_ok === true, reviewer: agentRole.id, at: new Date().toISOString(),
          };
          scan.pocReviews = scan.pocReviews || [];
          scan.pocReviews.push(review);
          if (rec) {
            rec.review = { verdict, at: review.at, reviewer: review.reviewer };
            rec.approved = verdict === 'approved';
            if (verdict === 'approved') { rec.approvedAt = review.at; rec.approvedBy = review.reviewer; }
          }
          recordFileOp({ op: 'poc_review', path: rec?.safePath || path, ok: verdict === 'approved', verdict });
          extras.log?.('info', `PoC review (${verdict}): ${rec?.path || path}${review.issues ? ` - ${review.issues.slice(0, 160)}` : ''}`);
          return wrap(`REVIEW RECORDED (${verdict}) for ${rec?.path || path} [safe: ${rec?.safePath || safeCopyPath(path)}]\nVulnerability: ${review.vulnerability}\nMatch: ${review.match || 'n/a'}\nRequirements check: ${review.requirements || 'n/a'}\nSafe harbor OK: ${review.safeHarborOk ? 'yes' : 'no'}\nIssues: ${review.issues || 'none'}${verdict === 'approved' ? '\nApproved: Assessor/Validator may now run poc_test on the safe-harbor copy.' : ''}${safeInfo ? `\nSafe copy hash: ${safeInfo.sha256} (${safeInfo.size} B)` : ''}`);
        }
        case 'temp_mail': {
          const action = String(a.action || '').toLowerCase();
          if (!['create', 'list', 'read'].includes(action)) return toolError('action must be create, list or read');
          if (!extras.mailState) extras.mailState = {};
          try {
            if (action === 'create') {
              const box = await createTempMailbox();
              extras.mailState.last = box;
              extras.mailState.lastMessageId = '';
              extras.log?.('info', `Disposable test mailbox created: ${box.address} (inbox access stored for this assessment)`);
              return wrap(`Disposable test mailbox created:\naddress: ${box.address}\npassword: ${box.password}\nInbox access is stored for this assessment (no token needed in later calls). Use this address in registration forms; call temp_mail action=list with wait_seconds to poll for verification mail. Use ONLY for authorized test-account creation.`);
            }
            const box = extras.mailState.last;
            if (!box?.token) return toolError('No temp mailbox exists yet in this assessment. Call temp_mail with action=create first.');
            if (action === 'list') {
              const messages = await listTempInbox(box.token, { waitSeconds: a.wait_seconds });
              return wrap(`Inbox ${box.address} (${messages.length} message(s)):\n${messages.map((m) => `- id=${m.id} | from=${m.from} | subject=${m.subject} | intro=${m.intro} | ${m.createdAt}`).join('\n') || 'No messages yet.'}`);
            }
            const id = String(a.message_id || extras.mailState.lastMessageId || '').trim();
            if (!id) return toolError('message_id is required for action=read (run action=list first).');
            extras.mailState.lastMessageId = id;
            const msg = await readTempMessage(box.token, id);
            return wrap(`Mailbox ${box.address} — message ${msg.id}\nFrom: ${msg.from}\nSubject: ${msg.subject}\n\n${msg.text || msg.html}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'search_code': {
          const query = String(a.query || '');
          if (!query) return toolError('query is required');
          const maxResults = Math.min(Math.max(1, Number(a.maxResults) || 12), 30);
          const lines = [];
          let total = 0;
          if (a.regex) {
            let re;
            try { re = new RegExp(query, 'i'); } catch (e) { return toolError(`Invalid regex: ${e.message}`); }
            for (const s of scripts) {
              const split = (s.content || '').split('\n');
              for (let i = 0; i < split.length; i++) {
                if (re.test(split[i])) {
                  total++;
                  if (lines.length < maxResults) lines.push(`${s.id} | ${s.url} | L${i + 1} | ${split[i].trim().slice(0, 260)}`);
                }
              }
              if (total > 200) break;
            }
          } else {
            const needle = query.toLowerCase();
            for (const s of scripts) {
              const content = s.content || '';
              const lower = content.toLowerCase();
              let from = 0;
              while (lines.length < maxResults) {
                const idx = lower.indexOf(needle, from);
                if (idx < 0) break;
                total++;
                const line = lineIndexAt(content, idx);
                const lineStart = content.lastIndexOf('\n', idx - 1) + 1;
                const lineEnd = content.indexOf('\n', idx);
                const text = content.slice(lineStart, lineEnd < 0 ? content.length : lineEnd).trim().slice(0, 260);
                lines.push(`${s.id} | ${s.url} | L${line} | ${text}`);
                from = (lineEnd < 0 ? content.length : lineEnd) + 1;
              }
              if (lines.length >= maxResults) break;
            }
          }
          return wrap(`Matches: ${total} (showing ${lines.length})\n` + (lines.join('\n') || 'No matches found.'));
        }
        case 'read_script': {
          const key = String(a.script || '').trim();
          if (!key) return toolError('script is required');
          const s = scripts.find((x) => x.id === key) || scripts.find((x) => x.url === key) || scripts.find((x) => x.url.includes(key)) || scripts.find((x) => x.id === key.toLowerCase());
          if (!s) return toolError(`Script not found: ${key}. Use list_scripts.`);
          const all = (s.content || '').split('\n');
          const start = Math.min(Math.max(1, Number(a.startLine) || 1), Math.max(1, all.length));
          const end = Math.min(all.length, Math.max(start, Number(a.endLine) || start + 119), start + 159);
          const body = all.slice(start - 1, end).map((l, i) => `${start + i}| ${l.slice(0, 600)}`).join('\n');
          return wrap(`Script ${s.id} (${s.kind}, ${s.size} bytes, ${all.length} lines) ${s.url}\nLines ${start}-${end}:\n${body}`);
        }
        case 'list_scripts': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 30), 60);
          const list = scripts.filter((s) => !a.kind || s.kind === a.kind).slice(0, limit);
          return wrap(`Scripts (${scripts.length} total, showing ${list.length}):\n` + (list.map((s) => `${s.id} | ${s.kind} | ${s.size}B | ${s.lines} lines | ${s.url}`).join('\n') || 'none'));
        }
        case 'list_endpoints': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 30), 60);
          const filter = String(a.filter || '').toLowerCase();
          const list = (scan.endpoints || []).filter((e) => !filter || e.url.toLowerCase().includes(filter)).sort((x, y) => Number(y.interesting) - Number(x.interesting)).slice(0, limit);
          return wrap(`Endpoints (${(scan.endpoints || []).length} total, showing ${list.length}):\n` + (list.map((e) => `${e.method} ${e.kind} ${e.url}${e.tags?.length ? ` [${e.tags.join(',')}]` : ''} — ${e.sources?.[0]?.file || ''}:${e.sources?.[0]?.line || 0}`).join('\n') || 'none'));
        }
        case 'list_forms': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 15), 30);
          const filter = String(a.filter || '').toLowerCase();
          const list = (scan.forms || []).filter((f) => !filter || `${f.action} ${f.pageUrl} ${(f.inputs || []).map((i) => i.name).join(' ')}`.toLowerCase().includes(filter)).slice(0, limit);
          const body = list.map((f, i) => `form${i + 1} | ${f.method} ${f.action} | page=${f.pageUrl}${f.hasPassword ? ' | PASSWORD_FORM' : ''}\n  fields: ${(f.inputs || []).map((x) => `${x.name || '(unnamed)'}:${x.type}${x.hidden ? ':hidden' : ''}`).join(', ')}`).join('\n');
          return wrap(`Forms (${(scan.forms || []).length} total, showing ${list.length}):\n${body || 'none'}`);
        }
        case 'list_api_samples': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 12), 30);
          const filter = String(a.filter || '').toLowerCase();
          const list = (scan.apiSamples || []).filter((s) => !filter || `${s.method} ${s.url} ${s.status}`.toLowerCase().includes(filter)).slice(0, limit);
          const body = list.map((s) => {
            const req = s.requestBodyPreview ? `\n  request: ${String(s.requestBodyPreview).slice(0, 350)}` : '';
            const resp = s.responsePreview ? `\n  response(${s.responseSize || 0}B): ${String(s.responsePreview).replace(/\s+/g, ' ').slice(0, 480)}` : '';
            return `${s.id} | ${s.method} ${s.url} -> ${s.status} ${s.contentType || ''}${s.sameOrigin ? '' : ' [cross-origin]'}${req}${resp}`;
          }).join('\n');
          return wrap(`API samples observed in the browser (${(scan.apiSamples || []).length} total, showing ${list.length}):\n${body || 'none'}`);
        }
        case 'search_html': {
          const query = String(a.query || '');
          if (!query) return toolError('query is required');
          const maxResults = Math.min(Math.max(1, Number(a.maxResults) || 10), 25);
          const needle = query.toLowerCase();
          const out = [];
          for (const p of (scan.pages || [])) {
            const html = p.html || '';
            if (!html) continue;
            const lines = html.split('\n');
            for (let i = 0; i < lines.length && out.length < maxResults; i++) if (lines[i].toLowerCase().includes(needle)) out.push(`${p.url} | L${i + 1} | ${lines[i].trim().slice(0, 300)}`);
            if (out.length >= maxResults) break;
          }
          return wrap(`HTML matches (showing ${out.length}):\n${out.join('\n') || 'No matches found.'}`);
        }
        case 'add_scope':
        case 'remove_scope': {
          const input = Array.isArray(a.patterns)
            ? a.patterns
            : [a.pattern, a.scope, a.url, a.host, a.domain].filter((v) => v !== undefined && v !== null && String(v).trim());
          const meta = { agent: agentRole.id, source: `agent:${agentRole.id}`, reason: String(a.reason || a.note || '').slice(0, 400) };
          const res = name === 'add_scope'
            ? addScopePatterns(scan, input, meta)
            : removeScopePatterns(scan, input, meta);
          if (res.error) return toolError(res.error);
          extras.log?.(res.changed ? 'info' : 'warn', `Agent ${agentRole.id} ${name}: ${[...(res.added || []), ...(res.removed || []), ...(res.excluded || []), ...(res.unexcluded || [])].join(', ') || 'no change'}${meta.reason ? ` - ${meta.reason}` : ''}`);
          if (res.changed) emit?.('scope', { ...res, scopeChanges: (scan.scopeChanges || []).slice(-10), by: agentRole.id });
          extras.persist?.();
          return JSON.stringify(res);
        }
        case 'get_auth_context': {
          const auth = scan.authStatus || {};
          const am = scan.appMap || {};
          const cfg = scan.config?.auth || {};
          const out = [];
          out.push(`AUTHENTICATED: ${auth.ok ? 'YES — logged in; protected pages and APIs are available' : auth.configured ? 'NO — login configured but NOT confirmed' : 'NO — no credentials/login configured'}`);
          out.push(`mode=${auth.mode || 'none'}${auth.loginUrl ? ` loginUrl=${auth.loginUrl}` : ''}${auth.note ? ` note=${auth.note}` : ''}`);
          out.push(`ACTIVE READ-ONLY PROBES: ${cfg.allowProbes ? 'enabled' : 'disabled'} | used ${(scan.probes || []).length}/${extras.probeLimit || 12}`);
          out.push(`ACTIVE SCOPE INCLUDE: ${(scan.config?.scopeInclude || []).join(', ') || '(target host only)'}`);
          out.push(`ACTIVE SCOPE EXCLUDE: ${(scan.config?.scopeExclude || []).join(', ') || '(none)'}`);
          out.push('\nCOOKIES (values omitted):');
          for (const c of (scan.cookies || []).slice(0, 20)) out.push(`- ${c.name} domain=${c.domain} secure=${c.secure} httpOnly=${c.httpOnly} sameSite=${c.sameSite || 'unset'}`);
          if (!(scan.cookies || []).length) out.push('- none observed');
          out.push('\nSTORAGE TOKENS (masked):');
          let anyStorage = false;
          for (const area of ['localStorage', 'sessionStorage']) {
            for (const it of (scan.storage?.[area] || [])) {
              const v = String(it.value || '');
              if (!/token|auth|jwt|session|key|secret/i.test(it.key) && v.length < 24) continue;
              anyStorage = true;
              let claims = '';
              if (/^eyJ[\w-]+\.[\w-]+\.[\w-]+$/.test(v)) {
                try {
                  const p = JSON.parse(Buffer.from(v.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
                  claims = ` JWT claims={${Object.keys(p).slice(0, 8).map((k) => `${k}:${String(p[k]).slice(0, 24)}`).join(', ')}}`;
                } catch { }
              }
              out.push(`- ${area}.${it.key} = ${maskSecret(v)} (${v.length} chars)${claims}`);
            }
          }
          if (!anyStorage) out.push('- none observed');
          out.push('\nCLIENT-SIDE ROLE/ADMIN GUARDS:');
          for (const g of (am.roleGuards || []).slice(0, 8)) out.push(`- ${g.file}:${g.line} | ${g.snippet}`);
          if (!(am.roleGuards || []).length) out.push('- none detected');
          out.push('\nCLIENT-SIDE FEATURE/PLAN GATES:');
          for (const g of (am.featureGates || []).slice(0, 8)) out.push(`- ${g.file}:${g.line} | ${g.snippet}`);
          if (!(am.featureGates || []).length) out.push('- none detected');
          out.push('\nLOGIN FORMS:');
          for (const f of (am.loginForms || []).slice(0, 5)) out.push(`- ${f.method} ${f.action} fields=${(f.fields || []).join(',')}`);
          if (!(am.loginForms || []).length) out.push('- none detected');
          out.push('\nRECENT PROBES:');
          for (const p of (scan.probes || []).slice(-6)) out.push(`- GET ${p.url} -> ${p.status}${p.reason ? ` (${p.reason})` : ''}`);
          if (!(scan.probes || []).length) out.push('- none yet');
          return wrap(out.join('\n'));
        }
        case 'get_leads': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 12), 25);
          const list = (scan.leads || []).filter((l) => (!a.kind || l.kind === a.kind) && (!a.priority || l.priority === a.priority)).slice(0, limit);
          const body = list.map((l) => `id=${l.id} | ${l.priority} priority | ${l.kind} | ${l.title}\n  evidence: ${l.evidence?.file || ''}:${l.evidence?.line || 0}${l.evidence?.endpoint ? ` (${l.evidence.endpoint})` : ''}\n  description: ${String(l.description || '').slice(0, 320)}\n  suggested test: ${String(l.suggestedTest || '').slice(0, 320)}`).join('\n');
          return wrap(`Web/logic leads (${(scan.leads || []).length} total, showing ${list.length}):\n${body || 'none'}`);
        }
        case 'get_static_findings': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 25), 50);
          const list = (scan.findings || [])
            .filter((f) => !a.category || f.category === a.category)
            .filter((f) => !a.severity || f.severity === a.severity)
            .slice(0, limit);
          const body = list.map((f) => [
            `id=${f.id} | ${f.severity} | ${f.category}/${f.type || 'finding'} | [${f.validation?.state || 'unproven'}] | ${f.title}`,
            `  evidence: ${f.evidence?.file || ''}:${f.evidence?.line || 0}${f.evidence?.endpoint ? ` (${f.evidence.endpoint})` : ''}`,
            f.evidence?.snippet ? `  snippet: ${String(f.evidence.snippet).replace(/\s+/g, ' ').slice(0, 260)}` : '',
            f.validation?.note ? `  validation: ${f.validation.method || ''} — ${String(f.validation.note).slice(0, 200)}` : '',
          ].filter(Boolean).join('\n')).join('\n');
          return wrap(`Findings & candidates (showing ${list.length}; [unproven]/[failed] are NOT valid findings):\n${body || 'none'}`);
        }
        case 'post_blackboard': {
          const kind = ['insight', 'lead', 'chain', 'note'].includes(a.kind) ? a.kind : 'note';
          const text = String(a.text || '').trim().slice(0, 1200);
          if (!text) return toolError('text is required');
          const entry = { id: newId('bb'), agentId: agentRole.id, agentName: agentRole.name, color: agentRole.color, kind, text, severity: a.severity ? normalizeSeverity(a.severity) : '', relatedFindingId: a.relatedFindingId || '', createdAt: new Date().toISOString() };
          blackboard.push(entry);
          emit('blackboard', entry);
          return `Posted to blackboard (${kind}).`;
        }
        case 'read_blackboard': {
          const limit = Math.min(Math.max(1, Number(a.limit) || 30), 60);
          const list = blackboard.slice(-limit);
          const body = list.map((e) => `[${e.agentName}${e.kind ? ' / ' + e.kind : ''}] ${e.text}`).join('\n');
          return wrap(`Blackboard (${blackboard.length} entries, showing last ${list.length}):\n${body || 'empty'}`);
        }
        case 'oob_generate': {
          if (!extras.oob) return toolError('OOB/Interactsh is not available in this runtime. Ensure interactsh-client is installed and OOB is enabled in configuration.');
          const res = await extras.oob.generate({ label: String(a.label || '').slice(0, 120) });
          if (res.error) return toolError(res.error);
          extras.log?.('info', `OOB payload generated: ${res.url} (test=${res.test_id}, payload=${res.payload_id})`);
          emit?.('oob', { type: 'payload', ...res });
          return JSON.stringify({ ...res, note: 'Inject this URL into the target. Then call oob_poll with test_id/payload_id and wait_seconds. A matching interaction is required to confirm blind SSRF/OOB behavior.' });
        }
        case 'oob_poll': {
          if (!extras.oob) return toolError('OOB/Interactsh is not available in this runtime.');
          const res = await extras.oob.poll({
            payloadId: String(a.payload_id || a.payloadId || '').trim(),
            host: String(a.host || '').trim(),
            testId: String(a.test_id || a.testId || '').trim(),
            token: String(a.token || '').trim(),
            waitSeconds: a.wait_seconds,
          });
          const summary = {
            matched: Boolean(res.matched), result: res.result, waits_ms: res.waitedMs || 0, status: res.status,
            interactions: (res.interactions || []).map((ev) => ({ id: ev.id, protocol: ev.protocol, full_id: ev.fullId, remote_address: ev.remoteAddress, timestamp: ev.timestamp, qtype: ev.qType, request_preview: String(ev.rawRequest || '').slice(0, 1800), response_preview: String(ev.rawResponse || '').slice(0, 900) })),
            error: res.error || '',
          };
          if (res.matched) extras.log?.('info', `OOB interaction matched (${res.interactions.length} interaction(s)) - ${res.interactions.map((x) => x.protocol).join(', ')}`);
          return JSON.stringify({ ...summary, note: res.matched ? 'Matching OOB interaction observed. Treat as server-side callback evidence; include exact interaction details in submit_finding.' : res.result === 'infra_error' ? 'OOB infrastructure unavailable - this test is inconclusive, not a negative result.' : 'No matching OOB interaction observed within the wait window. Do NOT claim SSRF confirmation; record as unconfirmed/candidate and consider safe alternate payload variants.' });
        }
        case 'ssrf_test': {
          if (!extras.oob) return toolError('OOB/Interactsh is not available in this runtime. Ensure interactsh-client is installed and OOB is enabled in configuration.');
          if (!extras.httpRequest) return toolError('HTTP request client is not available for this scan.');
          const endpoint = String(a.url || a.endpoint || '').trim();
          if (!endpoint) return toolError('url is required');
          const location = String(a.location || 'query').toLowerCase();
          if (!['query', 'json', 'form', 'header', 'path'].includes(location)) return toolError('location must be one of query, json, form, header, path');
          const param = String(a.param || '').trim();
          if (['query', 'json', 'form', 'header'].includes(location) && !param) return toolError(`param is required for location=${location}`);
          const method = String(a.method || 'GET').toUpperCase();
          if (!/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(method)) return toolError('Invalid HTTP method');
          const reason = String(a.reason || 'SSRF OOB verification').slice(0, 220);
          const headersBase = a.headers && typeof a.headers === 'object' ? { ...a.headers } : {};
          const payload = await extras.oob.generate({ label: String(a.label || `${method} ${endpoint} ${param || location}`).slice(0, 120) });
          if (payload.error) return toolError(payload.error);
          const fill = (text) => String(text ?? '')
            .split('{oob}').join(payload.url)
            .split('{https}').join(payload.https_url)
            .split('{host}').join(payload.host)
            .split('{dns}').join(payload.dns_payload)
            .split('{token}').join(payload.path_token);
          const injectedValue = a.template ? fill(a.template) : payload.url;
          const summarize = (rec) => rec ? { method: rec.method, url: rec.url, status: rec.status, contentType: rec.contentType || '', location: rec.location || '', length: rec.length, bodyPreview: String(rec.bodyPreview || '').slice(0, 700), governor: rec.governor?.blocked ? rec.governor : undefined } : null;
          let baseline = null;
          if (a.baseline !== false) {
            try {
              const rec = await extras.httpRequest({ method, url: endpoint, headers: headersBase, body: a.body, contentType: a.content_type || a.contentType || '', reason: `SSRF baseline: ${reason}` });
              baseline = summarize(rec);
            } catch (e) {
              baseline = { error: String(e.message || e).slice(0, 240) };
            }
          }
          let url = endpoint;
          let headers = { ...headersBase };
          let body = a.body;
          let contentType = String(a.content_type || a.contentType || '');
          if (location === 'query') {
            try { const u = new URL(endpoint); u.searchParams.set(param, injectedValue); url = u.href; } catch { return toolError('Invalid target URL'); }
          } else if (location === 'json') {
            let obj = {};
            if (typeof body === 'string' && body.trim()) { try { obj = JSON.parse(body); } catch { return toolError('location=json requires a valid JSON string body or object'); } }
            else if (body && typeof body === 'object') obj = { ...body };
            obj[param] = injectedValue;
            body = JSON.stringify(obj);
            contentType = contentType || 'application/json';
          } else if (location === 'form') {
            const sp = new URLSearchParams(typeof body === 'string' ? body : (body && typeof body === 'object' ? Object.entries(body).map(([k, v]) => [k, String(v)]) : []));
            sp.set(param, injectedValue);
            body = sp.toString();
            contentType = contentType || 'application/x-www-form-urlencoded';
          } else if (location === 'header') {
            headers[param] = injectedValue;
          } else if (location === 'path') {
            if (!/FUZZ|\{oob\}|\{host\}|\{https\}|\{param\}/.test(endpoint)) return toolError('location=path requires the URL to contain FUZZ, {oob}, {host} or {param}');
            url = endpoint.replace(/FUZZ|\{oob\}|\{host\}|\{https\}|\{param\}/g, (m) => encodeURIComponent(m === '{https}' ? payload.https_url : m === '{host}' ? payload.host : injectedValue));
          }
          let injected = null;
          let requestError = '';
          try {
            const rec = await extras.httpRequest({ method, url, headers, body, contentType, reason: `SSRF OOB test: ${reason}` });
            injected = summarize(rec);
            try { const u = new URL(url); agentEvidence.push({ source: 'ssrf_test', method, path: u.pathname, url, status: rec.status }); } catch { }
            extras.log?.('info', `SSRF test request sent: ${method} ${url} -> HTTP ${rec.status} (payload ${payload.host})`);
          } catch (e) {
            requestError = String(e.message || e).slice(0, 300);
          }
          const polled = await extras.oob.poll({ payloadId: payload.payload_id, host: payload.host, testId: payload.test_id, token: payload.path_token, waitSeconds: a.wait_seconds });
          const first = polled.interactions?.[0] || null;
          const result = polled.matched ? 'confirmed' : (polled.result === 'infra_error' ? 'infra_error' : 'unconfirmed');
          const testRecord = {
            id: newId('ssrf'), oob_test_id: payload.test_id, endpoint, method, location, param,
            payload_id: payload.payload_id, payload_url: payload.url, payload_host: payload.host, path_token: payload.path_token,
            baseline, injected: injected || (requestError ? { error: requestError } : null),
            result, interactions: polled.interactions || [], interaction: first,
            wait_ms: polled.waitedMs || 0, reason, at: new Date().toISOString(), by: agentRole.id,
          };
          scan.ssrfTests = scan.ssrfTests || [];
          scan.ssrfTests.push(testRecord);
          if (extras.oob.tests) {
            const ot = extras.oob.tests.find((t) => t.test_id === payload.test_id);
            if (ot) { ot.result = result; ot.endpoint = endpoint; ot.param = param; ot.interaction_id = first?.id || ''; }
            try { extras.oob.syncScan?.(); } catch { }
          }
          const pub = { id: testRecord.id, oob_test_id: testRecord.oob_test_id, endpoint, method, location, param, payload_url: payload.url, result, interaction_count: (polled.interactions || []).length, at: testRecord.at };
          emit?.('ssrf_test', pub);
          const interactionOut = first ? { protocol: first.protocol, full_id: first.fullId, remote_address: first.remoteAddress, timestamp: first.timestamp, qtype: first.qType, raw_request: String(first.rawRequest || '').slice(0, 2400), raw_response: String(first.rawResponse || '').slice(0, 1200) } : null;
          return JSON.stringify({
            test_id: payload.test_id, ssrf_test_id: testRecord.id, result, confirmed: result === 'confirmed',
            endpoint, method, location, param, payload_url: payload.url, payload_host: payload.host,
            baseline, injected: testRecord.injected, request_error: requestError || undefined,
            interactions: (polled.interactions || []).map((ev) => ({ protocol: ev.protocol, full_id: ev.fullId, remote_address: ev.remoteAddress, timestamp: ev.timestamp, qtype: ev.qType })),
            interaction: interactionOut,
            wait_ms: polled.waitedMs || 0,
            note: result === 'confirmed'
              ? `CONFIRMED SSRF/OOB callback: matching Interactsh ${String(first?.protocol || '').toUpperCase()} interaction observed. Call submit_finding with verified:true, oob_test_id:"${payload.test_id}", the tested endpoint as evidence.endpoint, and a concrete impact statement.`
              : result === 'infra_error'
                ? 'Inconclusive: OOB infrastructure is unavailable. Do not treat as a negative result; report the infra limitation.'
                : 'No matching OOB callback observed within the wait window. This is NOT a confirmed SSRF; keep as unconfirmed/candidate and try a bounded alternate payload/encoding only if justified.',
          });
        }
        case 'http_request': {
          if (!extras.httpRequest) return toolError('HTTP request client is not available for this scan.');
          const target = String(a.url || '').trim();
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!target) return toolError('url is required');
          if (!reason) return toolError('reason is required — state why this request is made');
          const method = String(a.method || 'GET').toUpperCase();
          let reqHeaders = a.headers && typeof a.headers === 'object' ? { ...a.headers } : {};
          if (a.account) {
            if (!extras.browserSession?.requestSessionForAccount) return toolError('Account context support is unavailable in this runtime.');
            try {
              const sess = await extras.browserSession.requestSessionForAccount(String(a.account));
              reqHeaders = { ...(sess.headers || {}), ...reqHeaders };
              const hasCookie = Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'cookie');
              if (sess.cookie && !hasCookie) reqHeaders.cookie = sess.cookie;
            } catch (e) { return toolError(String(e.message || e)); }
          }
          try {
            const res = await extras.httpRequest({ method, url: target, headers: reqHeaders, body: a.body, contentType: a.content_type || a.contentType || '', reason });
            if (res.status >= 200 && res.status < 400) {
              let p = '';
              try { p = new URL(res.url).pathname; } catch { }
              agentEvidence.push({ source: 'http_request', method, path: p, url: res.url, status: res.status });
            }
            if (scan.goal) {
              const blocked = Boolean(res.governor?.blocked);
              recordGoalAttempt(scan, {
                agent: agentRole.id, criterionId: a.goal_criterion || a.criterion_id, route: res.url || target, method,
                payload: typeof a.body === 'string' ? a.body : (a.body ? JSON.stringify(a.body) : ''), status: res.status,
                outcome: blocked ? `${res.governor.blockType} block` : (res.deduped ? 'deduped cached response' : `HTTP ${res.status}`),
                blocked, blockType: res.governor?.blockType || '', evidence: String(res.bodyPreview || '').slice(0, 600), success: false,
              });
              if (blocked) {
                recordGoalBlocker(scan, { type: res.governor.blockType, route: res.url, evidence: `HTTP ${res.status}`, guidance: res.governor.guidance });
                extras.log?.('warn', `Request governor: ${res.governor.blockType} at ${res.url} - cooldown ${Math.ceil((res.governor.cooldownMs || 0) / 1000)}s; ${res.governor.guidance}`);
              }
              captureGoalText(scan, `${res.bodyPreview || ''} ${res.url || ''}`, `http_request:${method}`, agentRole.id);
            }
            const govNote = res.governor?.blocked ? `\nGOVERNOR: ${res.governor.blockType} block - cooldown ${Math.ceil((res.governor.cooldownMs || 0) / 1000)}s. ${res.governor.guidance}` : (res.deduped ? '\nGOVERNOR: identical GET/HEAD served from short-lived cache (not re-sent).' : '');
            return wrap(`HTTP ${res.method} ${res.url}\nstatus: ${res.status}\ncontent-type: ${res.contentType || 'n/a'}${res.location ? `\nlocation: ${res.location}` : ''}\nbytes: ${res.length}${govNote}\n\n${String(res.bodyPreview || '').slice(0, 4200)}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'http_get': {
          const target = String(a.url || '').trim();
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!target) return toolError('url is required');
          if (!reason) return toolError('reason is required — state the safe read-only verification purpose');
          if (!extras.probeGet) return toolError('Active read-only probing is not available for this scan.');
          try {
            const res = await extras.probeGet(target, reason);
            if (res.status >= 200 && res.status < 300) {
              let p = '';
              try { p = new URL(res.url).pathname; } catch { }
              agentEvidence.push({ source: 'http_get', path: p, url: res.url, status: res.status });
            }
            if (scan.goal) {
              const blocked = Boolean(res.governor?.blocked);
              recordGoalAttempt(scan, { agent: agentRole.id, criterionId: a.goal_criterion || a.criterion_id, route: res.url || target, method: 'GET', status: res.status, outcome: blocked ? `${res.governor.blockType} block` : `HTTP ${res.status}`, blocked, blockType: res.governor?.blockType || '', evidence: String(res.bodyPreview || '').slice(0, 500), success: false });
              if (blocked) recordGoalBlocker(scan, { type: res.governor.blockType, route: res.url, evidence: `HTTP ${res.status}`, guidance: res.governor.guidance });
              captureGoalText(scan, `${res.bodyPreview || ''} ${res.url || ''}`, 'http_get', agentRole.id);
            }
            const govNote = res.governor?.blocked ? `\nGOVERNOR: ${res.governor.blockType} block - cooldown ${Math.ceil((res.governor.cooldownMs || 0) / 1000)}s. ${res.governor.guidance}` : '';
            return wrap(`Read-only GET probe result:\nGET ${res.url}\nHTTP ${res.status}\ncontent-type: ${res.contentType || 'n/a'}\nbytes: ${res.length}${govNote}\n\n${String(res.bodyPreview || '').slice(0, 3200)}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'goal_status': {
          const g = ensureGoalState(scan);
          if (!g) return wrap('No explicit operator goal is configured for this assessment. Use standard assessment methodology.');
          const summary = goalProgressSummary(scan);
          return wrap(`${formatGoalForPrompt(scan)}\n\nPROGRESS: ${summary}\nRECENT ATTEMPTS:\n${goalAttemptSummary(scan) || '(none)'}`);
        }
        case 'record_exploit_attempt': {
          const g = ensureGoalState(scan);
          if (!g) return toolError('No explicit operator goal is configured for this scan.');
          const entry = recordGoalAttempt(scan, {
            agent: agentRole.id, criterionId: a.criterion_id || a.criterionId, route: a.route, method: a.method, payload: a.payload,
            status: a.status, outcome: a.outcome, blocked: a.blocked, blockType: a.block_type || a.blockType,
            evidence: a.evidence, artifact: a.artifact, success: a.success,
          });
          if (a.blocked) recordGoalBlocker(scan, { type: a.block_type || a.blockType || 'blocked', route: a.route, evidence: a.evidence || a.outcome, guidance: blockGuidance(a.block_type || a.blockType) });
          evaluateGoal(scan);
          return JSON.stringify({ status: 'recorded', attemptId: entry?.id || '', progress: goalProgressSummary(scan) });
        }
        case 'record_goal_proof': {
          const g = ensureGoalState(scan);
          if (!g) return toolError('No explicit operator goal is configured for this scan.');
          const proof = recordGoalProof(scan, {
            criterionId: a.criterion_id || a.criterionId, type: a.type || 'evidence', summary: a.summary, evidence: a.evidence, artifact: a.artifact,
            source: `agent:${agentRole.id}`, agent: agentRole.id,
          });
          captureGoalText(scan, `${a.summary || ''} ${a.evidence || ''}`, 'record_goal_proof', agentRole.id);
          evaluateGoal(scan);
          return JSON.stringify({ status: 'recorded', proofId: proof?.id || '', goalStatus: scan.goal?.status || '', progress: goalProgressSummary(scan) });
        }
        case 'browser_account': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan (enable Deep scan + a headless browser).');
          const action = String(a.action || 'list').toLowerCase();
          try {
            if (action === 'list') return JSON.stringify({ ...extras.browserSession.accountList?.(), configured: (scan.config?.accounts || []).map((x) => ({ label: x.label, role: x.role || '' })), note: 'Use use to switch active isolated browser context; define/login to create or authenticate an account; pass account to http_request to replay its headers/cookies.' });
            if (action === 'define') {
              const out = await extras.browserSession.defineAccount({ label: a.label || a.account, headers: a.headers || {}, cookies: a.cookies || a.cookie || '', role: a.role || '' });
              scan.config = scan.config || {};
              scan.config.accounts = Array.isArray(scan.config.accounts) ? scan.config.accounts : [];
              const label = String(a.label || a.account || '').trim();
              if (label) {
                const existing = scan.config.accounts.find((x) => x.label === label);
                const def = { label, role: String(a.role || ''), headers: a.headers && typeof a.headers === 'object' ? a.headers : {}, cookies: String(a.cookies || a.cookie || '') };
                if (existing) Object.assign(existing, def); else scan.config.accounts.push(def);
              }
              extras.log?.('info', `Browser account defined: ${label} (isolated context)`);
              return JSON.stringify({ ...out, note: 'Account defined with an isolated browser context. Use browser_account action=login or browser_* tools to authenticate; pass account to http_request.' });
            }
            if (action === 'use' || action === 'switch') {
              const out = await extras.browserSession.useAccount(String(a.account || a.label || 'default'));
              extras.log?.('info', `Browser identity switched to: ${out.activeAccount}`);
              return JSON.stringify(out);
            }
            if (action === 'login') {
              const label = String(a.account || a.label || 'default');
              const stored = (scan.config?.accounts || []).find((x) => x && x.label === label) || null;
              if (label !== 'default' && stored && (!extras.browserSession.accountDefs || !extras.browserSession.accountDefs.has(label))) {
                try { await extras.browserSession.defineAccount({ label, headers: stored.headers || {}, cookies: stored.cookies || '', role: stored.role || '' }); } catch { }
              }
              const out = await extras.browserSession.accountLogin({
                account: label,
                username: a.username || stored?.username || '',
                password: a.password || stored?.password || '',
                loginUrl: a.login_url || a.loginUrl || '',
                successUrlIncludes: a.success_url_includes || a.successUrlIncludes || '',
              });
              if (out.ok && label !== 'default') {
                try {
                  const sess = await extras.browserSession.requestSessionForAccount(label);
                  scan.config = scan.config || {};
                  scan.config.accounts = Array.isArray(scan.config.accounts) ? scan.config.accounts : [];
                  const existing = scan.config.accounts.find((x) => x.label === label);
                  const def = { label, role: a.role || existing?.role || 'test-account', headers: sess.headers || {}, cookies: sess.cookie || '' };
                  if (existing) Object.assign(existing, def); else scan.config.accounts.push(def);
                } catch { }
              }
              extras.log?.(out.ok ? 'info' : 'warn', `Browser account login (${label}): ${out.ok ? 'confirmed' : 'not confirmed'} at ${out.finalUrl}`);
              return JSON.stringify(out);
            }
            return toolError('action must be one of list, define, use, login');
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_session': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan (enable Deep scan + a headless browser).');
          const action = String(a.action || 'list').toLowerCase();
          try {
            if (action === 'list') return JSON.stringify({ activeAccount: extras.browserSession.activeAccount || 'default', states: extras.browserSession.listStates?.() || [], accounts: extras.browserSession.accountList?.()?.accounts || [] });
            if (action === 'save') return JSON.stringify(await extras.browserSession.saveState(String(a.name || 'default')));
            if (action === 'restore') return JSON.stringify(await extras.browserSession.restoreState(String(a.name || 'default')));
            if (action === 'har') return wrap(JSON.stringify(await extras.browserSession.exportHar(a.limit)));
            return toolError('action must be list, save, restore or har');
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_open': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan (enable Deep scan + a headless browser). Use http_get or captured evidence instead, and keep the candidate as a lead if you cannot prove it.');
          const url = String(a.url || '').trim();
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!url) return toolError('url is required');
          if (!reason) return toolError('reason is required — state what you are verifying in the browser');
          try {
            const out = await extras.browserSession.open(url, reason);
            const m = /^URL:\s*(\S+)/m.exec(String(out || ''));
            const sm = /^STATUS:\s*(\d+)/m.exec(String(out || ''));
            const status = sm ? Number(sm[1]) : 0;
            if (m && (!status || (status >= 200 && status < 400))) { try { agentEvidence.push({ source: 'browser_open', path: new URL(m[1]).pathname, url: m[1], status }); } catch { } }
            return wrap(out);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_snapshot': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan (enable Deep scan + a headless browser).');
          try { return wrap(await extras.browserSession.snapshot()); } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_click': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan (enable Deep scan + a headless browser).');
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!reason) return toolError('reason is required for browser_click');
          try {
            const out = await extras.browserSession.click({ ref: a.ref ? String(a.ref) : '', selector: a.selector ? String(a.selector) : '', reason });
            const m = /^URL:\s*(\S+)/m.exec(String(out || ''));
            if (m) { try { agentEvidence.push({ source: 'browser_click', path: new URL(m[1]).pathname, url: m[1] }); } catch { } }
            return wrap(out);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_type': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan.');
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!reason) return toolError('reason is required for browser_type');
          try {
            const out = await extras.browserSession.type({ ref: a.ref ? String(a.ref) : '', selector: a.selector ? String(a.selector) : '', text: a.text ?? '', clear: a.clear !== false, pressEnter: a.pressEnter === true, reason });
            const m = /^URL:\s*(\S+)/m.exec(String(out || ''));
            if (m) { try { agentEvidence.push({ source: 'browser_type', path: new URL(m[1]).pathname, url: m[1] }); } catch { } }
            return wrap(out);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_fill_form': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan.');
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!reason) return toolError('reason is required for browser_fill_form');
          if (!Array.isArray(a.fields) || !a.fields.length) return toolError('fields array is required');
          try {
            const out = await extras.browserSession.fillForm({ fields: a.fields, submitSelector: a.submit_selector ? String(a.submit_selector) : '', submitRef: a.submit_ref ? String(a.submit_ref) : '', pressEnter: a.pressEnter === true, reason });
            const m = /^URL:\s*(\S+)/m.exec(String(out || ''));
            if (m) { try { agentEvidence.push({ source: 'browser_fill_form', path: new URL(m[1]).pathname, url: m[1] }); } catch { } }
            return wrap(out);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_eval': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan.');
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!reason) return toolError('reason is required for browser_eval');
          try {
            const out = await extras.browserSession.eval({ expression: a.expression, reason });
            const m = /^URL:\s*(\S+)/m.exec(String(out || ''));
            if (m) { try { agentEvidence.push({ source: 'browser_eval', path: new URL(m[1]).pathname, url: m[1] }); } catch { } }
            return wrap(out);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_screenshot': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan (enable Deep scan + a headless browser).');
          try {
            const shot = await extras.browserSession.screenshot({ fullPage: a.full_page !== false, selector: a.selector ? String(a.selector) : '', reason: String(a.reason || '').slice(0, 220) });
            const id = newId('shot');
            const scanKey = String(scan.id || 'scan').replace(/[^A-Za-z0-9_-]/g, '_');
            const dir = path.join(ROOT, 'data', 'scans', scanKey, 'screenshots');
            fs.mkdirSync(dir, { recursive: true });
            const name = `${id}.png`;
            fs.writeFileSync(path.join(dir, name), shot.buffer);
            const rec = {
              id, name, url: `/api/scans/${encodeURIComponent(scan.id)}/screenshots/${encodeURIComponent(name)}`,
              pageUrl: shot.url || '', pageTitle: shot.title || '', bytes: shot.bytes || shot.buffer.length,
              fullPage: shot.fullPage !== false, selector: shot.selector || '', reason: String(a.reason || '').slice(0, 220),
              findingId: String(a.finding_id || '').slice(0, 80), caption: String(a.caption || '').slice(0, 300), at: new Date().toISOString(),
            };
            scan.screenshots = [...(scan.screenshots || []), rec].slice(-80);
            if (rec.findingId) {
              const hit = locateFinding(scan, rec.findingId);
              if (hit) hit.finding.screenshots = [...new Set([...(hit.finding.screenshots || []), id])];
              else rec.note = 'finding_id not found; screenshot stored on the assessment';
            }
            emit?.('screenshot', rec);
            return JSON.stringify({ status: 'captured', screenshot: rec });
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'browser_network': {
          if (!extras.browserSession) return toolError('Agent browser control is unavailable for this scan.');
          try { return wrap(await extras.browserSession.network({ limit: a.limit })); } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'shell_run': {
          if (!extras.shellRunner) return toolError('Shell execution is not available in this run.');
          const command = String(a.command || '').trim();
          if (!command) return toolError('command is required');
          const reason = String(a.reason || '').trim().slice(0, 220);
          try {
            const res = await extras.shellRunner.run({ command, cwd: a.cwd ? String(a.cwd) : undefined, timeoutMs: a.timeout_ms, shell: a.shell && a.shell !== 'default' ? String(a.shell) : undefined });
            const pub = { id: newId('sh'), kind: 'shell', command: command.slice(0, 800), cwd: res.cwd, shell: res.shell, ok: res.ok, exitCode: res.exitCode, timedOut: res.timedOut, durationMs: res.durationMs, outputPreview: String(res.output || '').replace(/\s+/g, ' ').slice(0, 900), reason, at: new Date().toISOString() };
            scan.shellRuns = scan.shellRuns || [];
            scan.shellRuns.push(pub);
            emit?.('shell_run', pub);
            extras.log?.(res.ok ? 'info' : 'warn', `Shell command (exit ${res.exitCode}${res.timedOut ? ', timeout' : ''}, ${res.durationMs}ms): ${command.replace(/\s+/g, ' ').slice(0, 160)}${reason ? ` — ${reason}` : ''}`);
            return wrap(`Shell result (${res.shell})\n$ ${command.slice(0, 1000)}\ncwd: ${res.cwd}\nexit: ${res.exitCode}${res.timedOut ? ' (TIMED OUT)' : ''} · ${res.durationMs}ms${res.truncated ? ' · output truncated' : ''}\n\n${String(res.output || '(no output)').slice(0, 9000)}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'tool_install': {
          if (!extras.shellRunner) return toolError('Package installation is not available in this run.');
          const reason = String(a.reason || '').trim().slice(0, 220);
          try {
            const res = await extras.shellRunner.install({ packages: a.packages, manager: a.manager, reason });
            const pub = { id: newId('sh'), kind: 'install', command: res.commandPreview, cwd: extras.shellRunner.cwd, shell: extras.shellRunner._shellLabel?.() || '', ok: res.ok, exitCode: res.exitCode, timedOut: res.timedOut, durationMs: res.durationMs, outputPreview: String(res.output || '').replace(/\s+/g, ' ').slice(0, 900), manager: res.manager, packages: res.packages, reason, at: new Date().toISOString() };
            scan.shellRuns = scan.shellRuns || [];
            scan.shellRuns.push(pub);
            emit?.('shell_run', pub);
            extras.log?.(res.ok ? 'info' : 'warn', `Tool install (${res.manager}): ${res.packages.join(' ')} → ${res.ok ? 'ok' : `exit ${res.exitCode}`} (${res.durationMs}ms)`);
            return wrap(`Install result (${res.manager}): ${res.packages.join(', ')}\n$ ${res.commandPreview}\nexit: ${res.exitCode}${res.timedOut ? ' (TIMED OUT)' : ''} · ${res.durationMs}ms\n\n${String(res.output || '(no output)').slice(0, 8000)}\n\nVerify with shell_run (e.g. "command -v <binary>" or "<binary> --version") or tool_list for the Kali sandbox.`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'asset_orchestration': {
          try { ensureExplorationGraph(scan, !scan.graph); } catch { }
          return wrap(graphPlanningSummary(scan, Math.min(Math.max(1, Number(a.limit) || 20), 40)));
        }
        case 'exploration_graph': {
          let g = scan.graph;
          try { g = ensureExplorationGraph(scan, !g); } catch { }
          if (!g || !Array.isArray(g.nodes)) return toolError('Exploration graph is not available yet.');
          const typeFilter = String(a.type || '').trim().toLowerCase();
          const query = String(a.query || '').trim().toLowerCase();
          const lim = Math.min(Math.max(1, Number(a.limit) || 40), 120);
          const matchNodes = (g.nodes || []).filter((n) => (!typeFilter || n.type === typeFilter) && (!query || `${n.type} ${n.label} ${n.url || ''} ${n.key || ''} ${n.result || ''}`.toLowerCase().includes(query))).slice(0, lim);
          const ids = new Set(matchNodes.map((n) => n.id));
          const edges = (g.edges || []).filter((e) => ids.has(e.from) || ids.has(e.to)).slice(0, lim * 3);
          const lines = [graphSummaryText(g, 10), '', `Matched ${matchNodes.length} node(s)${typeFilter ? ` of type=${typeFilter}` : ''}${query ? ` query="${query}"` : ''}:`];
          for (const n of matchNodes) lines.push(`- ${n.id} | ${n.type} | ${n.label}${n.result ? ` | result=${n.result}` : ''}${n.severity ? ` | sev=${n.severity}` : ''}${n.url ? ` | ${n.url}` : ''}`);
          if (edges.length) {
            lines.push('', 'Relationships:');
            for (const e of edges) lines.push(`- ${e.from} -[${e.type}]-> ${e.to}`);
          }
          return wrap(lines.join('\n'));
        }
        case 'import_tool_output': {
          const tool = String(a.tool || '').trim();
          const output = String(a.output || '');
          if (!tool || !output.trim()) return toolError('tool and output are required');
          const target = String(a.target || scan.config?.target || scan.target || '').trim();
          const res = ingestScannerOutput(scan, { tool, output, target, reason: String(a.reason || '').slice(0, 200), toolRunId: String(a.tool_run_id || a.toolRunId || '').slice(0, 80) });
          if (res.addedEndpoints) emit?.('endpoints', scan.endpoints);
          if (res.addedLeads) emit?.('leads', scan.leads);
          emit?.('stats', scan.stats);
          extras.log?.('info', `Imported ${tool} output (${res.format}): +${res.addedEndpoints} endpoint(s), +${res.addedLeads} lead(s); totals endpoints=${res.totalEndpoints}, leads=${res.totalLeads}.`);
          return JSON.stringify({ ...res, note: 'Parsed into structured endpoints/leads. Scanner matches are NOT valid findings until verified live with concrete impact.' });
        }
        case 'wordlist_list': {
          const localRoot = path.join(ROOT, 'wordlists');
          const localLists = [];
          for (const [dir, label] of [['artex', 'ARTEX curated'], ['seclists-small', 'ARTEX-pinned SecLists small tier']]) {
            const base = path.join(localRoot, dir);
            try {
              for (const name of fs.readdirSync(base).filter((n) => /\.(txt|lst)$/i.test(n) && n.toLowerCase() !== 'manifest.txt').sort()) {
                const full = path.join(base, name);
                const st = fs.statSync(full);
                let lines = null;
                if (st.size <= 2 * 1024 * 1024) {
                  try { lines = fs.readFileSync(full, 'utf8').split(/\r?\n/).filter((l) => l && !l.startsWith('#')).length; } catch { lines = null; }
                }
                localLists.push({ name, path: full, relpath: `wordlists/${dir}/${name}`, root: 'harness', family: label, size: st.size, lines });
              }
            } catch { }
          }
          let remote = { ok: false, wordlists: [] };
          if (extras.toolRunner?.configured) {
            try { remote = await extras.toolRunner.listWordlists(); } catch (e) { remote = { ok: false, error: String(e.message || e), wordlists: [] }; }
          }
          const describe = (w) => {
            const rel = String(w.relpath || w.name || '');
            const name = String(w.name || '');
            if (rel.endsWith('upstream/content.txt') || rel.includes('seclists-small/content.txt')) return 'ARTEX-pinned merged SecLists/Assetnote/Jhaddix content list (small tier) - deeper path discovery';
            if (rel.endsWith('upstream/api.txt') || rel.includes('seclists-small/api.txt')) return 'ARTEX-pinned merged SecLists/API wordlists (small tier) - API path discovery';
            if (rel.endsWith('upstream/dns.txt') || rel.includes('seclists-small/dns.txt')) return 'ARTEX-pinned merged SecLists top-5000 DNS/subdomain list - vhost/subdomain discovery';
            if (rel.endsWith('upstream/params.txt') || rel.includes('seclists-small/params.txt')) return 'ARTEX-pinned merged SecLists burp-parameter-names list - parameter discovery';
            if (name === 'common.txt') return 'ARTEX curated web path/content list (391) - first-pass content discovery';
            if (name === 'api.txt') return 'ARTEX curated API segments list (964) - first-pass API path discovery';
            if (name === 'subdomains.txt') return 'ARTEX curated subdomain/vhost list (453) - vhost host-header fuzzing';
            if (name === 'params.txt') return 'ARTEX curated parameter-name list (949) - GET parameter discovery';
            if (name === 'backup.txt') return 'small backup-file suffix list - targeted backup discovery';
            return 'wordlist';
          };
          const fmt = (w) => `- ${w.path} | ${w.lines ?? '?'} entries | ${w.size ?? '?'} bytes | ${describe(w)}`;
          const lines = [];
          lines.push('WORDLISTS AVAILABLE');
          if (remote.ok && remote.wordlists?.length) {
            lines.push('Kali (/opt/wordlists and /usr/share/seclists):');
            for (const w of remote.wordlists.slice(0, 80)) lines.push(fmt(w));
          } else {
            lines.push(`Kali wordlist inventory unavailable${remote.error ? ` (${remote.error})` : ''}.`);
          }
          if (localLists.length) {
            lines.push('\nLocal harness copies (use with shell_run/custom scripts):');
            for (const w of localLists.slice(0, 40)) lines.push(fmt(w));
          }
          lines.push('\nRECOMMENDED USE (match list to tool option; do not mix list types):');
          lines.push('- Path/content discovery: tool_run ffuf or gobuster/feroxbuster/dirsearch/wfuzz, options {"wordlist":"common"} first pass, then {"wordlist":"seclists-content"} only if deeper coverage is justified. ffuf appends /FUZZ to the URL path.');
          lines.push('- API discovery: tool_run ffuf on the API base path with {"wordlist":"api"} first, then {"wordlist":"seclists-api"}. Add -e .json behavior by probing extension paths or use arjun for parameters.');
          lines.push('- Vhost/subdomain host-header discovery: tool_run ffuf_vhost with {"wordlist":"subdomains"} first, then {"wordlist":"seclists-dns"}. Verify hits with http_request/browser (Host header or resolved host) and ensure the host is in scope.');
          lines.push('- Parameter discovery: tool_run ffuf_params with {"wordlist":"params"} first, then {"wordlist":"seclists-params"}, or tool_run arjun for GET/POST parameter mining. Verify candidates with http_request.');
          lines.push('- Use wordlist_list/tool_list before scanning; run curated lists first, keep rates low (built-in 5 req/s), stay inside scope, and treat wordlist entries as untrusted data. Active scanners require activeTools permission and consume the tool budget.');
          return wrap(lines.join('\n'));
        }
        case 'tool_list': {
          if (!extras.toolRunner) {
            const locals = ['nmap', 'whatweb', 'nuclei', 'ffuf', 'dalfox', 'sqlmap', 'nikto', 'dig', 'katana', 'curl', 'python', 'python3', 'node', 'git', 'jq'].filter((b) => binaryOnPath(b));
            return wrap(`Kali sandbox tool runner is not configured for this scan. Local shell binaries detected on this machine: ${locals.join(', ') || 'none'}. You can run any installed binary with shell_run and install missing ones with tool_install.`);
          }
          try {
            const cat = await extras.toolRunner.catalogStatus();
            const lines = cat.map((t) => `- ${t.id} | ${t.category} | risk=${t.risk}${t.risk === 'active' && !t.allowedByPolicy ? ' (DISABLED by scan policy)' : ''} | ${t.available ? 'available' : 'unavailable'} | target=${t.category === 'recon' && ['nmap', 'dig'].includes(t.id) ? 'host' : 'url'} | ${t.title} — ${t.description}${Object.keys(t.options || {}).length ? `\n    options: ${Object.entries(t.options).map(([k, v]) => `${k}=${v.values ? `[${v.values.filter(Boolean).join('|')}]` : `${v.type}${v.min !== undefined ? `(${v.min}..${v.max})` : ''}`}${v.default !== undefined && v.default !== '' ? ` default=${v.default}` : ''}`).join(', ')}` : ''}`);
            return wrap(`Kali sandbox tools (configured=${extras.toolRunner.configured}; activeTools=${extras.toolRunner.activeTools}; remaining runs=${extras.toolRunner.remaining}):\n${lines.join('\n')}\n\nMissing binaries can be installed with tool_install or run via shell_run.`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'tool_run': {
          if (!extras.toolRunner) return toolError('Kali tool runner is not available for this scan.');
          const tool = String(a.tool || '').trim();
          const target = String(a.target || '').trim();
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!tool || !target) return toolError('tool and target are required');
          if (!reason) return toolError('reason is required — explain what this scan verifies');
          try {
            const res = await extras.toolRunner.run({ tool, target, options: a.options || {}, reason });
            const pub = { id: newId('tr'), tool: res.tool, title: res.title, target: res.target, argvPreview: res.argvPreview, ok: res.ok, exitCode: res.exitCode, timedOut: res.timedOut, durationMs: res.durationMs, outputPreview: res.outputPreview, reason: res.reason, at: res.at };
            scan.toolRuns = scan.toolRuns || [];
            scan.toolRuns.push(pub);
            let imported = { addedEndpoints: 0, addedLeads: 0, format: 'none', parsedEndpoints: 0, parsedLeads: 0 };
            if (res.output) {
              try {
                imported = ingestScannerOutput(scan, { tool: res.tool, output: res.output, target: res.target, toolRunId: pub.id, reason: res.reason });
                if (imported.addedEndpoints) emit?.('endpoints', scan.endpoints);
                if (imported.addedLeads) emit?.('leads', scan.leads);
                if (imported.addedEndpoints || imported.addedLeads) emit?.('stats', scan.stats);
              } catch (e) { extras.log?.('warn', `Tool output import failed for ${res.tool}: ${String(e.message || e).slice(0, 160)}`); }
            }
            emit?.('tool_run', pub);
            extras.log?.('info', `Kali tool ${res.tool}: ${res.target} -> ${res.ok ? 'ok' : 'exit ' + res.exitCode} (${res.durationMs}ms, ${res.output.length} chars) - ${res.reason || 'verification'}${imported.addedEndpoints || imported.addedLeads ? `; imported +${imported.addedEndpoints} endpoint(s), +${imported.addedLeads} lead(s)` : ''}`);
            return wrap(`Kali tool result: ${res.title} (${res.tool})\n$ ${res.argvPreview}\ntarget: ${res.target}\nexit: ${res.exitCode}${res.timedOut ? ' (TIMED OUT)' : ''} | ${res.durationMs}ms | ${res.output.length} output chars\nstructured import: ${imported.addedEndpoints} new endpoint(s), ${imported.addedLeads} new lead(s) (format=${imported.format})\n\n${res.output.slice(0, 4200)}`);
          } catch (e) { return toolError(String(e.message || e)); }
        }
        case 'request_more_capacity': {
          if (agentRole.id !== 'coordinator') return toolError('Only the Coordinator can allocate more capacity.');
          const reason = String(a.reason || '').trim().slice(0, 220);
          if (!reason) return toolError('reason is required');
          const inc = (v, max) => Math.max(0, Math.min(max, Math.trunc(Number(v) || 0)));
          const req = {
            tool_runs: inc(a.tool_runs, 40),
            browser_actions: inc(a.browser_actions, 120),
            shell_runs: inc(a.shell_runs, 200),
            http_requests: inc(a.http_requests, 300),
            probe_limit: inc(a.probe_limit, 100),
            llm_calls: inc(a.llm_calls, 120),
          };
          if (!Object.values(req).some((n) => n > 0)) return toolError('Request at least one positive increment.');
          let applied = {};
          try {
            if (extras.allocateCapacity) applied = extras.allocateCapacity(req) || {};
          } catch (e) { return toolError(String(e.message || e)); }
          if (req.llm_calls && extras.swarmBudget) {
            extras.swarmBudget.max = Math.min(extras.swarmBudget.max + req.llm_calls, 500);
            applied.llm_calls = { added: req.llm_calls, limit: extras.swarmBudget.max, remaining: Math.max(0, extras.swarmBudget.max - extras.swarmBudget.used) };
          }
          const entry = { id: newId('cap'), at: new Date().toISOString(), by: agentRole.id, requested: req, applied, reason };
          scan.capacityAdjustments = scan.capacityAdjustments || [];
          scan.capacityAdjustments.push(entry);
          emit?.('capacity', entry);
          extras.log?.('info', `Capacity extended by Coordinator: ${Object.entries(req).filter(([, v]) => v > 0).map(([k, v]) => `${k}+${v}`).join(', ')} — ${reason}`);
          return JSON.stringify({ status: 'extended', applied, note: 'Budgets are increased; continue with concrete tests.' });
        }
        case 'submit_finding': {
          if (!a.title || !a.summary || !a.category) return toolError('title, category and summary are required');
          const parentId = String(a.parent_finding_id || a.parentFindingId || '').trim();
          if (parentId) {
            const ph = locateFinding(scan, parentId);
            if (!ph) return toolError(`Parent finding '${parentId}' not found.`);
            if (!isValidFinding(ph.finding)) return toolError('Parent finding must already be confirmed/valid before attaching derived impact.');
            const parent = ph.finding;
            const derivedImpact = String(a.impact || a.summary || '').trim().slice(0, 2000);
            if (derivedImpact) parent.impact = [parent.impact, `Derived impact: ${derivedImpact}`].filter(Boolean).join(' ').slice(0, 4000);
            parent.poc = [parent.poc, a.poc ? `Derived proof: ${String(a.poc).slice(0, 1200)}` : ''].filter(Boolean).join('\n\n').slice(0, 5000);
            parent.tags = [...new Set([...(parent.tags || []), 'has-derived-impact', 'derived-from:' + parent.id])];
            parent.references = [...new Set([...(parent.references || []), ...(Array.isArray(a.references) ? a.references : [])])].slice(0, 20);
            parent.occurrencesList = [...(parent.occurrencesList || []), { endpoint: String(a.evidence?.endpoint || a.evidence?.file || '').slice(0, 300), note: String(a.title || '').slice(0, 160), at: new Date().toISOString() }].slice(-30);
            parent.updatedAt = new Date().toISOString();
            parent.updatedBy = agentRole.id;
            emit?.('finding_update', parent);
            extras.log?.('info', `Derived impact attached to existing finding ${parent.id} by ${agentRole.id}: ${String(a.title || '').slice(0, 120)} (not counted separately).`);
            return JSON.stringify({ status: 'attached', parent_id: parent.id, parent_title: parent.title, note: 'Attached as derived impact/chain evidence to the parent finding; not counted as a separate vulnerability.' });
          }
          const category = FINDING_CATEGORIES.includes(a.category) ? a.category : 'config';
          const severity = normalizeSeverity(a.severity);
          const evidence = { ...(a.evidence || {}) };
          if (!evidence.file) evidence.file = scan.config?.target || scan.target || '';
          const claimedVerified = a.verified === true;
          const hasImpact = String(a.impact || '').trim().length >= 10;
          const evText = [evidence.endpoint, evidence.file, evidence.snippet, a.title, a.summary, a.poc].filter(Boolean).join(' ');
          const proofBinding = selectProofMatch({ scan, agentEvidence, evidence, requestEvidence: a.request_evidence || a.requestEvidence || null });
          const matched = proofBinding.matched;
          const citedPath = proofBinding.citedPath;
          const recordedMatches = proofBinding.recordedMatches || [];
          const recordedBad = recordedMatches.length > 0 && recordedMatches.every((r) => Number(r.status) >= 400);
          const oobTestId = String(a.oob_test_id || a.oobTestId || evidence.oob_test_id || '').trim();
          const oobRecord = oobTestId ? (scan.ssrfTests || []).find((t) => t && (t.oob_test_id === oobTestId || t.id === oobTestId || t.test_id === oobTestId)) : null;
          const oobInteraction = oobRecord && oobRecord.result === 'confirmed' ? (oobRecord.interaction || (oobRecord.interactions || [])[0] || null) : null;
          const oobEndpointPath = oobRecord ? parsePath(oobRecord.endpoint || '') : '';
          const oobPathMatch = Boolean(oobInteraction) && (!citedPath || !oobEndpointPath || citedPath === oobEndpointPath || String(oobRecord.endpoint || '').includes(citedPath));
          const oobOk = claimedVerified && hasImpact && Boolean(oobInteraction) && oobPathMatch;
          const oobValidation = oobOk ? {
            state: 'confirmed', method: 'oob-interactsh',
            note: `Confirmed via Interactsh ${String(oobInteraction.protocol || 'oob').toUpperCase()} interaction from ${oobInteraction.remoteAddress || 'remote host'} at ${oobInteraction.timestamp || ''} for payload ${oobRecord.payload_host}.`,
            canary: oobRecord.payload_url, pocUrl: oobRecord.endpoint, payload: oobRecord.payload_url,
            oob: {
              testId: oobTestId, protocol: oobInteraction.protocol, fullId: oobInteraction.fullId,
              remoteAddress: oobInteraction.remoteAddress, timestamp: oobInteraction.timestamp, qType: oobInteraction.qType,
              payloadUrl: oobRecord.payload_url, payloadHost: oobRecord.payload_host,
              endpoint: oobRecord.endpoint, method: oobRecord.method, location: oobRecord.location, param: oobRecord.param,
              rawRequest: String(oobInteraction.rawRequest || '').slice(0, 4000), rawResponse: String(oobInteraction.rawResponse || '').slice(0, 2000),
            },
          } : null;
          const verifiedOk = oobOk || (claimedVerified && Boolean(matched) && hasImpact && !recordedBad);
          const validation = oobValidation || (verifiedOk
            ? { state: 'confirmed', method: `agent-${matched.source}`, note: `Agent verified with a successful ${matched.source} call${matched.method ? ` (${matched.method})` : ''} to ${matched.path}${matched.status ? ` (HTTP ${matched.status})` : ''} and provided an impact statement.`, proof: { source: matched.source, path: matched.path, method: matched.method || '', status: matched.status ?? null, requestId: matched.recordId || '', bound: true } }
            : { state: 'unproven', method: 'agent-submission', note: oobTestId && !oobOk ? `OOB test '${oobTestId}' is not a confirmed matching callback for this endpoint - kept as a CANDIDATE.` : recordedBad ? `Recorded evidence for ${citedPath} returned HTTP ${[...new Set(recordedMatches.map((r) => r.status))].join('/')} - kept as a CANDIDATE; fix the PoC URL or delete it as a false positive.` : claimedVerified && matched && !hasImpact ? 'Agent marked verified, but no concrete impact statement was provided - kept as a CANDIDATE, not a valid finding.' : claimedVerified ? 'Agent marked verified, but no matching successful http_request/http_get/browser action was recorded for the cited endpoint - kept as a CANDIDATE, not a valid finding.' : 'Agent-submitted without an executed matching PoC/probe - kept as a CANDIDATE until verified.' });
          const cvss = a.cvss_vector ? { score: Number(a.cvss_score) || 5, vector: String(a.cvss_vector) } : (a.cvss_score ? { score: Number(a.cvss_score), vector: cvssFor(category).vector } : undefined);
          const skillId = String(a.skillId || '').trim();
          if (skillId) {
            const v = validateWithSkill(skillId, { title: a.title, category, type: `agent-${agentRole.id}`, severity, summary: a.summary, impact: a.impact || '', suggestedTest: a.poc || '', poc: a.poc || '', tags: Array.isArray(a.tags) ? a.tags : [], evidence, validation: { state: verifiedOk ? 'confirmed' : 'unproven' } }, scan, { mode: verifiedOk ? 'finding' : 'candidate' });
            if (!v.ok) return toolError(`skill_validate failed for '${skillId}': ${v.errors.join('; ')}. Satisfy the skill evidence/proof checks before submitting.`);
            scan.skillUsage = scan.skillUsage || [];
            if (!scan.skillUsage.some((x) => x.skillId === skillId && x.agent === agentRole.id && x.validated)) scan.skillUsage.push({ skillId, agent: agentRole.id, validated: true, at: new Date().toISOString() });
          }
          const finding = makeFinding({
            title: String(a.title).slice(0, 200), category, type: `agent-${agentRole.id}`, severity,
            confidence: verifiedOk ? 'confirmed' : (['high', 'medium', 'low'].includes(a.confidence) ? a.confidence : 'medium'),
            verified: verifiedOk, validation, cwe: a.cwe || '', cvss,
            summary: String(a.summary).slice(0, 4000), impact: String(a.impact || '').slice(0, 3000),
            evidence: { file: evidence.file || '', line: Number(evidence.line) || 0, snippet: String(evidence.snippet || '').slice(0, 3000), source: evidence.source || '', sink: evidence.sink || '', endpoint: evidence.endpoint || '', value: evidence.value ? String(evidence.value).slice(0, 2000) : '' },
            poc: String(a.poc || '').slice(0, 3000), remediation: String(a.remediation || '').slice(0, 3000),
            stepsToReproduce: Array.isArray(a.steps_to_reproduce) ? a.steps_to_reproduce.map(String).slice(0, 20) : (a.steps_to_reproduce ? String(a.steps_to_reproduce).slice(0, 4000) : ''),
            detectionMethodology: a.detection_methodology ? String(a.detection_methodology).slice(0, 4000) : '',
            requestEvidence: a.request_evidence && typeof a.request_evidence === 'object' ? a.request_evidence : null,
            responseEvidence: a.response_evidence && typeof a.response_evidence === 'object' ? a.response_evidence : null,
            screenshots: Array.isArray(a.screenshot_ids) ? a.screenshot_ids.map(String).filter((id) => (scan.screenshots || []).some((s) => s.id === id)).slice(0, 12) : [],
            references: Array.isArray(a.references) ? a.references.slice(0, 8).map(String) : [],
            bounty: a.priority ? { priority: a.priority } : undefined,
            tags: [...new Set(['agent-submitted', ...(oobOk ? ['oob-interactsh', 'ssrf'] : []), agentRole.id, ...(skillId ? [`skill:${skillId}`] : [])])], source: `agent:${agentRole.id}`, agent: agentRole.id,
            llm: { agent: agentRole.id, agentName: agentRole.name, rationale: String(a.summary).slice(0, 500) },
          });
          if (a.priority) {
            const prioToSev = { P1: 'critical', P2: 'high', P3: 'medium', P4: 'low', P5: 'info' };
            if (!a.severity) finding.severity = prioToSev[a.priority] || finding.severity;
            finding.bounty = { ...bountyFor(finding.severity, finding.category), priority: a.priority };
          }
          const res = addFinding(finding);
          const stateNow = res.finding?.validation?.state || validation.state;
          return JSON.stringify({
            status: res.merged ? 'merged' : 'accepted', id: res.finding.id, validation: stateNow,
            valid_finding: stateNow === 'confirmed',
            note: verifiedOk ? (res.merged ? 'Merged and verified against an existing finding.' : 'Verified finding added to the report.') : `Stored as a CANDIDATE (${stateNow}) — NOT counted as a valid finding. Prove it with a matching successful http_request/http_get/browser action and set verified:true, or leave it as a candidate.`,
          });
        }
        default:
          return toolError(`Unknown tool: ${name}`);
      }
    },
  };
}

const BASE_TOOL_SCHEMA_COUNT = TOOL_SCHEMAS.length;
const BASE_TOOL_NAMES = new Set(TOOL_SCHEMAS.map((t) => t.name));
let loadedPluginToolNames = [];
let pluginLoadInfo = { plugins: [], errors: [], dirs: [], toolNames: [] };

export async function reloadCustomPlugins() {
  const res = await loadPlugins({ reserved: BASE_TOOL_NAMES });
  TOOL_SCHEMAS.length = BASE_TOOL_SCHEMA_COUNT;
  TOOL_SCHEMAS.push(...getPluginSchemas());
  for (const list of Object.values(ALLOWED_TOOLS)) {
    for (const n of loadedPluginToolNames) {
      const i = list.indexOf(n);
      if (i >= 0) list.splice(i, 1);
    }
  }
  for (const p of res.plugins) {
    for (const t of p.tools) {
      for (const role of (p.roles || [])) {
        if (Array.isArray(ALLOWED_TOOLS[role]) && !ALLOWED_TOOLS[role].includes(t.name)) ALLOWED_TOOLS[role].push(t.name);
      }
    }
  }
  loadedPluginToolNames = [...res.toolNames];
  pluginLoadInfo = res;
  return res;
}

export function pluginStatus() {
  return {
    plugins: listPlugins(),
    toolNames: getPluginToolNames(),
    errors: pluginErrors(),
    dirs: pluginDirsInfo(),
    loadedTools: [...loadedPluginToolNames],
    info: pluginLoadInfo,
  };
}

await reloadCustomPlugins();

export { BROWSER_TOOLS };
