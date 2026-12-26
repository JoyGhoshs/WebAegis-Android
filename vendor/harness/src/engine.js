import { crawl } from './crawl.js';
import { analyzeStatic } from './analyze.js';
import { runSwarm, makeAddFinding, runAgentReconAnalysis, runFindingRetest } from './swarm.js';
import { normalizeProvider } from './providers.js';
import { recomputeStats } from './store.js';
import { sortFindings, isValidFinding, newId } from './findings.js';
import { createProbeClient, createRequestClient, runAuthzProbes } from './probe.js';
import { runProofStage } from './prover.js';
import { AgentBrowserSession } from './agent-browser.js';
import { ToolRunner, normalizeToolRunnerConfig } from './tools.js';
import { OobManager } from './oob.js';
import { ensureExplorationGraph } from './graph.js';
import { replayConfirmedFindings } from './proof-replay.js';
import { ShellRunner } from './shell.js';
import { webSearch, webFetch } from './websearch.js';
import { ROOT } from './store.js';
import { buildTechProfile } from './tech.js';
import { runCveAnalysis } from './cve.js';
import { createKaliFsClient } from './kali-fs.js';
import { extractApiKeySignals } from './api-signals.js';
import { computeCoverage } from './coverage.js';
import { deriveChainCandidates } from './chains.js';
import { attachEvidenceBundles } from './evidence.js';
import { saveTargetMemory } from './memory.js';
import { createRequestGovernor, defaultGovernorOptions } from './http-governor.js';
import { ensureGoalState, evaluateGoal, goalProgressSummary, recordGoalBlocker } from './goal.js';
import { ensureScopeConfig } from './scope-ops.js';

function finalizeFindingSplit(scan) {
  const byId = new Map();
  for (const f of [...(scan.candidates || []), ...(scan.findings || [])]) {
    if (!f || !f.id) continue;
    byId.set(f.id, f);
  }
  const working = sortFindings([...byId.values()]);
  const invalidated = working.filter((f) => f && (f.validation?.state === 'failed' || f.validation?.state === 'invalidated' || (f.tags || []).includes('judge-rejected') || (f.tags || []).includes('invalidated')));
  if (invalidated.length) {
    scan.invalidatedCandidates = Array.isArray(scan.invalidatedCandidates) ? scan.invalidatedCandidates : [];
    for (const f of invalidated) {
      if (!scan.invalidatedCandidates.some((x) => x && x.id === f.id)) {
        scan.invalidatedCandidates.push({
          id: f.id, title: f.title, category: f.category, type: f.type, severity: f.severity,
          validation: f.validation || null, evidence: f.evidence || null, summary: String(f.summary || '').slice(0, 800),
          reason: String(f.validation?.note || 'Marked failed/invalidated during validation').slice(0, 1000),
          invalidatedBy: f.validation?.method || 'validation', at: new Date().toISOString(),
        });
      }
    }
  }
  const active = working.filter((f) => !invalidated.includes(f));
  scan.findings = active.filter(isValidFinding);
  scan.candidates = sortFindings(active.filter((f) => !isValidFinding(f)));
  return { validFindings: scan.findings, candidates: scan.candidates, invalidated };
}

function scrubSecrets(scan) {
  const cfg = scan.config || {};
  if (cfg.provider) { cfg.provider.apiKey = ''; cfg.provider.headers = {}; }
  if (Array.isArray(cfg.providers)) {
    for (const p of cfg.providers) {
      if (!p) continue;
      p.apiKey = '';
      p.headers = {};
    }
  }
  if (cfg.auth) {
    cfg.auth.password = '';
    cfg.auth.username = '';
    cfg.auth.cookies = '';
    cfg.auth.headers = {};
  }
}

export function createScanRecord(config) {
  const now = new Date().toISOString();
  return {
    id: `scan_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
    createdAt: now,
    finishedAt: '',
    status: 'queued',
    stage: 'queued',
    progress: 0,
    config,
    crawlerMode: '',
    stats: { pages: 0, scripts: 0, endpoints: 0, networkRequests: 0, sourceMaps: 0, secrets: 0, findings: 0, candidates: 0, leads: 0, verified: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
    pages: [],
    scripts: [],
    endpoints: [],
    forms: [],
    apiSamples: [],
    interactions: [],
    browserActions: [],
    hardening: [],
    techProfile: null,
    toolRuns: [],
    shellRuns: [],
    research: [],
    requests: [],
    kbReferences: [],
    capacityAdjustments: [],
    plan: null,
    judge: null,
    proofSummary: null,
    leads: [],
    appMap: null,
    authStatus: { configured: false, ok: false, mode: 'none', loginUrl: '', note: '' },
    probes: [],
    findings: [],
    candidates: [],
    logs: [],
    agents: [],
    blackboard: [],
    synthesis: null,
    sourceMaps: [],
    storage: { localStorage: [], sessionStorage: [] },
    cookies: [],
    headers: {},
    mainDocument: null,
    warnings: [],
    error: '',
    fileOps: [], cveIntel: [], pocs: [], pocReviews: [], pocTests: [], pocRequirements: [], retests: [], continuations: [], cveAnalysis: null,
    apiKeySignals: [], cveReviews: [], supervisionRejected: [], candidateSupervision: null,
    skillUsage: [], coverage: null, chainCandidates: [], evidenceBundles: [],
    goal: null, requestGovernor: null, providerGate: [],
    usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 },
  };
}

export async function executeScan(scan, { store, signal }) {
  const emit = (type, payload) => store.emit(scan.id, type, payload);
  const log = (level, message) => {
    const entry = { t: Date.now(), level, message };
    scan.logs.push(entry);
    if (scan.logs.length > 700) scan.logs.splice(0, scan.logs.length - 700);
    emit('log', entry);
  };
  const updateProgress = (stage, progress) => {
    scan.stage = stage;
    scan.progress = progress;
    emit('stage', { stage, progress, status: scan.status });
  };
  ensureScopeConfig(scan);
  const config = scan.config;
  const target = config.target;
  let browserSession = null;

  try {
    scan.status = 'running';
    emit('scan', store.summary(scan));
    const goal = ensureGoalState(scan);
    if (goal) log('info', `GOAL MODE ACTIVE: ${goal.spec.statement} (type=${goal.spec.type}, win=${goal.spec.winCondition}, criteria=${goal.criteria.length})`);
    log('info', `Scan ${scan.id} started · mode=${config.mode} · target=${target} · deep=${config.deepScan !== false ? 'on' : 'off'}`);
    if (config.auth?.mode && config.auth.mode !== 'none') {
      log('info', `Authentication configured: mode=${config.auth.mode}${config.auth.loginUrl ? ` · login=${config.auth.loginUrl}` : ''}${config.auth.allowProbes ? ' · read-only probes enabled' : ''}`);
    } else if (config.auth?.allowProbes && (config.auth.cookies || Object.keys(config.auth.headers || {}).length)) {
      log('info', 'Manual credentials supplied · read-only probes enabled');
    }
    if (config.mode !== 'offline' && (!config.provider?.baseUrl || !config.provider?.model)) {
      log('warn', 'No complete LLM provider configuration supplied — swarm/solo mode will fall back to deterministic agents.');
    } else if (config.mode !== 'offline') {
      log('info', `LLM provider: ${config.provider.wire} · model=${config.provider.model} · endpoint=${config.provider.baseUrl}`);
    }

    // ---------------- Recon (deep crawl + optional auth) ----------------
    updateProgress('recon', 5);
    const liveEmit = (type, payload) => {
      if (type === 'page') {
        if (!scan.pages.some((p) => p.url === payload.url)) {
          const { html, ...meta } = payload;
          void html;
          scan.pages.push(meta);
        }
        recomputeStats(scan);
        emit('page', payload);
        emit('stats', scan.stats);
      } else if (type === 'script') {
        if (!scan.scripts.some((s) => s.id === payload.id)) scan.scripts.push(payload);
        recomputeStats(scan);
        emit('script', payload);
        emit('stats', scan.stats);
      } else if (type === 'interaction') {
        scan.interactions.push(payload);
        emit('interaction', payload);
      } else if (type === 'log') {
        scan.logs.push(payload);
        if (scan.logs.length > 700) scan.logs.splice(0, scan.logs.length - 700);
        emit('log', payload);
      }
      if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });
    };

    const crawlData = await crawl(target, {
      maxPages: config.maxPages,
      maxDepth: config.maxDepth,
      useBrowser: config.useBrowser,
      sourceMaps: config.sourceMaps,
      scopeInclude: config.scopeInclude,
      scopeExclude: config.scopeExclude,
      extraTargets: config.targets || [],
      headless: config.headless !== false,
      timeoutMs: config.timeoutMs,
      maxScripts: config.maxScripts,
      pageDelayMs: config.pageDelayMs,
      blockAssets: config.blockAssets,
      deepScan: config.deepScan !== false,
      maxInteractions: config.maxInteractions ?? 8,
      auth: config.auth,
    }, { emit: liveEmit, signal });

    if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });

    scan.crawlerMode = crawlData.crawlerMode;
    scan.pages = crawlData.pages; // includes html server-side; public API strips it
    scan.scripts = crawlData.scripts; // full content kept server-side for analyzers/tools
    scan.sourceMaps = crawlData.sourceMaps;
    scan.storage = crawlData.storage;
    scan.cookies = crawlData.cookies;
    scan.headers = crawlData.headers;
    scan.mainDocument = crawlData.mainDocument;
    scan.warnings = crawlData.warnings;
    scan.networkCount = crawlData.network.length;
    scan.forms = crawlData.forms || [];
    scan.apiSamples = crawlData.apiSamples || [];
    scan.interactions = crawlData.interactions || [];
    scan.authStatus = crawlData.authStatus || { configured: false, ok: false, mode: 'none', note: '' };
    scan._resume = {
      authSession: crawlData.authSession || { headers: {}, cookie: '' },
      origin: crawlData.origin || (() => { try { return new URL(target).origin; } catch { return ''; } })(),
      targetHost: crawlData.targetHost || (() => { try { return new URL(target).host; } catch { return ''; } })(),
      crawlerMode: crawlData.crawlerMode || '', authStatus: scan.authStatus, updatedAt: new Date().toISOString(),
    };
    if (scan.authStatus.configured) {
      log(scan.authStatus.ok ? 'info' : 'warn', `Authenticated session ${scan.authStatus.ok ? 'verified' : 'NOT verified'} — ${scan.authStatus.note || scan.authStatus.mode}`);
    }
    if (scan.interactions.length) log('info', `Deep crawl interactions: ${scan.interactions.length} safe UI interaction(s) performed (tabs/menus/toggles)`);
    recomputeStats(scan);
    emit('surface', {
      pages: scan.pages.map(({ html, ...meta }) => meta),
      scripts: scan.scripts.map(({ content, ...meta }) => meta),
      sourceMaps: scan.sourceMaps,
      storage: scan.storage,
      cookies: scan.cookies,
      headers: scan.headers,
      crawlerMode: scan.crawlerMode,
      warnings: scan.warnings,
      forms: scan.forms,
      authStatus: scan.authStatus,
      interactions: scan.interactions,
      apiSamples: scan.apiSamples.map((s) => ({ ...s, responsePreview: String(s.responsePreview || '').slice(0, 800) })),
    });
    emit('stats', scan.stats);

    // ---------------- Static + web/logic analysis ----------------
    updateProgress('analyze', 40);
    log('info', `Running analyzers on ${scan.scripts.length} script(s), ${scan.forms.length} form(s) and ${scan.apiSamples.length} observed API call(s)…`);
    const analysis = analyzeStatic(crawlData, { target });
    scan.endpoints = analysis.endpoints;
  try { ensureExplorationGraph(scan, true); } catch { }
    const hardeningTypes = new Set(['missing-security-headers']);
    const allAnalyzed = sortFindings(analysis.findings);
    scan.hardening = allAnalyzed.filter((f) => hardeningTypes.has(f.type));
    scan.findings = allAnalyzed.filter((f) => !hardeningTypes.has(f.type));
    // STRICT RULE: every deterministic/heuristic detection is a CANDIDATE only (unproven) until an agent
    // verifies impact/confirmation with an executed proof and submits a verified finding.
    for (const f of scan.findings) {
      if (isValidFinding(f)) continue;
      if (!f.validation || !['unproven', 'failed'].includes(f.validation.state)) {
        const prior = f.validation?.state || 'heuristic';
        f.validation = {
          ...(f.validation || {}), state: 'unproven', method: f.validation?.method || 'heuristic-candidate',
          note: `Heuristic/static detection (${prior}) — CANDIDATE only until an agent verifies exploitability/impact with an executed proof and submits a confirmed finding.`,
        };
      }
      f.verified = false;
      f.confidence = f.confidence === 'confirmed' ? 'high' : f.confidence;
    }
    scan.leads = analysis.leads || [];
    scan.appMap = analysis.appMap || null;
    scan.techProfile = buildTechProfile({
      target, headers: scan.headers || {}, pages: crawlData.pages || [], scripts: scan.scripts || [], cookies: scan.cookies || [],
      storage: scan.storage || {}, forms: scan.forms || [], endpoints: scan.endpoints || [], appMap: scan.appMap, authStatus: scan.authStatus,
    });
    if (scan.techProfile.summary.length) log('info', `Technology profile: ${scan.techProfile.summary.slice(0, 10).join(' | ')}${scan.techProfile.apiDocs.length ? ` | API docs exposed: ${scan.techProfile.apiDocs.slice(0, 4).join(', ')}` : ''}`);
    try {
      scan.apiKeySignals = extractApiKeySignals({ scripts: scan.scripts, pages: crawlData.pages || [], apiSamples: scan.apiSamples || [] });
      if (scan.apiKeySignals.length) log('info', `API key regex signals (masked raw leads, unverified): ${scan.apiKeySignals.length} matched by curated API-Key-regex patterns (${[...new Set(scan.apiKeySignals.map((s) => s.provider))].slice(0, 8).join(', ')}).`);
    } catch { scan.apiKeySignals = []; }
    recomputeStats(scan);
    const unprovenBatch = scan.findings.filter((f) => !isValidFinding(f));
    log('info', `Analysis complete: ${scan.findings.filter(isValidFinding).length} confirmed finding(s), ${unprovenBatch.length} heuristic candidate(s) awaiting agent verification/impact proof, ${scan.leads.length} lead(s), ${scan.endpoints.length} endpoint(s)${scan.techProfile.registrationLikely ? ' | registration/account-creation flow detected' : ''}`);
    if (scan.leads.length) {
      const highLeads = scan.leads.filter((l) => l.priority === 'high');
      log('info', `Top leads: ${(highLeads.length ? highLeads : scan.leads).slice(0, 4).map((l) => `${l.kind}: ${l.title}`).join(' | ')}`);
    }
    emit('endpoints', scan.endpoints);
    emit('findings', scan.findings);
    emit('leads', scan.leads);
    emit('stats', scan.stats);

    if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });

    const addFinding = makeAddFinding(scan, (type, payload) => {
      if (type === 'finding') {
        scan.findings = sortFindings(scan.findings);
        recomputeStats(scan);
        emit('finding', payload);
        emit('stats', scan.stats);
      } else if (type === 'finding_update') {
        scan.findings = sortFindings(scan.findings);
        recomputeStats(scan);
        emit('finding_update', payload);
        emit('stats', scan.stats);
        log('info', `Finding updated: ${payload.title} (${payload.severity}, ${payload.validation?.state || (payload.verified ? 'confirmed' : 'unproven')})`);
      }
    });

    // ---------------- Bounded read-only probes (opt-in, authenticated only) ----------------
    const authSession = crawlData.authSession || { headers: {}, cookie: '' };
    const allowProbes = Boolean(config.auth?.allowProbes);
    const authenticated = Boolean(scan.authStatus?.ok);
    const probeLimit = config.probeLimit ?? 30;
    const requestGovernor = createRequestGovernor(defaultGovernorOptions(config));
    const probeClient = createProbeClient({ target, session: authSession, allow: allowProbes, authenticated, maxProbes: probeLimit, timeoutMs: 15000, signal, governor: requestGovernor });
    const probeGet = async (rawUrl, reason) => {
      const rec = await probeClient.get(rawUrl, reason);
      const pub = {
        id: rec.id, url: rec.url, method: 'GET', status: rec.status, contentType: rec.contentType,
        length: rec.length, reason: rec.reason || '', at: rec.at,
        ...(rec.governor?.blocked ? { governor: rec.governor } : {}),
      };
      scan.probes.push(pub);
      if (rec.governor?.blocked) {
        recordGoalBlocker(scan, { type: rec.governor.blockType, route: rec.url, evidence: `HTTP ${rec.status}`, guidance: rec.governor.guidance });
        log('warn', `Request governor: ${rec.governor.blockType} at ${rec.url} - cooldown ${Math.ceil((rec.governor.cooldownMs || 0) / 1000)}s.`);
      }
      recomputeStats(scan);
      emit('probe', pub);
      emit('stats', scan.stats);
      log('info', `Read-only probe: GET ${rec.url} → ${rec.status} (${rec.reason || 'verification'})`);
      return rec;
    };

    updateProgress('analyze', 55);
    if (allowProbes && authenticated) {
      log('info', `Running read-only authorization probes (same-origin GET only, budget ${probeLimit})…`);
      const before = scan.findings.length;
      await runAuthzProbes({ scan, crawlData, probeGet, addFinding, log });
      scan.findings = sortFindings(scan.findings);
      recomputeStats(scan);
      if (scan.findings.length !== before) {
        emit('findings', scan.findings);
        emit('stats', scan.stats);
      }
    } else if (allowProbes && !authenticated) {
      log('warn', 'Read-only probes requested but no verified authenticated session — skipping active probes.');
    }

    if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });

    // ---------------- PoC proof stage (browser proofs for static candidates) ----------------
    updateProgress('analyze', 62);
    const proofSummary = await runProofStage({ scan, crawlData, emit, log, signal });
    scan.proofSummary = proofSummary;
    recomputeStats(scan);
    emit('findings', scan.findings);
    emit('stats', scan.stats);

    if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });

    // ---------------- Agent capability layer: shell, install, web research, HTTP requests ----------------
    const shellRunner = new ShellRunner({
      cwd: ROOT, timeoutMs: 120000, maxOutput: 20000,
      maxRuns: config.maxShellRuns === 0 ? 0 : (config.maxShellRuns ?? 60),
    });
    log('info', `Agent shell enabled (platform=${process.platform}, shell=${shellRunner._shellLabel()}, package managers: ${shellRunner.status().packageManagers.join(', ') || 'none'}, max runs: ${shellRunner.maxRuns === 0 ? 'unlimited' : shellRunner.maxRuns})`);

    const recordResearch = (entry) => {
      scan.research = scan.research || [];
      if (scan.research.length < 80) {
        scan.research.push(entry);
        emit('research', entry);
      }
    };
    const webSearchForAgent = async (query, opts = {}) => {
      const res = await webSearch(query, opts);
      recordResearch({
        id: newId('rs'), kind: 'search', query: res.query.slice(0, 300), engine: res.engine,
        results: res.results.map((r) => ({ title: r.title, url: r.url, snippet: r.snippet })).slice(0, 10),
        at: new Date().toISOString(),
      });
      log('info', `Web search [${res.engine}]: "${res.query.slice(0, 100)}" → ${res.results.length} result(s)`);
      return res;
    };
    const webFetchForAgent = async (url, opts = {}) => {
      const res = await webFetch(url, opts);
      recordResearch({
        id: newId('rs'), kind: 'fetch', url: res.url, status: res.status, title: res.title,
        bytes: res.bytes, textPreview: String(res.text || '').replace(/\s+/g, ' ').slice(0, 400), at: new Date().toISOString(),
      });
      log('info', `Web fetch: ${res.url} → ${res.status} (${res.bytes} bytes${res.title ? `, "${res.title.slice(0, 80)}"` : ''})`);
      return res;
    };

    const requestClient = createRequestClient({
      target, origin: crawlData.origin, session: authSession,
      scopeInclude: config.scopeInclude || [], scopeExclude: config.scopeExclude || [],
      maxRequests: config.maxRequests ?? 80, timeoutMs: 20000, signal, governor: requestGovernor,
    });
    const httpRequestForAgent = async (req) => {
      const rec = await requestClient.request(req);
      const pub = { id: rec.id, method: rec.method, url: rec.url, status: rec.status, contentType: rec.contentType, location: rec.location || '', length: rec.length, reason: rec.reason || '', at: rec.at, ...(rec.deduped ? { deduped: true } : {}), ...(rec.governor?.blocked ? { governor: rec.governor } : {}) };
      scan.requests = scan.requests || [];
      scan.requests.push(pub);
      if (rec.governor?.blocked) {
        recordGoalBlocker(scan, { type: rec.governor.blockType, route: rec.url, evidence: `HTTP ${rec.status}`, guidance: rec.governor.guidance });
        log('warn', `Request governor: ${rec.governor.blockType} at ${rec.url} - cooldown ${Math.ceil((rec.governor.cooldownMs || 0) / 1000)}s; ${rec.governor.guidance}`);
      }
      recomputeStats(scan);
      emit('http_request', pub);
      log('info', `HTTP ${rec.method} ${rec.url}  ${rec.status} (${rec.reason || 'agent request'})`);
      return rec;
    };

    // ---------------- Agent-controlled browser session (deep scan) ----------------
    const deepEnabled = config.deepScan !== false;
    if (deepEnabled && config.useBrowser !== false) {
      browserSession = new AgentBrowserSession({
        target, scopeInclude: config.scopeInclude || [], scopeExclude: config.scopeExclude || [], accounts: config.accounts || [], session: authSession, headless: config.headless !== false, timeoutMs: 18000,
        maxActions: config.maxBrowserActions ?? 80, signal,
        onAction: (action) => {
          scan.browserActions.push(action);
          emit('browser_action', action);
          log('info', `Agent browser ${action.tool}: ${action.ok ? action.summary : 'error — ' + action.summary}`);
        },
      });
    }

    // ---------------- Kali tool runner (sandboxed, allowlisted) ----------------
    const trCfg = normalizeToolRunnerConfig({
      baseUrl: config.tools?.url || process.env.KALI_TOOL_URL,
      token: config.tools?.token || process.env.KALI_TOKEN,
      activeTools: config.activeTools !== false,
      maxToolRuns: config.maxToolRuns ?? 8,
      timeoutMs: 95000,
    });
    const toolRunner = new ToolRunner({
      target, origin: crawlData.origin, scopeInclude: config.scopeInclude || [], scopeExclude: config.scopeExclude || [],
      baseUrl: trCfg.baseUrl, token: trCfg.token, activeTools: trCfg.activeTools, maxToolRuns: trCfg.maxToolRuns, timeoutMs: trCfg.timeoutMs,
    });
    if (toolRunner.configured) {
      const th = await toolRunner.health();
      if (th.ok) log('info', `Kali tool sandbox connected: ${th.available.length} tool(s) available (${th.available.join(', ')}) · active scanners ${toolRunner.activeTools ? 'enabled' : 'disabled'} · budget ${toolRunner.maxToolRuns}`);
      else log('warn', `Kali tool sandbox configured but unreachable (${th.error}) — agent tool_run calls will report unavailable.`);
    } else {
      log('info', 'Kali tool sandbox not configured — agents use browser, probes and captured evidence only (start with docker compose for Kali tools).');
    }

    let kaliFs = null;
    if (trCfg.baseUrl) {
      try { kaliFs = createKaliFsClient({ baseUrl: trCfg.baseUrl, token: trCfg.token, prefix: `scans/${scan.id}` }); } catch { kaliFs = null; }
    }
    const oobManager = new OobManager({ scan, config: config.oob || {}, log, emit });

    // ---------------- CVE analysis: software version -> CPE -> CVE2PoC ----------------
    updateProgress('analyze', 64);
    try {
      const cveRes = await runCveAnalysis(scan, { runner: kaliFs, log });
      if (cveRes?.leads?.length) {
        const existing = new Set((scan.leads || []).map((l) => l.evidence?.key || l.id));
        const existingTitles = new Set((scan.leads || []).map((l) => `${l.kind}|${l.title}`));
        const added = cveRes.leads.filter((l) => !existing.has(l.evidence?.key) && !existingTitles.has(`${l.kind}|${l.title}`));
        if (added.length) {
          scan.leads = [...(scan.leads || []), ...added];
          recomputeStats(scan);
          emit('leads', scan.leads);
          emit('stats', scan.stats);
          log('info', `CVE analysis added ${added.length} version->CVE lead(s): ${added.map((l) => l.title).slice(0, 4).join(' | ')}`);
        }
      }
      if (scan.cveAnalysis?.cves?.length) {
        log('info', `CVE analysis complete: ${scan.cveAnalysis.cves.length} CVE candidate(s) with ${scan.cveAnalysis.cves.reduce((n, c) => n + (c.pocs?.length || 0), 0)} PoC link(s); safe PoC workflow available (Developer -> Reviewer -> Assessor).`);
      }
    } catch (e) {
      scan.cveAnalysis = scan.cveAnalysis || { ranAt: new Date().toISOString(), requirements: [], candidates: [], cves: [], errors: [], skipped: '' };
      scan.cveAnalysis.errors.push({ error: String(e.message || e).slice(0, 220) });
      log('warn', `CVE analysis failed: ${String(e.message || e).slice(0, 200)}`);
    }

    // ---------------- Agent-led dynamic recon and analysis (before Coordinator planning) ----------------
    const mode = config.mode || 'offline';
    const provider = mode === 'offline' ? null : normalizeProvider(config.provider || {});
    const totalLlmCalls = Number(config.maxLlmCalls) || 64;
    let phaseCallsUsed = 0;
    if (mode !== 'offline' && provider && provider.baseUrl && provider.model) {
      updateProgress('analyze', 65);
      log('info', 'Starting agent-led dynamic recon and analysis phase (Observer dynamic recon -> Assessor analysis; grants agents live browser/HTTP/shell/Kali tools before Coordinator planning).');
      const beforePhaseCalls = Number(scan.usage?.llmCalls) || 0;
      const phaseCallCap = Math.max(8, Math.min(20, Math.floor(totalLlmCalls * 0.5)));
      const reconRes = await runAgentReconAnalysis(scan, {
        mode, provider, addFinding, probeGet, probeLimit, browserSession,
        browserEnabled: Boolean(browserSession), browserActionBudget: config.maxBrowserActions ?? 80,
        toolRunner, shellRunner, webSearch: webSearchForAgent, webFetch: webFetchForAgent, httpRequest: httpRequestForAgent,
        requestClient, probeClient, kaliFs, oob: oobManager, emit, log, signal,
        maxSteps: Math.min(Number(config.maxSteps) || 10, 5),
        maxLlmCalls: phaseCallCap,
        onStage: (stage, progress) => updateProgress(stage, progress),
      });
      phaseCallsUsed = Math.max(0, (Number(scan.usage?.llmCalls) || 0) - beforePhaseCalls);
      if (reconRes?.ran) {
        scan.findings = sortFindings(scan.findings || []);
        recomputeStats(scan);
        scan.coverage = computeCoverage(scan);
        scan.chainCandidates = deriveChainCandidates(scan);
        emit('endpoints', scan.endpoints);
        emit('findings', scan.findings);
        emit('stats', scan.stats);
        emit('usage', scan.usage);
        log('info', `Agentic recon/analysis complete: ${reconRes.addedEndpoints || 0} new endpoint(s) merged, ${reconRes.llmCalls || 0} LLM call(s), ${reconRes.tokens || 0} token(s); coverage ${scan.coverage.coveragePct}% (${scan.coverage.testedClasses}/${scan.coverage.totalClasses} classes); handing evidence to Coordinator.`);
      }
      if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });
    } else if (mode !== 'offline') {
      log('warn', 'No complete LLM provider configured - skipping agent-led dynamic recon/analysis and Coordinator planning; deterministic pipeline only.');
    }

    // ---------------- Agentic pentest loop (Coordinator → Observer/Assessor/Validator → Judge) ----------------
    updateProgress('swarm', 74);
    const validCount = scan.findings.filter(isValidFinding).length;
    const candidateCount = scan.findings.filter((f) => !isValidFinding(f)).length;
    log('info', mode === 'offline'
      ? `Running deterministic agent swarm (offline heuristics) — impact review of ${validCount} valid finding(s), ${candidateCount} candidate(s), ${scan.leads.length} lead(s)…`
      : `Running ${mode === 'solo' ? 'solo reviewer' : `agentic swarm (${config.swarmConcurrency || 3} concurrent, max ${config.maxSteps || 6} steps/agent)`} — impact review of ${validCount} valid finding(s), ${candidateCount} candidate(s), ${scan.leads.length} lead(s)…`);
    emit('usage', scan.usage);

    const allocateCapacity = (req = {}) => {
      const applied = {};
      if (req.tool_runs && toolRunner) {
        const rem = toolRunner.extendRuns(req.tool_runs);
        applied.tool_runs = { added: req.tool_runs, remaining: rem, limit: toolRunner.maxToolRuns };
      }
      if (req.shell_runs && shellRunner) {
        const rem = shellRunner.extendRuns(req.shell_runs);
        applied.shell_runs = { added: req.shell_runs, remaining: rem === Infinity ? 'unlimited' : rem, limit: shellRunner.maxRuns === 0 ? 'unlimited' : shellRunner.maxRuns };
      }
      if (req.browser_actions && browserSession) {
        const rem = browserSession.extendActions(req.browser_actions);
        applied.browser_actions = { added: req.browser_actions, remaining: rem, limit: browserSession.maxActions };
      }
      if (req.http_requests) {
        requestClient.extend(req.http_requests);
        applied.http_requests = { added: req.http_requests, remaining: requestClient.remaining(), limit: requestClient.limit };
      }
      if (req.probe_limit) {
        const lim = probeClient.extend(req.probe_limit);
        applied.probe_limit = { added: req.probe_limit, remaining: probeClient.remaining(), limit: lim };
      }
      return applied;
    };

    const swarmResult = await runSwarm(scan, {
      mode,
      provider,
      maxSteps: config.maxSteps,
      swarmConcurrency: config.swarmConcurrency,
      maxLlmCalls: Math.max(6, totalLlmCalls - phaseCallsUsed),
      probeGet,
      probeLimit,
      browserSession,
      browserEnabled: Boolean(browserSession),
      browserActionBudget: config.maxBrowserActions ?? 80,
      toolRunner,
      shellRunner,
      webSearch: webSearchForAgent,
      webFetch: webFetchForAgent,
      httpRequest: httpRequestForAgent,
      requestClient,
      probeClient,
      kaliFs,
      oob: oobManager,
      allocateCapacity,
      emit: (type, payload) => {
        if (type === 'blackboard' || type === 'agent') emit(type, payload);
        else emit(type, payload);
      },
      log,
      signal,
      addFinding,
    });

    if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });

    if (browserSession) {
      await browserSession.close().catch(() => {});
      browserSession = null;
    }
    try { await replayConfirmedFindings(scan, { requestClient, log, emit }); } catch { }
    await oobManager.close();
    try { ensureExplorationGraph(scan, true); } catch { }

    // ---------------- Finalize: split PoC-valid findings from unproven candidates ----------------
    updateProgress('report', 94);
    const split = finalizeFindingSplit(scan);
    const validFindings = split.validFindings;
    const candidates = split.candidates;
    scan.synthesis = swarmResult.synthesis || scan.synthesis || null;
    if (scan.goal) {
      evaluateGoal(scan);
      log(scan.goal.status === 'solved' ? 'info' : 'warn', `Goal [${scan.goal.status}]: ${goalProgressSummary(scan)}`);
      if (scan.synthesis && scan.goal) scan.synthesis.goal = { statement: scan.goal.spec.statement, status: scan.goal.status, solved: scan.goal.status === 'solved', criteria: scan.goal.criteria.map((c) => ({ id: c.id, text: c.text, status: c.status, evidence: c.evidence || '' })), proofArtifacts: (scan.goal.proofArtifacts || []).length, attempts: (scan.goal.attempts || []).length };
    }
    scan.requestGovernor = requestGovernor.snapshot();
    recomputeStats(scan);
    const confirmedCount = validFindings.filter((f) => f.validation?.state === 'confirmed').length;
    log('info', `Swarm finished (${swarmResult.mode}). Valid findings: ${validFindings.length} (${confirmedCount} agent/probe/browser-proof confirmed with impact) — ${scan.stats.bySeverity.critical} critical, ${scan.stats.bySeverity.high} high, ${scan.stats.bySeverity.medium} medium, ${scan.stats.bySeverity.low} low, ${scan.stats.bySeverity.info} info`);
    if (scan.candidates.length) log('info', `CANDIDATES only (NOT valid findings until agent verifies impact/confirmation): ${scan.candidates.length} (${scan.candidates.map((c) => c.type).slice(0, 6).join(', ')}${scan.candidates.length > 6 ? ', …' : ''})`);
    if (scan.leads.length) log('info', `${scan.leads.length} web/logic lead(s) remain for manual verification`);
    if (scan.plan) log('info', `Assessment plan: "${scan.plan.objective}" — ${(scan.plan.steps || []).length} step(s), source=${scan.plan.source}${(scan.plan.rounds || []).length > 1 ? `, replanned ${scan.plan.rounds.length - 1}x` : ''}`);
    if (scan.probes.length) log('info', `Read-only probes used: ${scan.probes.length} same-origin GET request(s)`);
    if (scan.browserActions.length) log('info', `Agent browser actions: ${scan.browserActions.length} (${scan.browserActions.filter((a) => a.ok).length} successful)`);
    if (scan.toolRuns?.length) log('info', `Kali tool runs: ${scan.toolRuns.length} (${scan.toolRuns.filter((t) => t.ok).length} ok)`);
    if (scan.shellRuns?.length) log('info', `Shell/install runs: ${scan.shellRuns.length} (${scan.shellRuns.filter((t) => t.ok).length} ok)`);
    if (scan.research?.length) log('info', `Web research calls: ${scan.research.length} (${scan.research.filter((r) => r.kind === 'search').length} search, ${scan.research.filter((r) => r.kind === 'fetch').length} fetch)`);
    if (scan.requests?.length) log('info', `Agent HTTP requests: ${scan.requests.length} (${[...new Set(scan.requests.map((r) => r.method))].join(', ')})`);
    if (scan.kbReferences?.length) log('info', `Knowledge base references used: ${scan.kbReferences.length} query(ies)`);
    if (scan.usage?.totalTokens) log('info', `LLM usage: ${scan.usage.totalTokens} tokens across ${scan.usage.llmCalls} call(s)`);
    try {
      scan.coverage = computeCoverage(scan);
      scan.chainCandidates = deriveChainCandidates(scan);
      attachEvidenceBundles(scan);
      saveTargetMemory(scan);
      log('info', `Coverage ${scan.coverage.coveragePct}% (${scan.coverage.testedClasses}/${scan.coverage.totalClasses} classes tested); gaps: ${scan.coverage.gaps.join(', ') || 'none'}; evidence bundles: ${scan.evidenceBundles.length}; chain candidates: ${scan.chainCandidates.length}.`);
    } catch { }

    scrubSecrets(scan);
    scan.status = 'complete';
    scan.finishedAt = new Date().toISOString();
    updateProgress('done', 100);
    store.persist(scan);
    log('info', `Scan complete in ${((Date.parse(scan.finishedAt) - Date.parse(scan.createdAt)) / 1000).toFixed(1)}s`);
    emit('done', { id: scan.id, status: 'complete', stats: scan.stats });
    emit('scan', store.summary(scan));
    return scan;
  } catch (e) {
    const cancelled = Boolean(e.cancelled) || signal.aborted;
    if (browserSession) { await browserSession.close().catch(() => {}); browserSession = null; }
    await oobManager.close();
    scrubSecrets(scan);
    scan.status = cancelled ? 'cancelled' : 'error';
    scan.error = cancelled ? 'Scan cancelled by user' : String(e.message || e).slice(0, 500);
    scan.finishedAt = new Date().toISOString();
    scan.stage = 'done';
    scan.progress = 100;
    log(cancelled ? 'warn' : 'error', cancelled ? 'Scan cancelled' : `Scan failed: ${scan.error}`);
    try {
      // Keep partial results consistent even on error: split what we have and archive failed candidates.
      finalizeFindingSplit(scan);
      recomputeStats(scan);
      store.persist(scan);
    } catch { }
    emit('scan', store.summary(scan));
    emit('done', { id: scan.id, status: scan.status, error: scan.error, stats: scan.stats });
    return scan;
  }
}

function continuationBudgets(scan, overrides = {}) {
  const cfg = scan.config || {};
  const num = (v, min, max, fb) => { const n = Number(v); return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.trunc(n))) : fb; };
  const b = overrides && typeof overrides === 'object' ? overrides : {};
  return {
    toolRuns: num(b.tool_runs ?? b.toolRuns, 0, 200, num(cfg.maxToolRuns, 0, 200, 8) || 8),
    browserActions: num(b.browser_actions ?? b.browserActions, 1, 300, num(cfg.maxBrowserActions, 1, 300, 80)),
    shellRuns: num(b.shell_runs ?? b.shellRuns, 0, 500, num(cfg.maxShellRuns, 0, 500, 60)),
    requests: num(b.http_requests ?? b.requests, 1, 500, num(cfg.maxRequests, 1, 500, 80)),
    probeLimit: num(b.probe_limit ?? b.probeLimit, 1, 200, num(cfg.probeLimit, 1, 200, 30)),
    llmCalls: num(b.llm_calls ?? b.llmCalls, 4, 300, Math.max(32, num(cfg.maxLlmCalls, 4, 200, 64))),
  };
}

async function buildContinuationRuntime(scan, { budgets, log, emit, signal }) {
  ensureScopeConfig(scan);
  const config = scan.config || {};
  const target = config.target;
  const resumeMeta = scan._resume || {};
  const authSession = resumeMeta.authSession || { headers: {}, cookie: '' };
  const origin = resumeMeta.origin || (() => { try { return new URL(target).origin; } catch { return ''; } })();
  const probeLimit = budgets.probeLimit;
  const requestGovernor = createRequestGovernor(defaultGovernorOptions(config));
  const probeClient = createProbeClient({ target, session: authSession, allow: Boolean(config.auth?.allowProbes), authenticated: Boolean(scan.authStatus?.ok), maxProbes: probeLimit, timeoutMs: 15000, signal, governor: requestGovernor });
  const probeGet = async (rawUrl, reason) => {
    const rec = await probeClient.get(rawUrl, reason);
    const pub = { id: rec.id, url: rec.url, method: 'GET', status: rec.status, contentType: rec.contentType, length: rec.length, reason: rec.reason || '', at: rec.at, ...(rec.governor?.blocked ? { governor: rec.governor } : {}) };
    scan.probes = scan.probes || [];
    scan.probes.push(pub);
    if (rec.governor?.blocked) recordGoalBlocker(scan, { type: rec.governor.blockType, route: rec.url, evidence: `HTTP ${rec.status}`, guidance: rec.governor.guidance });
    recomputeStats(scan);
    emit('probe', pub);
    emit('stats', scan.stats);
    log('info', `Read-only probe: GET ${rec.url} -> ${rec.status} (${rec.reason || 'verification'})`);
    return rec;
  };
  const shellRunner = new ShellRunner({ cwd: ROOT, timeoutMs: 120000, maxOutput: 20000, maxRuns: budgets.shellRuns });
  log('info', `Continuation runtime: shell ${shellRunner._shellLabel()} max runs ${shellRunner.maxRuns === 0 ? 'unlimited' : shellRunner.maxRuns}; Kali max runs ${budgets.toolRuns}; browser actions ${budgets.browserActions}; http requests ${budgets.requests}; LLM calls ${budgets.llmCalls}`);
  const recordResearch = (entry) => {
    scan.research = scan.research || [];
    if (scan.research.length < 120) { scan.research.push(entry); emit('research', entry); }
  };
  const webSearchForAgent = async (query, opts = {}) => {
    const res = await webSearch(query, opts);
    recordResearch({ id: newId('rs'), kind: 'search', query: res.query.slice(0, 300), engine: res.engine, results: res.results.map((r) => ({ title: r.title, url: r.url, snippet: r.snippet })).slice(0, 10), at: new Date().toISOString() });
    log('info', `Web search [${res.engine}]: "${res.query.slice(0, 100)}" -> ${res.results.length} result(s)`);
    return res;
  };
  const webFetchForAgent = async (url, opts = {}) => {
    const res = await webFetch(url, opts);
    recordResearch({ id: newId('rs'), kind: 'fetch', url: res.url, status: res.status, title: res.title, bytes: res.bytes, textPreview: String(res.text || '').replace(/\s+/g, ' ').slice(0, 400), at: new Date().toISOString() });
    log('info', `Web fetch: ${res.url} -> ${res.status} (${res.bytes} bytes${res.title ? `, "${res.title.slice(0, 80)}"` : ''})`);
    return res;
  };
  const requestClient = createRequestClient({ target, origin, session: authSession, scopeInclude: config.scopeInclude || [], scopeExclude: config.scopeExclude || [], maxRequests: budgets.requests, timeoutMs: 20000, signal, governor: requestGovernor });
  const httpRequestForAgent = async (req) => {
    const rec = await requestClient.request(req);
    const pub = { id: rec.id, method: rec.method, url: rec.url, status: rec.status, contentType: rec.contentType, location: rec.location || '', length: rec.length, reason: rec.reason || '', at: rec.at, ...(rec.deduped ? { deduped: true } : {}), ...(rec.governor?.blocked ? { governor: rec.governor } : {}) };
    scan.requests = scan.requests || [];
    scan.requests.push(pub);
    if (rec.governor?.blocked) recordGoalBlocker(scan, { type: rec.governor.blockType, route: rec.url, evidence: `HTTP ${rec.status}`, guidance: rec.governor.guidance });
    recomputeStats(scan);
    emit('http_request', pub);
    log('info', `HTTP ${rec.method} ${rec.url} -> ${rec.status} (${rec.reason || 'agent request'})`);
    return rec;
  };
  let browserSession = null;
  if (config.deepScan !== false && config.useBrowser !== false) {
    browserSession = new AgentBrowserSession({
      target, scopeInclude: config.scopeInclude || [], scopeExclude: config.scopeExclude || [], accounts: config.accounts || [], session: authSession, headless: config.headless !== false, timeoutMs: 18000,
      maxActions: budgets.browserActions, signal,
      onAction: (action) => {
        scan.browserActions = scan.browserActions || [];
        scan.browserActions.push(action);
        emit('browser_action', action);
        log('info', `Agent browser ${action.tool}: ${action.ok ? action.summary : 'error - ' + action.summary}`);
      },
    });
  }
  const trCfg = normalizeToolRunnerConfig({
    baseUrl: config.tools?.url || process.env.KALI_TOOL_URL,
    token: config.tools?.token || process.env.KALI_TOKEN,
    activeTools: config.activeTools !== false,
    maxToolRuns: budgets.toolRuns,
    timeoutMs: 95000,
  });
  const toolRunner = new ToolRunner({
    target, origin, scopeInclude: config.scopeInclude || [], scopeExclude: config.scopeExclude || [], baseUrl: trCfg.baseUrl, token: trCfg.token,
    activeTools: trCfg.activeTools, maxToolRuns: trCfg.maxToolRuns, timeoutMs: trCfg.timeoutMs,
  });
  if (toolRunner.configured) {
    try {
      const th = await toolRunner.health();
      if (th.ok) log('info', `Continuation Kali tool sandbox connected: ${th.available.length} tool(s) available; refreshed tool-run budget ${toolRunner.maxToolRuns}`);
      else log('warn', `Kali tool sandbox configured but unreachable (${th.error})`);
    } catch { }
  }
  let kaliFs = null;
  if (trCfg.baseUrl) { try { kaliFs = createKaliFsClient({ baseUrl: trCfg.baseUrl, token: trCfg.token, prefix: `scans/${scan.id}` }); } catch { kaliFs = null; } }
  const oobManager = new OobManager({ scan, config: config.oob || {}, log, emit });
  const allocateCapacity = (req = {}) => {
    const applied = {};
    if (req.tool_runs && toolRunner) { const rem = toolRunner.extendRuns(req.tool_runs); applied.tool_runs = { added: req.tool_runs, remaining: rem, limit: toolRunner.maxToolRuns }; }
    if (req.shell_runs && shellRunner) { const rem = shellRunner.extendRuns(req.shell_runs); applied.shell_runs = { added: req.shell_runs, remaining: rem === Infinity ? 'unlimited' : rem, limit: shellRunner.maxRuns === 0 ? 'unlimited' : shellRunner.maxRuns }; }
    if (req.browser_actions && browserSession) { const rem = browserSession.extendActions(req.browser_actions); applied.browser_actions = { added: req.browser_actions, remaining: rem, limit: browserSession.maxActions }; }
    if (req.http_requests) { requestClient.extend(req.http_requests); applied.http_requests = { added: req.http_requests, remaining: requestClient.remaining(), limit: requestClient.limit }; }
    if (req.probe_limit) { const lim = probeClient.extend(req.probe_limit); applied.probe_limit = { added: req.probe_limit, remaining: probeClient.remaining(), limit: lim }; }
    return applied;
  };
  const addFinding = makeAddFinding(scan, (type, payload) => {
    if (type === 'finding') {
      scan.findings = sortFindings(scan.findings);
      recomputeStats(scan);
      emit('finding', payload);
      emit('stats', scan.stats);
    } else if (type === 'finding_update') {
      scan.findings = sortFindings(scan.findings);
      recomputeStats(scan);
      emit('finding_update', payload);
      emit('stats', scan.stats);
      log('info', `Finding updated: ${payload.title} (${payload.severity}, ${payload.validation?.state || (payload.verified ? 'confirmed' : 'unproven')})`);
    }
  });
  const close = async () => { if (browserSession) { await browserSession.close().catch(() => {}); browserSession = null; } await oobManager.close(); };
  return { probeGet, probeLimit, browserSession, toolRunner, shellRunner, webSearchForAgent, webFetchForAgent, httpRequestForAgent, requestClient, probeClient, requestGovernor, kaliFs, oob: oobManager, allocateCapacity, addFinding, close };
}

export async function buildChatRuntime(scan, { log = () => {}, emit = () => {}, signal, budgets: budgetOverrides = null } = {}) {
  const budgets = continuationBudgets(scan, budgetOverrides);
  return buildContinuationRuntime(scan, { budgets, log, emit, signal });
}

export async function continueScan(scan, { store, signal, kind = 'continue', findingId = '', budgets: budgetOverrides = null } = {}) {
  const emit = (type, payload) => store.emit(scan.id, type, payload);
  const log = (level, message) => {
    const entry = { t: Date.now(), level, message };
    scan.logs = scan.logs || [];
    scan.logs.push(entry);
    if (scan.logs.length > 1400) scan.logs.splice(0, scan.logs.length - 1400);
    emit('log', entry);
  };
  ensureScopeConfig(scan);
  const config = scan.config || {};
  scan.usage = scan.usage || { inputTokens: 0, outputTokens: 0, totalTokens: 0, llmCalls: 0 };
  scan.fileOps = scan.fileOps || []; scan.cveIntel = scan.cveIntel || []; scan.pocs = scan.pocs || [];
  scan.pocReviews = scan.pocReviews || []; scan.pocTests = scan.pocTests || []; scan.pocRequirements = scan.pocRequirements || [];
  scan.retests = scan.retests || []; scan.continuations = scan.continuations || [];
  const budgets = continuationBudgets(scan, budgetOverrides);
  const hasSession = Boolean(scan._resume?.authSession);
  scan.continuations.push({ id: newId('cont'), kind, findingId: findingId || '', at: new Date().toISOString(), budgets });
  scan.status = 'running';
  scan.error = '';
  scan.finishedAt = '';
  scan.stage = 'swarm';
  scan.progress = Math.max(Number(scan.progress) || 70, 72);
  emit('scan', store.summary(scan));
  log('info', `Continuing ${kind === 'retest' ? 'single-finding retest' : 'assessment'} in the same session${findingId ? ` (finding=${findingId})` : ''}; refreshed budgets: kali ${budgets.toolRuns}, browser ${budgets.browserActions}, shell ${budgets.shellRuns}, http ${budgets.requests}, probes ${budgets.probeLimit}, llm ${budgets.llmCalls}${hasSession ? '; original session auth snapshot available' : '; session snapshot unavailable'}.`);
  const runtime = await buildContinuationRuntime(scan, { budgets, log, emit, signal });
  try {
    const mode = config.mode === 'offline' ? 'offline' : (config.mode || 'solo');
    const provider = mode === 'offline' ? null : normalizeProvider(config.provider || {});
    let swarmResult = null;
    if (kind === 'retest') {
      swarmResult = await runFindingRetest(scan, {
        provider, findingId, maxSteps: Math.min(Math.max(Number(config.maxSteps) || 6, 2), 8), maxLlmCalls: budgets.llmCalls,
        probeGet: runtime.probeGet, probeLimit: runtime.probeLimit, browserSession: runtime.browserSession,
        browserEnabled: Boolean(runtime.browserSession), browserActionBudget: budgets.browserActions,
        toolRunner: runtime.toolRunner, shellRunner: runtime.shellRunner, webSearch: runtime.webSearchForAgent, webFetch: runtime.webFetchForAgent,
        httpRequest: runtime.httpRequestForAgent, requestClient: runtime.requestClient, probeClient: runtime.probeClient, kaliFs: runtime.kaliFs, oob: runtime.oob,
        allocateCapacity: runtime.allocateCapacity, addFinding: runtime.addFinding, emit, log, signal,
      });
    } else {
      swarmResult = await runSwarm(scan, {
        mode, provider, resume: true,
        maxSteps: config.maxSteps, swarmConcurrency: config.swarmConcurrency, maxLlmCalls: budgets.llmCalls,
        probeGet: runtime.probeGet, probeLimit: runtime.probeLimit, browserSession: runtime.browserSession,
        browserEnabled: Boolean(runtime.browserSession), browserActionBudget: budgets.browserActions,
        toolRunner: runtime.toolRunner, shellRunner: runtime.shellRunner, webSearch: runtime.webSearchForAgent, webFetch: runtime.webFetchForAgent,
        httpRequest: runtime.httpRequestForAgent, requestClient: runtime.requestClient, probeClient: runtime.probeClient, kaliFs: runtime.kaliFs, oob: runtime.oob,
        allocateCapacity: runtime.allocateCapacity, addFinding: runtime.addFinding, emit, log, signal,
      });
    }
    if (signal.aborted) throw Object.assign(new Error('Scan cancelled'), { cancelled: true });
    try { await replayConfirmedFindings(scan, { requestClient: runtime.requestClient, log, emit }); } catch { }
    await runtime.close();
    finalizeFindingSplit(scan);
    scan.synthesis = swarmResult?.synthesis || scan.synthesis || null;
    if (scan.goal) { evaluateGoal(scan); log(scan.goal.status === 'solved' ? 'info' : 'warn', `Goal [${scan.goal.status}]: ${goalProgressSummary(scan)}`); }
    if (runtime.requestGovernor) scan.requestGovernor = runtime.requestGovernor.snapshot();
    recomputeStats(scan);
    try {
      scan.coverage = computeCoverage(scan);
      scan.chainCandidates = deriveChainCandidates(scan);
      attachEvidenceBundles(scan);
      saveTargetMemory(scan);
      log('info', `Coverage ${scan.coverage.coveragePct}% (${scan.coverage.testedClasses}/${scan.coverage.totalClasses} classes tested); gaps: ${scan.coverage.gaps.join(', ') || 'none'}; chain candidates: ${scan.chainCandidates.length}.`);
    } catch { }
    scrubSecrets(scan);
    try { ensureExplorationGraph(scan, true); } catch { }
    scan.status = 'complete';
    scan.finishedAt = new Date().toISOString();
    scan.stage = 'done';
    scan.progress = 100;
    store.persist(scan);
    log('info', `Continuation (${kind}) complete in ${((Date.parse(scan.finishedAt) - Date.parse(scan.createdAt)) / 1000).toFixed(1)}s total; valid findings ${scan.findings.length}, candidates ${scan.candidates.length}.`);
    emit('findings', scan.findings);
    emit('stats', scan.stats);
    emit('scan', store.summary(scan));
    emit('done', { id: scan.id, status: 'complete', stats: scan.stats });
    return scan;
  } catch (e) {
    await runtime.close();
    const cancelled = Boolean(e.cancelled) || signal?.aborted;
    scrubSecrets(scan);
    scan.status = cancelled ? 'cancelled' : 'error';
    scan.error = cancelled ? 'Scan cancelled by user' : String(e.message || e).slice(0, 500);
    scan.finishedAt = new Date().toISOString();
    scan.stage = 'done';
    scan.progress = 100;
    try {
      finalizeFindingSplit(scan);
      recomputeStats(scan);
      store.persist(scan);
    } catch { }
    log(cancelled ? 'warn' : 'error', cancelled ? 'Continuation cancelled' : `Continuation failed: ${scan.error}`);
    emit('scan', store.summary(scan));
    emit('done', { id: scan.id, status: scan.status, error: scan.error, stats: scan.stats });
    return scan;
  }
}
