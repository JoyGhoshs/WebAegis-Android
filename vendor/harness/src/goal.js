const GOAL_TYPES = ['flag', 'question', 'finding', 'objective'];
const DEFAULT_FLAG_PATTERN = 'FLAG\\{[^}\\s]{4,}\\}';

function nowIso() {
  return new Date().toISOString();
}

function inferType(raw) {
  const wc = String(raw?.winCondition || raw?.win_condition || '').toLowerCase();
  const type = String(raw?.type || '').toLowerCase();
  if (GOAL_TYPES.includes(type)) return type;
  if (wc === 'flag' || /flag/.test(wc)) return 'flag';
  if (wc === 'question' || /question|answer/.test(wc)) return 'question';
  if (/finding|vulnerab|exploit|poc/.test(wc)) return 'finding';
  return 'objective';
}

function defaultCriteria(type, statement) {
  if (type === 'flag') {
    return [
      { id: 'g1', text: 'Identify the exploitable surface and vulnerability class for the goal', requiredEvidence: 'concrete endpoint/parameter/code evidence or live probe result' },
      { id: 'g2', text: 'Exploit the vulnerability and retrieve the required flag', requiredEvidence: 'reproducible request/browser/tool output containing the flag' },
    ];
  }
  if (type === 'question') {
    return [
      { id: 'g1', text: 'Obtain the required answer/evidence from the target', requiredEvidence: 'evidence-backed answer from an executed test or artifact' },
    ];
  }
  if (type === 'finding') {
    return [
      { id: 'g1', text: 'Prove the target vulnerability with a reproducible live PoC', requiredEvidence: 'matching successful request/browser/tool proof and PoC artifact' },
      { id: 'g2', text: 'Submit the verified finding with impact and reproducibility steps', requiredEvidence: 'valid finding in the report' },
    ];
  }
  return [{ id: 'g1', text: `Satisfy the stated objective with evidence: ${String(statement || '').slice(0, 240)}`, requiredEvidence: 'evidence-backed proof artifact' }];
}

function normalizeCriteria(rawCriteria, type, statement) {
  const list = Array.isArray(rawCriteria) ? rawCriteria : [];
  const out = [];
  for (const c of list) {
    if (out.length >= 8) break;
    if (!c) continue;
    const text = typeof c === 'string' ? c : String(c.text || c.criterion || c.description || '').trim();
    if (!text) continue;
    out.push({
      id: String(c?.id || `g${out.length + 1}`).slice(0, 32),
      text: text.slice(0, 500),
      requiredEvidence: String(c?.requiredEvidence || c?.evidence || '').slice(0, 400),
      status: 'pending',
      evidence: '',
      updatedAt: '',
    });
  }
  if (out.length) return out;
  return defaultCriteria(type, statement).map((c) => ({ ...c, status: 'pending', evidence: '', updatedAt: '' }));
}

export function normalizeGoalSpec(raw, config = {}) {
  if (!raw) return null;
  let input = raw;
  if (typeof raw === 'string') input = { statement: raw };
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const statement = String(input.statement || input.goal || input.objective || input.description || '').trim();
  if (!statement) return null;
  const type = inferType(input);
  const winCondition = String(input.winCondition || input.win_condition || (type === 'flag' ? 'flag' : type === 'question' ? 'question' : type === 'finding' ? 'finding' : 'objective')).slice(0, 60);
  const flagPattern = type === 'flag' || /flag/i.test(winCondition)
    ? String(input.flagPattern || input.flag_pattern || DEFAULT_FLAG_PATTERN).slice(0, 200)
    : '';
  return {
    id: String(input.id || 'goal').slice(0, 80),
    statement: statement.slice(0, 1200),
    type,
    target: String(input.target || config.target || '').slice(0, 500),
    winCondition,
    flagPattern,
    tags: Array.isArray(input.tags) ? input.tags.map(String).slice(0, 12) : [],
    description: String(input.description || '').slice(0, 1600),
    requiredProof: String(input.requiredProof || input.required_proof || (
      type === 'flag' ? 'reproducible request/browser/tool output containing the flag and the exploit steps that produced it'
        : type === 'question' ? 'evidence-backed answer/artifact from an executed test'
          : type === 'finding' ? 'valid finding with reproducible PoC, exact evidence and impact'
            : 'evidence-backed proof artifact linked to the criteria'
    )).slice(0, 600),
    constraints: {
      maxAttemptsPerRoute: Math.max(1, Math.min(100, Number(input.constraints?.maxAttemptsPerRoute ?? input.maxAttemptsPerRoute) || 12)),
      maxAttempts: Math.max(1, Math.min(400, Number(input.constraints?.maxAttempts ?? input.maxAttempts) || 80)),
    },
    successCriteria: normalizeCriteria(input.successCriteria || input.success_criteria || input.criteria, type, statement),
  };
}

export function createGoalState(scan, config = scan?.config || {}) {
  if (scan.goal && scan.goal.spec) return scan.goal;
  const spec = normalizeGoalSpec(config.goal, config) || normalizeGoalSpec(scan?.goal?.spec, config) || null;
  if (!spec) return null;
  const at = nowIso();
  scan.goal = {
    spec,
    status: 'active',
    criteria: spec.successCriteria.map((c) => ({ ...c, status: 'pending', evidence: '', updatedAt: at })),
    attempts: [],
    blockers: [],
    proofArtifacts: [],
    replanCount: 0,
    createdAt: at,
    updatedAt: at,
    solvedAt: '',
    reason: '',
  };
  return scan.goal;
}

export function ensureGoalState(scan) {
  if (!scan) return null;
  if (scan.goal) {
    if (!scan.goal.spec) createGoalState(scan, scan.config || {});
    if (!scan.goal.spec) return null;
    for (const key of ['criteria', 'attempts', 'blockers', 'proofArtifacts']) if (!Array.isArray(scan.goal[key])) scan.goal[key] = [];
    return scan.goal;
  }
  return createGoalState(scan, scan.config || {});
}

export function goalActive(scan) {
  const g = ensureGoalState(scan);
  return Boolean(g && ['active', 'blocked'].includes(g.status));
}

export function goalSolved(scan) {
  const g = ensureGoalState(scan);
  return Boolean(g && ['solved', 'done'].includes(g.status));
}

export function updateGoalCriterion(scan, criterionId, status, evidence = '') {
  const g = ensureGoalState(scan);
  if (!g) return;
  const id = String(criterionId || '').trim();
  let c = g.criteria.find((x) => x.id === id);
  if (!c && !id) c = g.criteria.find((x) => x.status !== 'proven');
  if (!c) return;
  c.status = ['pending', 'in_progress', 'proven', 'disproven', 'blocked'].includes(status) ? status : c.status;
  if (evidence) c.evidence = String(evidence).slice(0, 1200);
  c.updatedAt = nowIso();
  g.updatedAt = nowIso();
}

export function setGoalStatus(scan, status, reason = '') {
  const g = ensureGoalState(scan);
  if (!g) return;
  if (['active', 'solved', 'blocked', 'exhausted', 'unsolved'].includes(status)) g.status = status;
  if (reason) g.reason = String(reason).slice(0, 700);
  if (status === 'solved') g.solvedAt = nowIso();
  g.updatedAt = nowIso();
}

export function recordGoalAttempt(scan, attempt = {}) {
  const g = ensureGoalState(scan);
  if (!g) return null;
  const entry = {
    id: `att_${g.attempts.length + 1}`,
    at: nowIso(),
    agent: String(attempt.agent || '').slice(0, 40),
    criterionId: String(attempt.criterionId || attempt.criterion_id || attempt.goal_criterion || '').slice(0, 32),
    route: String(attempt.route || attempt.endpoint || attempt.url || '').slice(0, 500),
    method: String(attempt.method || '').toUpperCase().slice(0, 12),
    payload: String(attempt.payload || attempt.vectors || '').slice(0, 600),
    status: attempt.status === undefined || attempt.status === null ? '' : String(attempt.status).slice(0, 20),
    outcome: String(attempt.outcome || attempt.result || '').slice(0, 300),
    blocked: Boolean(attempt.blocked),
    blockType: String(attempt.blockType || attempt.block_type || '').slice(0, 40),
    evidence: String(attempt.evidence || '').slice(0, 1200),
    artifact: String(attempt.artifact || '').slice(0, 500),
    success: Boolean(attempt.success),
  };
  g.attempts.push(entry);
  if (g.attempts.length > 250) g.attempts.splice(0, g.attempts.length - 250);
  if (entry.criterionId) updateGoalCriterion(scan, entry.criterionId, entry.success ? 'proven' : entry.blocked ? 'blocked' : 'in_progress', entry.evidence || entry.outcome);
  g.updatedAt = nowIso();
  return entry;
}

export function recordGoalBlocker(scan, blocker = {}) {
  const g = ensureGoalState(scan);
  if (!g) return null;
  const type = String(blocker.type || 'blocked').slice(0, 40);
  const route = String(blocker.route || blocker.endpoint || blocker.url || '').slice(0, 500);
  const evidence = String(blocker.evidence || blocker.reason || '').slice(0, 900);
  const guidance = String(blocker.guidance || '').slice(0, 700);
  let b = g.blockers.find((x) => x.type === type && x.route === route);
  if (b) {
    b.count += 1;
    b.lastAt = nowIso();
    if (evidence) b.evidence = evidence;
    if (guidance) b.guidance = guidance;
  } else {
    b = { id: `blk_${g.blockers.length + 1}`, type, route, evidence, guidance, count: 1, firstAt: nowIso(), lastAt: nowIso() };
    g.blockers.push(b);
    if (g.blockers.length > 60) g.blockers.splice(0, g.blockers.length - 60);
  }
  g.updatedAt = nowIso();
  return b;
}

export function recordGoalProof(scan, proof = {}) {
  const g = ensureGoalState(scan);
  if (!g) return null;
  const entry = {
    id: `proof_${g.proofArtifacts.length + 1}`,
    at: nowIso(),
    criterionId: String(proof.criterionId || proof.criterion_id || '').slice(0, 32),
    type: String(proof.type || 'evidence').slice(0, 40),
    summary: String(proof.summary || '').slice(0, 700),
    evidence: String(proof.evidence || '').slice(0, 2500),
    artifact: String(proof.artifact || '').slice(0, 500),
    source: String(proof.source || '').slice(0, 80),
    agent: String(proof.agent || '').slice(0, 40),
  };
  g.proofArtifacts.push(entry);
  if (g.proofArtifacts.length > 60) g.proofArtifacts.splice(0, g.proofArtifacts.length - 60);
  if (entry.criterionId) updateGoalCriterion(scan, entry.criterionId, 'proven', entry.summary || entry.evidence);
  g.updatedAt = nowIso();
  return entry;
}

function flagRegex(scan) {
  const g = ensureGoalState(scan);
  if (!g || (g.spec.type !== 'flag' && !/flag/i.test(g.spec.winCondition))) return null;
  try { return new RegExp(g.spec.flagPattern || DEFAULT_FLAG_PATTERN); } catch { return new RegExp(DEFAULT_FLAG_PATTERN); }
}

export function matchGoalFlag(scan, text) {
  const re = flagRegex(scan);
  if (!re) return '';
  const m = String(text || '').match(re);
  return m ? m[0] : '';
}

export function captureGoalText(scan, text, source = '', agent = '') {
  const g = ensureGoalState(scan);
  if (!g || goalSolved(scan)) return null;
  const s = String(text || '');
  if (!s) return null;
  if (g.spec.type === 'flag' || /flag/i.test(g.spec.winCondition)) {
    const flag = matchGoalFlag(scan, s);
    if (!flag) return null;
    let proof = g.proofArtifacts.find((p) => p.type === 'flag' && p.evidence && p.evidence.includes(flag));
    if (!proof) {
      const idx = s.indexOf(flag);
      const snippet = s.slice(Math.max(0, idx - 240), Math.min(s.length, idx + flag.length + 240)).replace(/\s+/g, ' ');
      proof = recordGoalProof(scan, {
        criterionId: (g.criteria.find((c) => c.status !== 'proven') || g.criteria[g.criteria.length - 1] || {}).id,
        type: 'flag', summary: `Flag matched from ${source || 'tool output'}`, evidence: snippet, artifact: source || '', source, agent,
      });
    }
    for (const c of g.criteria) {
      c.status = 'proven';
      c.evidence = c.evidence || `Goal flag retrieved via ${source || 'tool output'}`;
      c.updatedAt = nowIso();
    }
    setGoalStatus(scan, 'solved', `Flag retrieved via ${source || 'tool output'}`);
    return proof;
  }
  return null;
}

export function evaluateGoal(scan) {
  const g = ensureGoalState(scan);
  if (!g) return { enabled: false, solved: false };
  if (goalSolved(scan)) return { enabled: true, solved: true, status: g.status };
  if (g.spec.type === 'flag' || /flag/i.test(g.spec.winCondition)) {
    const hay = JSON.stringify({
      proofArtifacts: g.proofArtifacts,
      findings: scan.findings || [],
      candidates: scan.candidates || [],
      leads: scan.leads || [],
      requests: scan.requests || [],
      browserActions: scan.browserActions || [],
      shellRuns: scan.shellRuns || [],
      toolRuns: scan.toolRuns || [],
      blackboard: scan.blackboard || [],
      logs: (scan.logs || []).slice(-200),
    });
    const flag = matchGoalFlag(scan, hay);
    if (flag) {
      captureGoalText(scan, hay, 'scan-evidence', 'goal-validator');
      return { enabled: true, solved: true, status: g.status };
    }
  } else {
    const hasProof = g.proofArtifacts.length > 0;
    const validFinding = (scan.findings || []).some((f) => f && f.verified && f.validation && ['confirmed', 'observed'].includes(f.validation.state));
    if ((g.spec.type === 'finding' && validFinding) || (g.spec.type === 'question' && hasProof) || (g.spec.type === 'objective' && hasProof)) {
      for (const c of g.criteria) {
        if (c.status === 'pending' || c.status === 'in_progress') {
          c.status = 'proven';
          c.evidence = c.evidence || (hasProof ? 'Goal proof artifact recorded' : 'Verified finding submitted');
          c.updatedAt = nowIso();
        }
      }
      setGoalStatus(scan, 'solved', hasProof ? 'Goal proof artifact recorded' : 'Verified finding submitted');
    }
  }
  if (goalActive(scan) && g.criteria.length && g.criteria.every((c) => c.status === 'proven')) {
    setGoalStatus(scan, 'solved', 'All goal criteria proven');
  }
  return { enabled: true, solved: goalSolved(scan), status: g.status };
}

export function goalProgressSummary(scan) {
  const g = ensureGoalState(scan);
  if (!g) return '';
  const done = g.criteria.filter((c) => c.status === 'proven').length;
  const open = g.criteria.filter((c) => c.status !== 'proven').map((c) => `${c.id}:${c.text}`).join('; ');
  return `${done}/${g.criteria.length} criteria proven | status=${g.status}${open ? ` | open=${open}` : ''}${g.reason ? ` | ${g.reason}` : ''}`;
}

export function formatGoalForPrompt(scan) {
  const g = ensureGoalState(scan);
  if (!g) return '';
  const lines = [];
  lines.push('=== GOAL CONTRACT (operator goal - authoritative) ===');
  lines.push(`GOAL: ${g.spec.statement}`);
  lines.push(`TYPE: ${g.spec.type} | WIN CONDITION: ${g.spec.winCondition} | STATUS: ${g.status}${g.reason ? ` (${g.reason})` : ''}`);
  if (g.spec.target) lines.push(`GOAL TARGET: ${g.spec.target}`);
  if (g.spec.tags.length) lines.push(`GOAL CLASSES/TAGS: ${g.spec.tags.join(', ')}`);
  if (g.spec.description) lines.push(`GOAL CONTEXT: ${g.spec.description}`);
  lines.push(`REQUIRED PROOF: ${g.spec.requiredProof}`);
  lines.push('SUCCESS CRITERIA:');
  for (const c of g.criteria) lines.push(`- ${c.id} [${c.status}] ${c.text}${c.requiredEvidence ? ` | proof: ${c.requiredEvidence}` : ''}${c.evidence ? ` | evidence: ${c.evidence.slice(0, 220)}` : ''}`);
  if (g.attempts.length) {
    lines.push('RECENT EXPLOIT ATTEMPTS (do not repeat identical failed attempts):');
    for (const a of g.attempts.slice(-10)) lines.push(`- ${a.agent || 'agent'} ${a.route || ''} ${a.method || ''} status=${a.status || '?'} outcome=${a.outcome || ''}${a.blocked ? ` BLOCKED:${a.blockType || ''}` : ''}${a.success ? ' SUCCESS' : ''}`);
  }
  if (g.blockers.length) {
    lines.push('KNOWN BLOCKERS (change strategy; do not blindly repeat):');
    for (const b of g.blockers.slice(-8)) lines.push(`- ${b.type} ${b.route || ''} count=${b.count}${b.evidence ? ` | ${b.evidence.slice(0, 180)}` : ''}${b.guidance ? ` | next: ${b.guidance.slice(0, 220)}` : ''}`);
  }
  if (g.proofArtifacts.length) {
    lines.push('GOAL PROOF ARTIFACTS:');
    for (const p of g.proofArtifacts.slice(-6)) lines.push(`- ${p.type} by ${p.agent || '?'} via ${p.source || '?'}${p.artifact ? ` (${p.artifact})` : ''}: ${p.summary || ''}${p.evidence ? ` | evidence: ${String(p.evidence).slice(0, 220)}` : ''}`);
  }
  lines.push('RULE: Work on the GOAL above. Every plan step must name the criterion it advances (goal_criterion). Do not mark the goal done or fabricate proof; only a matching executed PoC/evidence/flag counts. If a strategy is blocked, record the blocker and switch approach. Respect rate limits and do not repeat identical requests.');
  return lines.join('\n');
}

export function goalContinuationStep(scan, startId = 1) {
  const g = ensureGoalState(scan);
  if (!g) return null;
  const open = g.criteria.filter((c) => c.status !== 'proven');
  const criterion = open[0] || g.criteria[0] || { id: 'g1', text: g.spec.statement };
  const blockers = g.blockers.slice(-4).map((b) => `${b.type}@${b.route || 'target'}`).join(', ');
  const lastAttempts = g.attempts.slice(-5).map((a) => `${a.method || ''} ${a.route || ''} -> ${a.status || a.outcome || '?'}`).join('; ');
  const instructions = [
    `GOAL NOT YET SOLVED: ${g.spec.statement}`,
    `Criterion to advance: ${criterion.id} - ${criterion.text}. Required proof: ${criterion.requiredEvidence || g.spec.requiredProof}.`,
    `Goal type=${g.spec.type}, winCondition=${g.spec.winCondition}, tags=${g.spec.tags.join(', ') || 'none'}.`,
    g.spec.description ? `Challenge/context: ${g.spec.description}` : '',
    lastAttempts ? `Previous attempts (do NOT repeat identical payloads/routes): ${lastAttempts}` : 'No exploit attempts recorded yet.',
    blockers ? `Known blockers (use an alternative tactic: slower pacing/session/headers/browser/endpoint/encoding/method): ${blockers}` : '',
    'Take concrete exploitation action now using http_request/browser/shell/tool_run as appropriate. Try a new payload or tactic, observe the response, record the attempt and submit a valid finding or goal proof artifact with exact evidence. If the goal is a flag challenge, actively extract the flag value (e.g. template/SQL/NoSQL/command injection, auth bypass, IDOR/data exposure, file read, deserialization) rather than only describing it. Do not stop at recon.',
  ].filter(Boolean).join('\n');
  return {
    id: `s${startId}`, title: `Advance unresolved goal: ${criterion.text}`.slice(0, 140), agent: 'exploiter',
    goal_criterion: criterion.id, instructions: instructions.slice(0, 1900), kb_queries: [],
    priority: 'high', status: 'pending', resultSummary: '', tokens: 0, startedAt: '', finishedAt: '',
  };
}

export function goalAttemptSummary(scan, limit = 12) {
  const g = ensureGoalState(scan);
  if (!g) return '';
  return g.attempts.slice(-limit).map((a) => `- ${a.agent || 'agent'} | ${a.method || ''} ${a.route || ''} | status=${a.status || '?'} | outcome=${a.outcome || ''}${a.blocked ? ` | blocked=${a.blockType || 'yes'}` : ''}${a.success ? ' | SUCCESS' : ''}`).join('\n');
}
