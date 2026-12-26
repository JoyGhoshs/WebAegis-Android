export function deriveChainCandidates(scan = {}) {
  const all = [...(scan.findings || []), ...(scan.candidates || [])];
  const leads = scan.leads || [];
  const has = (re, list = all) => list.find((f) => re.test(`${f.type || ''} ${f.category || ''} ${f.title || ''} ${f.kind || ''} ${(f.tags || []).join(' ')}`));
  const chains = [];
  const add = (id, title, findingIds, impact, priority, validate) => {
    if (chains.some((c) => c.id === id)) return;
    chains.push({ id, title, findingIds: findingIds.filter(Boolean), impact, priority, validate });
  };
  const domXss = has(/dom-xss|xss/i);
  const token = has(/token-in-storage|token in.*storage|localstorage.*token/i);
  if (domXss && token) add('chain-domxss-token-ato', 'DOM XSS + token in browser storage → account takeover candidate', [domXss.id, token.id], 'Script executing in the application origin can read the stored token and replay it against the API.', 'P1', 'Prove DOM execution with a harmless browser marker, then show the stored token is readable/replayable by the script context using controlled test accounts only.');
  const redirect = has(/open.?redirect|redirect/i);
  const oauth = has(/oauth|oidc|redirect_uri|authorization code/i, [...all, ...leads]);
  if (redirect && oauth) add('chain-redirect-oauth', 'Open redirect + OAuth callback → authorization code/token theft candidate', [redirect.id, oauth.id].filter(Boolean), 'Manipulating redirect/return/redirect_uri can leak OAuth codes/tokens to an attacker-controlled destination.', 'P1', 'Validate redirect behavior with an in-scope canary and test the OAuth flow with a controlled account; do not collect real user tokens.');
  const exposure = has(/excessive-data-exposure|data exposure/i);
  const idorLead = has(/idor|bola|object.?id/i);
  if (exposure && idorLead) add('chain-exposure-idor', 'Excessive API data exposure + object-level authorization flaw → mass data exposure candidate', [exposure.id, idorLead.id].filter(Boolean), 'Once object authorization is bypassed, sensitive fields returned by the API may be harvestable across records.', 'P1', 'Confirm one controlled cross-account/adjacent object request; report field names only and avoid bulk enumeration.');
  const secret = has(/aws-key|secret|api-key|credential|token/i);
  const admin = has(/privileged-route|admin|bfla|role/i, [...all, ...leads]);
  if (secret && admin) add('chain-secret-admin', 'Exposed credential/secret + privileged surface → unauthorized access candidate', [secret.id, admin.id].filter(Boolean), 'A valid exposed credential could grant access to privileged functionality; validate credential scope safely.', 'P1', 'Validate with read-only minimal identity check when authorized; do not dump data or perform state changes.');
  const upload = has(/upload/i);
  const traversal = has(/lfi|traversal|rce|command/i);
  if (upload && traversal) add('chain-upload-traversal', 'Upload + path traversal/RCE/file access → code execution or file read candidate', [upload.id, traversal.id].filter(Boolean), 'An upload bypass combined with path traversal or executable storage can lead to file read or code execution.', 'P1', 'Use harmless marker files/echo markers and safe-harbor only; never deploy destructive webshells or read unrelated sensitive files.');
  const cve = (scan.cveAnalysis?.cves || []).find((c) => c.verification?.verdict === 'accurate');
  const classic = has(/idor|bola|xss|auth/i, [...all, ...leads]);
  if (cve && !has(/cve/i)) add('chain-cve-surface', `Verified CVE ${cve.cve} + live surface candidate`, [classic?.id].filter(Boolean), `Verified ${cve.cve} affects ${cve.product} ${cve.version}; combine version/applicability with exposed surface behavior to prove real impact.`, 'P2', 'Complete CVE requirements → Developer safe-harbor PoC → Reviewer approval → Assessor live confirmation.');
  const logic = has(/price|mass-assignment|tamper|logic/i, [...all, ...leads]);
  const auth = has(/auth|role|privilege|session/i, [...all, ...leads]);
  if (logic && auth) add('chain-logic-auth', 'Business-logic tampering + authorization weakness → privilege/plan abuse candidate', [logic.id, auth.id].filter(Boolean), 'Client-trusted business fields combined with weak authorization can enable privilege or plan/price abuse.', 'P2', 'Replay tampered values with two roles/accounts and verify the server-side state change with controlled data.');
  return chains;
}

export function formatChains(scan) {
  const chains = deriveChainCandidates(scan);
  if (!chains.length) return 'CHAIN CANDIDATES: none derived yet.';
  return ['CHAIN CANDIDATES (validate each chain live; only valid finding ids may be cited):', ...chains.map((c) => `- ${c.id} [${c.priority}] ${c.title} | findings: ${c.findingIds.join(', ') || 'leads'} | validation: ${c.validate}`)].join('\n');
}
