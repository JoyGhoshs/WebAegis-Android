const PLANS = [
  {
    id: 'idor-bola', re: /idor|bola|object.?level|broken object/i, category: 'access-control',
    requiredEvidence: ['exact endpoint/method + object id', 'attacker and victim/adjacent object context', 'response diff: status/content-type/field names/length'],
    steps: ['Identify object ids and ownership from list/search/profile APIs.', 'Use controlled account A to request own object.', 'Request the same object/adjacent controlled object with account B (or lower-priv session); GET first, write only on test data.', 'Capture exact request/response, field names only (mask PII/secrets).'],
    proofArtifact: 'Request/response pair or diff proving cross-object access with role/session context; no bulk enumeration; two-account or read-only-probe evidence.',
    reject: ['static id guess only', 'UI-only role gate', 'raw victim PII', 'bulk enumeration'],
  },
  {
    id: 'xss', re: /xss|dom|postmessage|reflected|stored/i, category: 'xss',
    requiredEvidence: ['source→sink evidence (file/line or URL/param/body)', 'harmless marker payload', 'browser/reflection proof'],
    steps: ['Trace source to sink and encoding context.', 'Inject a harmless unique marker via URL/parameter/form with controlled account.', 'Use browser_open/eval to observe title/DOM/console change or reflection; capture evidence.', 'Assess impact (session/token access, privileged action) with controlled accounts only.'],
    proofArtifact: 'Browser marker/title/DOM evidence or exact reflection response proving executable context; screenshot/HAR slice if available.',
    reject: ['self-XSS without delivery', 'unencoded reflection without context', 'missing CSP alone'],
  },
  {
    id: 'open-redirect', re: /open.?redirect|redirect/i, category: 'web',
    requiredEvidence: ['redirect parameter/endpoint', 'canary destination', 'Location/status proof'],
    steps: ['Identify return/next/url/redirect parameters.', 'Request with an in-scope canary destination and redirects disabled/manual.', 'Verify Location/3xx/JS navigation behavior.', 'Assess chaining (OAuth/SSO) only within authorized scope.'],
    proofArtifact: 'Response status + Location header or browser navigation showing external canary redirect.',
    reject: ['blind redirect guess', 'redirect without Location evidence', 'metadata/internal probes out of scope'],
  },
  {
    id: 'sqli', re: /sqli|sql injection/i, category: 'injection',
    requiredEvidence: ['injectable parameter/endpoint', 'baseline vs payload differential', 'safe boolean/error/time evidence'],
    steps: ['Establish baseline request/response.', 'Test single quote/boolean pair/time delay parameters with harmless probes.', 'Compare status/length/body markers; avoid data dumping and destructive queries.', 'Confirm with minimal repeatable payload; report parameter and DB error/behavior evidence.'],
    proofArtifact: 'Baseline vs payload responses showing deterministic error/boolean/time differential.',
    reject: ['scanner-only alert', 'destructive or stacked destructive queries', 'data dump beyond minimum'],
  },
  {
    id: 'ssrf', re: /ssrf|server.?side request/i, category: 'injection',
    requiredEvidence: ['URL/fetch/proxy parameter', 'unique Interactsh OOB payload (ssrf_test)', 'matching OOB interaction with protocol/remote address/timestamp', 'baseline vs injected request evidence'],
    steps: ['Find URL/callback/webhook/proxy/fetch parameters.', 'Call ssrf_test with the target URL, location (query/json/form/header/path), param and a unique OOB template; it sends a benign baseline and a unique Interactsh payload without targeting metadata/private services.', 'Poll for a matching interaction via ssrf_test/oob_poll (DNS or HTTP); do not claim SSRF without a matching full-id/path token callback.', 'Capture request/response plus the OOB interaction, then call submit_finding with verified:true and oob_test_id (or leave unconfirmed/candidate if no callback or infra_error).'],
    proofArtifact: 'Interactsh interaction (protocol, remote address, timestamp, raw request/response, payload URL) correlated to the injected parameter + baseline/injected request evidence.',
    reject: ['blind external URL guess', 'no matching OOB interaction', 'unrelated/unmatched interaction', 'metadata/internal probes out of scope', 'infra_error treated as negative'],
  },
  {
    id: 'auth', re: /auth|login|session|jwt|oauth|password|mfa/i, category: 'auth',
    requiredEvidence: ['auth flow endpoint and role/session context', 'controlled account/token test', 'before/after access proof'],
    steps: ['Map login/registration/reset/OAuth/JWT flows.', 'Test documented/default credentials or token manipulation with controlled accounts only.', 'Verify session/token acceptance or role change against a protected endpoint.', 'Capture request/response/token summary (masked) and access evidence.'],
    proofArtifact: 'Controlled account flow + protected resource access or role escalation evidence; token values masked.',
    reject: ['user enumeration alone', 'rate-limit absence alone', 'theoretical JWT issue without token test'],
  },
  {
    id: 'secrets', re: /secret|api.?key|credential|token/i, category: 'secrets',
    requiredEvidence: ['masked value + file/line or endpoint', 'context evidence (delivered asset/config)', 'safe validation evidence or impact reasoning'],
    steps: ['Inspect artifact context and pattern validity.', 'Confirm secret is real and delivered (not placeholder/publishable).', 'Validator/assessor validates safely read-only only when authorized; no data dumps.', 'Report masked value/hash, location and impact scope.'],
    proofArtifact: 'Masked location/hash + context snippet + safe read-only validation result if performed.',
    reject: ['placeholder/test/dummy', 'publishable key', 'raw secret in report'],
  },
  {
    id: 'logic', re: /price|logic|tamper|mass.?assignment|role|plan|coupon|quantity/i, category: 'logic',
    requiredEvidence: ['exact parameter/body changed', 'baseline vs tampered response', 'observed server-side effect'],
    steps: ['Map client-trusted business fields.', 'Change one field at a time and replay with controlled account.', 'Observe response and server-side state/effect (order/plan/credit/role).', 'Confirm rule violation with before/after evidence.'],
    proofArtifact: 'Before/after state + request/response showing business-rule bypass with test data only.',
    reject: ['client-only gate', 'no server-side effect', 'real payment/destructive action'],
  },
  {
    id: 'upload-rce-lfi-ssti', re: /upload|lfi|rce|command|ssti|xxe/i, category: 'injection',
    requiredEvidence: ['endpoint/parameter/file field', 'harmless marker payload', 'response marker/file/evaluation evidence'],
    steps: ['Identify the vulnerable input/handler.', 'Use harmless marker file/echo/arithmetic probe in isolated scope; no destructive payloads.', 'Verify marker in response/accessible path/evaluated output.', 'Use safe-harbor workflow for downloaded/CVE PoCs.', 'Capture exact request/response and marker.'],
    proofArtifact: 'Safe marker confirmation in response/evaluated output/accessible test artifact; safe-harbor review for PoCs.',
    reject: ['destructive payload/reverse shell', 'unverified scanner output', 'sensitive exfiltration beyond proof'],
  },
  {
    id: 'cve-poc', re: /cve-\d{4}-\d{4,}|cve/i, category: 'supply-chain',
    requiredEvidence: ['verified CVE (verify_cve) with affected version/range', 'requirements document', 'safe-harbor copy + approved poc_review', 'live confirmation evidence'],
    steps: ['Verify product/version and CVE applicability with cve_intel/web/KB; call verify_cve.', 'Create requirements via poc_requirements.', 'Developer downloads/recreates PoC and runs safe_harbor_prepare.', 'Reviewer approves match/safety with poc_review.', 'Assessor runs approved safe copy via poc_test and confirms live with http_request/browser; submit verified finding.'],
    proofArtifact: 'verify_cve accurate/uncertain + requirements path + original/safe hashes + poc_review approved + live confirmation request/response/marker.',
    reject: ['wrong product/version CVE', 'unreviewed PoC', 'original script execution', 'destructive payloads', 'no live confirmation'],
  },
  {
    id: 'request-smuggling', re: /request.?smuggl|desync|cl\\.te|te\\.cl/i, category: 'injection',
    requiredEvidence: ['front-end/back-end parser behavior', 'controlled harmless smuggled marker/prefix', 'second-request differential or timing evidence'],
    steps: ['Map proxy/backend behavior with safe baseline.', 'Use one bounded harmless CL.TE/TE.CL/TE.TE/CL.0 probe with unique marker and controlled path.', 'Confirm marker appears on a subsequent clean request or desync timing is deterministic; do not poison shared traffic.', 'Submit with exact raw request evidence and impact, otherwise invalidate_candidate.'],
    proofArtifact: 'Raw request sequence + second-request marker/desync differential proving smuggling behavior.',
    reject: ['destructive queue poisoning', 'affecting other users', 'speculative parser guess'],
  },
  {
    id: 'cache-poisoning', re: /cache.?poison|cache.?deception|web cache/i, category: 'web',
    requiredEvidence: ['cache key vs unkeyed input', 'unique harmless cached marker/location', 'second clean request showing cached response'],
    steps: ['Baseline cache headers/key behavior with unique path.', 'Send one harmless unkeyed header/param probe with unique marker on controlled path.', 'Fetch clean URL and confirm cached injected marker/redirect from cache; never poison shared production paths broadly.', 'Submit with cache evidence and impact, otherwise invalidate_candidate.'],
    proofArtifact: 'Two-request cache hit evidence showing injected harmless marker/cache key.',
    reject: ['broad production poisoning', 'uncached response only', 'speculative header'],
  },
  {
    id: 'race-condition', re: /race.?condition|toctou|concurrent.?state/i, category: 'logic',
    requiredEvidence: ['single-use invariant/state', 'bounded parallel test requests on controlled data', 'before/after state violation'],
    steps: ['Map state-changing endpoint and invariant with controlled account/object.', 'Send small bounded parallel burst (2-10) on reversible test data within governor.', 'Confirm multiple successes/over-credit/state violation with exact responses and before/after state.', 'Submit with state evidence and impact, otherwise invalidate_candidate.'],
    proofArtifact: 'Bounded parallel requests + statuses + before/after server state showing invariant bypass.',
    reject: ['mass requests/DoS', 'uncontrolled real-user data', 'single normal success'],
  },
  {
    id: 'oauth-jwt', re: /oauth|oidc|jwt|saml|sso/i, category: 'auth',
    requiredEvidence: ['controlled account flow/token', 'tampered claim/flow condition', 'protected resource acceptance/rejection differential'],
    steps: ['Map login/callback/token validation with controlled accounts (mask tokens).', 'Test safe flow/claim variants: redirect_uri/state/nonce/audience/issuer/expiry/role/tenant on test accounts.', 'Prove protected resource access or token acceptance that should be rejected; never attack real providers/users.', 'Submit with masked claim/request evidence; otherwise invalidate_candidate.'],
    proofArtifact: 'Controlled-account token/flow evidence + protected resource diff (claims masked).',
    reject: ['theoretical algorithm guess', 'real provider/user attack', 'raw token exposure'],
  },
  {
    id: 'websocket', re: /websocket|\\bws\\b|socket\\.io/i, category: 'api',
    requiredEvidence: ['ws endpoint/handshake context', 'controlled test channel/object', 'unauthorized frame/read/write evidence'],
    steps: ['Discover ws/wss handshake and origin/cookie/token checks.', 'Compare authorized vs unauthorized session/origin on controlled test channel/object.', 'Test message/object authorization and harmless marker injection; capture frame evidence without spamming/disrupting others.', 'Submit with exact handshake/frame evidence and impact; otherwise invalidate_candidate.'],
    proofArtifact: 'Handshake + message frame evidence showing unauthorized read/write or authorization bypass.',
    reject: ['disrupting other users', 'message spam', 'no frame evidence'],
  },
  {
    id: 'graphql-shadow', re: /graphql|gql|shadow api/i, category: 'api',
    requiredEvidence: ['GraphQL operation/endpoint', 'role/object/session context', 'unauthorized field/mutation response evidence'],
    steps: ['Inspect schema/queries/mutations/aliases/batching and field-level auth with controlled accounts.', 'Test object/field authorization, excessive data exposure, batching/alias bypass and shadow endpoints using harmless queries.', 'Avoid deep/expensive queries and raw PII dumps; capture exact operation + field names/statuses.', 'Submit with impact and endpoint evidence; otherwise invalidate_candidate.'],
    proofArtifact: 'GraphQL request/response comparison across roles/objects with field names and statuses.',
    reject: ['introspection alone', 'expensive/deep query DoS', 'rapid schema dump'],
  },
  {
    id: 'upload-chain', re: /upload.?chain|archive.?extract|polyglot|file.?upload/i, category: 'injection',
    requiredEvidence: ['upload/processing/serving path', 'benign marker file', 'controlled access/parse/execution evidence'],
    steps: ['Map upload -> processing -> serving chain; baseline safe marker file.', 'Test benign marker/extension/content variants and controlled traversal/XXE/SSRF processing chain; no webshell, overwrite or bulk traversal.', 'Prove marker is served/parsed/executed in controlled context with exact request/response.', 'Submit with impact evidence; otherwise invalidate_candidate.'],
    proofArtifact: 'Uploaded marker reachability/processing evidence with exact requests.',
    reject: ['webshell', 'destructive overwrite', 'sensitive file dump'],
  },
  {
    id: 'api-data', re: /api|graphql|swagger|openapi|data.?exposure|cors/i, category: 'api',
    requiredEvidence: ['endpoint/operation', 'role/session context', 'response field/data evidence (field names only)'],
    steps: ['Map endpoint/operation and auth requirements.', 'Compare responses across roles/objects; check sensitive field names, docs, CORS, GraphQL authorization.', 'Confirm boundary with controlled accounts; avoid dumping raw PII/secrets.', 'Capture request/response evidence and impact.'],
    proofArtifact: 'Role/object response comparison + sensitive field names/statuses; masked evidence.',
    reject: ['unauthenticated docs alone', 'wildcard CORS alone', 'raw PII dump'],
  },
];

export function proofPlanFor(thing = {}) {
  const text = `${thing.category || ''} ${thing.type || ''} ${thing.title || ''} ${thing.summary || ''} ${(thing.tags || []).join(' ')}`;
  const plan = PLANS.find((p) => p.re.test(text)) || PLANS[PLANS.length - 1];
  return { id: plan.id, category: plan.category, requiredEvidence: plan.requiredEvidence, steps: plan.steps, proofArtifact: plan.proofArtifact, reject: plan.reject };
}

export function formatProofPlan(thing) {
  const p = proofPlanFor(thing);
  return [`PROOF PLAN (${p.id}):`, `- required: ${p.requiredEvidence.join(' | ')}`, ...p.steps.map((s, i) => `${i + 1}. ${s}`), `- artifact: ${p.proofArtifact}`, `- reject: ${p.reject.join('; ')}`].join('\n');
}
