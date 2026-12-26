# Web Application Vulnerability Playbook (Impact-First)

This reference covers the server-side and logic attack surface that client-side JavaScript
exposes: authentication bypass, authorization failures (IDOR/BOLA/BFLA, privilege
escalation), feature/paywall bypass, payment and business-logic abuse, and excessive API
data exposure. The JSpectre swarm's **Access Control**, **Auth & Session**, **Business
Logic**, **Recon & Web Structure** and **API & Config** agents use this playbook together
with the captured HTML, JS, forms, observed API traffic and — when enabled — bounded
read-only probes.

**Core rule: impact over volume.** A finding is only worth reporting when you can state a
concrete attacker outcome and back it with evidence (code, observed response, or a safe
probe). Everything else is a **lead** on the blackboard / in the leads section. Never inflate
a theoretical weakness into a finding.

---

## 1. Authentication attacks

| Attack | Signals / where to look | Safe verification |
|---|---|---|
| Default / weak credentials | Login form, API login, demo/test accounts, config in JS | Try documented defaults only against in-scope login; rate-limit respect |
| Hardcoded credentials | `username:` + `password:` pairs, config objects in bundles/source maps | Report masked; test only against the in-scope login |
| Auth bypass via forced browsing | Protected pages/APIs reachable without session; client-only redirects | Request protected route/API with no cookie/token; compare with logged-in response |
| Missing auth on API vs UI | UI hides page but API responds to direct calls | Call API unauthenticated; look for 200 + data instead of 401/403 |
| HTTP method / path bypass | GET vs POST, `/api/admin` vs `/api/admin/`, `..;/`, trailing slash, case | Only harmless GET/HEAD variants with your own session; report method override if proven |
| JWT weaknesses | `alg:none`, missing signature verification, weak HS256 secret, no `exp`/`aud`, role claims trusted from client, `kid` injection | Decode with `get_auth_context`; tamper claims only if program allows; safest is code-level proof + token replay of your own token |
| Session fixation / rotation | Session cookie unchanged after login, token in URL | Inspect Set-Cookie before/after login using your account |
| Cookie flags | Missing `Secure`/`HttpOnly`/`SameSite` on session cookie | Browser-observed; combine with XSS to show impact |
| OAuth / OIDC | `redirect_uri`, missing/weak `state`, implicit `response_type=token`, PKCE absent, open redirect on callback | Inspect auth request; try benign redirect_uri variations (own client), never attack third-party accounts |
| Password reset / OTP / MFA | Reset token length/reuse/expiry, Host header poisoning of reset link, user enumeration via messages/status/timing, OTP brute force, MFA step skippable | Request reset for your own account; change Host only for canary domain; do not brute force |
| Registration / invite abuse | Invite codes, referral/rewards on signup, email verification bypass | Use your own test email/accounts; check whether verification state is trusted from client |

**High-impact proof:** logging in as another role, reaching a protected function without the
required role/plan, resetting a password without owning the email, or a JWT claim tamper
that the server accepts.

---

## 2. Authorization: IDOR / BOLA / BFLA / privilege escalation

**Definitions**
- **BOLA / IDOR** — object-level: user A's session can read/modify object belonging to user B
  by changing an identifier (path, query, body, GraphQL node id, websocket channel).
- **BFLA** — function-level: user A can invoke an endpoint/function reserved for another
  role (admin export, internal tools, debug actions).
- **Privilege escalation** — vertical (user → admin), horizontal (user → other user), or
  tenant-to-tenant (multi-tenant apps).

**Where to look**
- Observed authenticated GET JSON endpoints with numeric/UUID identifiers
  (`/api/account/1042`, `/api/invoices/…?id=…`) — `get_leads` → `idor-candidate`.
- Parameterized routes in JS (`/users/${id}`, `/orders/:id`), batch endpoints
  (`?ids=1,2,3`), nested resources (`/accounts/42/invoices/7`).
- Privileged/admin/export/internal/debug routes referenced in HTML/JS
  (`privileged-route` leads) and client-side role checks (`authz-client-gate`).
- Client-side feature/plan checks (`feature-gate-bypass`) — plan/tier/entitlement is
  enforced only in UI; test whether API returns premium data/actions for lower tiers.
- Mass assignment controls: payloads carrying `role`, `isAdmin`, `plan`, `credits`,
  `userId`, `ownerId`, `tenantId` (`mass-assignment` leads).
- Multi-tenant hints: tenant/org fields, subdomains, `X-Tenant-Id`-style headers.

**Verification (authorized targets only)**
1. Use **two accounts you control** (or your own account + a neighbour identifier on a
   demo/test target). Record own request and object id.
2. Compare the response for a **single adjacent identifier** using a read-only GET with
   your session. Confirm the returned object is a different record (id matches the
   requested id, fields differ).
3. Cite **field names only** — never paste other users' PII into findings, blackboard,
   reports or chat. Stop after proof; do not enumerate.
4. For BFLA/feature bypass: call the privileged/premium route with the lowest-privilege
   account; show the difference vs the UI gate. For state-changing functions, do not
   execute writes during automated testing — describe the safest manual test for the user.

**JSpectre automation:** with credentials + *"Allow safe read-only GET probes"* enabled, the
harness observes the authenticated session's numeric object GETs, sends **one** same-origin
GET to the neighbouring id, and emits a behaviorally **verified** `bola-idor` finding if the
response is a different object whose id matches the neighbour. Max 12 probes per scan; GET
only; state-changing-looking routes are refused; every probe is logged.

---

## 3. Business logic & feature abuse

| Class | Client-side signals | Impact |
|---|---|---|
| Price / amount tampering | `price`, `amount`, `total`, `unitPrice`, `fee`, `shipping`, `cost` in JSON body built in JS or hidden inputs | Pay less, bypass minimums |
| Quantity / negative values | `quantity`, `qty` accepted from client; negative/zero checks only in UI | Free/negative totals, inventory abuse |
| Discount / coupon stacking | `discount`, `coupon`, `couponCode`, `promo` client-sent; client-side eligibility checks | Free services / margin loss |
| Plan / tier / credits | `plan`, `tier`, `credits`, `balance` in request; plan checks in JS (`me.plan === …`) | Paywall bypass, unlimited credits |
| Mass assignment | Extra privileged fields in POST/PUT/PATCH body (`role`, `isAdmin`, `verified`, `status`) | Privilege escalation, feature unlock |
| Workflow / state machine | Multi-step flows (checkout, KYC, onboarding, approval) where step/status is client-controlled (`step`, `status`, `approved`) | Skip verification/payment/approval |
| Race conditions | Coupon redeem, withdraw, refund, follow/like, voting; hints of non-idempotent server calls | Double spend / duplicated rewards |
| Referral / trial abuse | Signup bonuses, invite codes, trial flags in client, email verification gating | Free credits / repeated payouts |
| Rate-limit / enumeration gaps | Login/OTP/reset/invite endpoints; distinct error messages | Account enumeration, brute force |

**Where to look:** `get_leads` (`price-tampering`, `mass-assignment`, `feature-gate-bypass`,
`hidden-field-tampering`), `list_forms` (hidden inputs), `list_api_samples` (request
bodies, response shapes), `search_code` for `fetch(`/`axios` payloads and client-side
gating conditions.

**Verification rules**
- Read-only, test accounts only. Never execute real payments/transfers.
- For pricing/logic, the impact proof is typically a server-side validation gap visible
  from code/observed responses or a safe test-mode transaction. If you cannot prove it
  safely, present as a lead with an exact manual test recipe for the user.
- Do not report "client sends price" alone unless the server is shown/believed to trust it
  — explain the specific check missing and the impact.

---

## 4. API & data exposure

- **Excessive data exposure** — authenticated APIs returning fields the UI never uses:
  `internalNotes`, `billingEmail`, `salary`, `ssn`, `passwordHash`, `secret`, `apiKey`,
  `creditCard`, `cvv`, `bankAccount`, internal flags/roles. Observed responses are scanned
  automatically; findings cite field names only.
- **GraphQL** — introspection enabled, field suggestions, missing field-level auth,
  IDOR through node/global IDs, mutations callable by lower roles.
- **CORS with credentials** — reflected origin + `Allow-Credentials: true` (or wildcard +
  credentials misconfig).
- **Secret exposure** — separate secrets analyzer (cloud/VCS/payment keys, JWTs).
- **Source maps** — original source disclosure (medium) often includes additional secrets,
  internal hostnames and comments.
- **Debug/internal surfaces** — `/actuator`, `/swagger`, `/debug`, internal APIs, verbose
  errors, source maps, stack traces.

---

## 5. From lead to finding: the confirmation workflow

1. **Collect evidence** — use `get_leads`, `list_forms`, `list_api_samples`, `search_html`,
   `get_auth_context`, `search_code`, `read_script`, `list_endpoints`.
2. **Form a hypothesis** with attacker impact: *who* (no auth / low-priv account / another
   tenant) can do *what* (read/modify data, unlock feature, skip payment, escalate).
3. **Verify with the safest available evidence**:
   - code + observed response (high confidence, no active action),
   - one read-only same-origin GET probe (only if enabled + authenticated; cite field
     names, never values),
   - otherwise leave as a lead with the exact manual two-account test.
4. **Submit** via `submit_finding` with: category (`access-control`, `logic`, `auth`, `api`,
   `secrets`, `xss`, `config`, `supply-chain`), concrete summary/impact, evidence, safe
   PoC, remediation, estimated priority; set `verified: true` only when behaviorally
   confirmed. Mark confidence `confirmed` only for verified behaviour.
5. **Do not submit**: hypothetical server behaviour with no evidence, best-practice-only
   observations, informational headers, or anything requiring accessing real users' data.

---

## 6. Using the harness for authenticated web/logic review

**UI:** New Scan → *Authenticated crawl* → choose login mode, enter login URL/credentials →
enable *Allow safe read-only GET probes* → launch. Or click **Use demo login** to target
the bundled demo (`/demo/api/login`, `analyst` / `analyst123`).

**CLI:**

```bash
node src/cli.js https://target.example --authorized --mode swarm \
  --login-url /api/login --login-mode api-json \
  --username 'tester@example.com' --password "$TEST_PASSWORD" \
  --allow-probes --provider openai --model gpt-5.4-mini --out report.md

# Browser-form login (fills the login page; handles SPA/localStorage tokens)
node src/cli.js https://target.example --authorized --mode offline \
  --login-url /login --login-mode browser-form \
  --username tester --password "$TEST_PASSWORD" \
  --username-selector '#email' --password-selector '#password' --submit-selector 'button[type=submit]'
```

**Login modes**
- `api-json` — POST JSON `{<usernameField>: username, <passwordField>: password}` to login URL.
- `api-form` — POST `application/x-www-form-urlencoded`.
- `browser-form` — headless browser fills and submits the login page (use for JS-driven
  SPAs, CSRF tokens, redirects, localStorage tokens).
- Manual session: supply `--auth-header "Authorization: Bearer …"` / `--cookie "sid=…"`
  (UI: Auth headers / Cookies fields). On `api-*` login, `--token-field token` attaches a
  Bearer token from the JSON response; cookies from Set-Cookie are attached automatically.

**What the authenticated scan adds:** protected pages & scripts, observed authenticated
API requests/responses (request bodies redacted for passwords/tokens), forms, `authStatus`,
client-side role/plan guards, login/reset/OAuth leads, excessive-data findings, and — with
probes enabled — a bounded behavioural BOLA/IDOR check. Credentials, cookies, tokens and
probe response bodies are never written to reports, history or agent-visible findings.

**Agents with web/logic focus (7 specialists + synthesis lead):**
Recon & Web Structure · Secret Hunter · XSS & DOM · **Access Control** · **Auth & Session** ·
**Business Logic** · API & Config · Synthesis Lead. Access/Auth/Logic/Rules agents can call
`http_get` (same-origin GET only, max 12, opt-in + authenticated) for safe verification.

---

## 7. Quick checklist for high-impact web findings

- [ ] Was an authenticated session captured, and which pages/APIs became reachable?
- [ ] Any observed GET JSON endpoint with a client-supplied object id? → BOLA/IDOR test.
- [ ] Any admin/export/internal route referenced? → unauth + low-priv requests.
- [ ] Any client-side role/plan/feature gate? → server-side enforcement test.
- [ ] Any price/amount/discount/plan/role field in a request body or hidden input? →
  tampering/mass-assignment test.
- [ ] Any sensitive field names in observed API responses? → excessive data exposure.
- [ ] Login/reset/OTP/OAuth flows present? → auth-specific leads.
- [ ] Did the probes confirm an ownership gap? → mark verified, cite field names only.
- [ ] Is every unconfirmed item kept as a **lead** rather than a finding?
