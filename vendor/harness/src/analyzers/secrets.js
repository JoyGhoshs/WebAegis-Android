import { makeFinding, sha1, maskSecret } from '../findings.js';

const CWE_798 = 'CWE-798';
const OWASP_SECRETS = 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html';
const CWE_798_URL = 'https://cwe.mitre.org/data/definitions/798.html';
const CWE_522_URL = 'https://cwe.mitre.org/data/definitions/522.html';

const RULES = [
  {
    id: 'private-key', name: 'Private key material', severity: 'critical', confidence: 'high',
    re: '-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----', flags: 'g',
    cwe: CWE_798, cvssKey: 'secrets', type: 'private-key',
    summary: 'A private key block is embedded in client-side code. Anyone who can load this asset can extract the key and impersonate the associated identity or decrypt protected data.',
    remediation: 'Revoke and rotate the key immediately. Remove it from all browser-delivered assets and history. Move signing/decryption to a server-side service or use short-lived tokens issued by a backend.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'aws-access-key', name: 'AWS access key ID', severity: 'critical', confidence: 'high',
    re: '\\b((?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'aws-key',
    summary: 'An AWS access key identifier is shipped to the browser. If the paired secret key is present or was ever committed, this grants programmatic access to AWS APIs under the key\'s IAM permissions.',
    remediation: 'Deactivate the access key in IAM, audit CloudTrail for abuse, and remove it. Never ship long-lived AWS credentials to clients; use Cognito/STS scoped tokens or a backend proxy.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'aws-secret-key', name: 'AWS secret access key', severity: 'critical', confidence: 'medium',
    re: "(?:aws_secret_access_key|awsSecretAccessKey|secretAccessKey|AWS_SECRET_ACCESS_KEY)\\s*[:=]\\s*[\\'\"`]([A-Za-z0-9/+=]{32,45})[\\'\"`]", flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'aws-secret',
    summary: 'An AWS secret access key is present in client-side code or configuration. Paired with an access key ID, it allows an attacker to call AWS APIs with the key\'s permissions.',
    remediation: 'Delete/rotate the credential immediately, review CloudTrail for unauthorized calls, and replace static keys with short-lived role-assumed credentials issued server-side.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'gcp-private-key', name: 'GCP service-account private key', severity: 'critical', confidence: 'high',
    re: '"private_key"\\s*:\\s*"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----', flags: 'g',
    cwe: CWE_798, cvssKey: 'secrets', type: 'gcp-service-account',
    summary: 'A GCP service-account private key is embedded in the application bundle. This is a full machine credential that can access Google Cloud resources permitted to the service account.',
    remediation: 'Disable and rotate the service-account key, review audit logs, and never embed service-account JSON in client assets. Use Workload Identity or a backend token broker.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'google-api-key', name: 'Google API key', severity: 'medium', confidence: 'high',
    re: '\\b(AIza[0-9A-Za-z_-]{35})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'google-api-key',
    summary: 'A Google API key is exposed in client-side code. API keys are often intended for browsers, but if they are unrestricted or attached to billable/enabled APIs they can be abused for quota theft or data access.',
    remediation: 'Restrict the key to the required APIs and HTTP referrers, monitor quota, or move privileged calls behind your backend. Rotate the key if restrictions are missing.',
    refs: ['https://cloud.google.com/docs/authentication/api-keys', CWE_798_URL],
  },
  {
    id: 'stripe-secret', name: 'Stripe secret key', severity: 'critical', confidence: 'high',
    re: '\\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'stripe-secret',
    summary: 'A live Stripe secret/restricted key is present in client-side code. It can be used to read customer/payment data, create charges or issue refunds depending on its permissions.',
    remediation: 'Roll the key in the Stripe dashboard immediately, review recent API activity, and move all secret-key usage to the backend. Use limited restricted keys only server-side.',
    refs: ['https://docs.stripe.com/keys', CWE_798_URL],
  },
  {
    id: 'stripe-webhook', name: 'Stripe webhook signing secret', severity: 'high', confidence: 'high',
    re: '\\b(whsec_[A-Za-z0-9]{24,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'stripe-webhook',
    summary: 'A Stripe webhook signing secret is exposed. An attacker who knows it can forge signed webhook events that the application may trust.',
    remediation: 'Roll the webhook secret and keep it server-side only. Verify webhook signatures on the backend with the rotated secret.',
    refs: ['https://docs.stripe.com/webhooks#verify-manually', CWE_798_URL],
  },
  {
    id: 'stripe-publishable', name: 'Stripe publishable key', severity: 'info', confidence: 'high',
    re: '\\b(pk_(?:live|test)_[0-9a-zA-Z]{20,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'storage', type: 'stripe-publishable',
    summary: 'A Stripe publishable key is present. Publishable keys are designed to be public and are normally not a vulnerability; this is recorded for inventory completeness.',
    remediation: 'No action required unless the key is unexpectedly live/restricted; confirm secret keys are not shipped alongside it.',
    refs: ['https://docs.stripe.com/keys'],
  },
  {
    id: 'github-token', name: 'GitHub token', severity: 'critical', confidence: 'high',
    re: '\\b((?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}))\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'github-token',
    summary: 'A GitHub access token is embedded in client-side code. Depending on scopes it can read private repositories, modify code, or act on behalf of a user/organization.',
    remediation: 'Revoke the token in GitHub settings, review audit logs and token usage, and replace it with short-lived tokens minted by a backend or GitHub App.',
    refs: ['https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation', CWE_798_URL],
  },
  {
    id: 'gitlab-token', name: 'GitLab access token', severity: 'critical', confidence: 'high',
    re: '\\b(glpat-[A-Za-z0-9_-]{20,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'gitlab-token',
    summary: 'A GitLab personal/project access token is exposed in client-side code. It may allow reading or modifying projects and CI variables based on its scopes.',
    remediation: 'Revoke the token in GitLab, audit activity, and rotate any CI/CD secrets it could access.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'slack-token', name: 'Slack token', severity: 'high', confidence: 'high',
    re: '\\b(xox[baprs]-[A-Za-z0-9-]{10,}|xapp-\\d-[A-Za-z0-9-]{20,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'slack-token',
    summary: 'A Slack API token is exposed in client-side code. It can be used to read channels, post messages, or act as the associated bot/user depending on scopes.',
    remediation: 'Revoke the token via Slack API, rotate credentials, and move Slack integrations to a server-side component.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'twilio-api-key', name: 'Twilio API key', severity: 'high', confidence: 'medium',
    re: '\\b(SK[0-9a-f]{32})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'twilio-key',
    summary: 'A value matching the Twilio API key format is present in client-side code. Twilio API keys can send messages/place calls or read account data when paired with the account SID.',
    remediation: 'Confirm the key is live, rotate it in the Twilio console, and move SMS/voice operations behind your backend.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'sendgrid-key', name: 'SendGrid API key', severity: 'critical', confidence: 'high',
    re: '\\b(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'sendgrid-key',
    summary: 'A SendGrid API key is exposed. It can be used to send email as the organization, damaging sender reputation and enabling phishing from a trusted domain.',
    remediation: 'Delete the key in SendGrid, review sending activity, and keep email dispatch server-side.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'mailgun-key', name: 'Mailgun API key', severity: 'high', confidence: 'high',
    re: '\\b(key-[0-9a-f]{32})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'mailgun-key',
    summary: 'A Mailgun API key is present in client-side code. It can be abused to send email or query account data.',
    remediation: 'Rotate the API key in Mailgun and restrict mail-sending to backend services.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'mailchimp-key', name: 'Mailchimp API key', severity: 'high', confidence: 'high',
    re: '\\b([0-9a-f]{32}-us\\d{1,2})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'mailchimp-key',
    summary: 'A Mailchimp API key is exposed. It grants access to mailing lists and campaign data.',
    remediation: 'Revoke the key in Mailchimp, rotate it, and move list operations server-side.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'npm-token', name: 'npm access token', severity: 'high', confidence: 'high',
    re: '\\b(npm_[A-Za-z0-9]{36})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'npm-token',
    summary: 'An npm access token is exposed. It may allow publishing packages or reading private packages, enabling supply-chain compromise.',
    remediation: 'Revoke the token in npm, review recent package publishes/access, and switch to trusted publishing/OIDC.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'pypi-token', name: 'PyPI API token', severity: 'high', confidence: 'high',
    re: '\\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'pypi-token',
    summary: 'A PyPI API token is exposed, potentially allowing package uploads or project management.',
    remediation: 'Revoke the token in PyPI account settings and use scoped, short-lived trusted publishing.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'shopify-token', name: 'Shopify access token', severity: 'high', confidence: 'high',
    re: '\\b(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'shopify-token',
    summary: 'A Shopify access token is exposed in client-side code. It may allow reading or modifying store data depending on scopes.',
    remediation: 'Revoke/rotate the app credential in Shopify and keep Admin API access server-side.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'anthropic-key', name: 'Anthropic API key', severity: 'high', confidence: 'high',
    re: '\\b(sk-ant-[A-Za-z0-9_-]{20,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'anthropic-key',
    summary: 'An Anthropic API key is exposed. An attacker can use it to consume your credits and access models on your account.',
    remediation: 'Revoke the key in the Anthropic console, review usage, and proxy model calls through a backend.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'openai-key', name: 'OpenAI API key', severity: 'high', confidence: 'high',
    re: '\\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'openai-key',
    summary: 'An OpenAI API key is exposed in client-side code. It can be used to consume credits and access models on the organization\'s account.',
    remediation: 'Revoke the key in the OpenAI dashboard, review usage, and move model calls behind a backend.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'huggingface-token', name: 'Hugging Face token', severity: 'high', confidence: 'high',
    re: '\\b(hf_[A-Za-z0-9]{30,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'huggingface-token',
    summary: 'A Hugging Face access token is exposed. It can grant access to private models, datasets, spaces, and inference credits.',
    remediation: 'Revoke the token in Hugging Face settings and use server-side scoped tokens.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'digitalocean-token', name: 'DigitalOcean token', severity: 'critical', confidence: 'high',
    re: '\\b(dop_v1_[a-f0-9]{64})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'digitalocean-token',
    summary: 'A DigitalOcean personal access token is exposed, potentially granting full account API access.',
    remediation: 'Revoke the token in DigitalOcean and rotate affected infrastructure credentials.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'linear-key', name: 'Linear API key', severity: 'high', confidence: 'high',
    re: '\\b(lin_api_[A-Za-z0-9]{30,})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'linear-key',
    summary: 'A Linear API key is exposed, allowing read/write access to workspace issues and data.',
    remediation: 'Revoke the key in Linear and keep integrations server-side.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'notion-token', name: 'Notion integration token', severity: 'high', confidence: 'medium',
    re: '\\b(ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'notion-token',
    summary: 'A Notion integration token is present in client-side code. It may grant access to connected Notion pages and databases.',
    remediation: 'Revoke the integration token in Notion and move API calls server-side.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'telegram-bot-token', name: 'Telegram bot token', severity: 'high', confidence: 'high',
    re: '\\b(\\d{8,10}:[A-Za-z0-9_-]{35})\\b', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'telegram-bot-token',
    summary: 'A Telegram bot token is exposed. Anyone can control the bot and read/send messages through it.',
    remediation: 'Revoke the token via BotFather and rotate the bot credential.',
    refs: [OWASP_SECRETS, CWE_798_URL],
  },
  {
    id: 'basic-auth-url', name: 'Credentials in URL', severity: 'high', confidence: 'high',
    re: '\\b(https?://[^\\s/:\'"`<>]+:[^\\s/@\'"`<>]+@[^\\s/\'"`<>]+)', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'basic-auth-url',
    summary: 'An HTTP(S) URL with embedded username/password is present in client-side code. Credentials in URLs leak through logs, referrers and history.',
    remediation: 'Remove the credentials, rotate them, and pass authentication via headers or a backend proxy.',
    refs: [CWE_798_URL, OWASP_SECRETS],
  },
  {
    id: 'db-connection', name: 'Database connection string with credentials', severity: 'critical', confidence: 'high',
    re: '\\b((?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps):\\/\\/[^\\s/:\'"`]+:[^@\\s\'"`]+@[^\\s\'"`]+)', flags: 'g', group: 1,
    cwe: CWE_798, cvssKey: 'secrets', type: 'db-connection',
    summary: 'A database/broker connection string containing credentials is exposed to the browser. If reachable from the internet this can lead to direct data access.',
    remediation: 'Rotate the database credentials, restrict network access, and never deliver connection strings to clients.',
    refs: [CWE_798_URL, CWE_522_URL],
  },
];

const PLACEHOLDER_RE = /(example|placeholder|your[_-]|yourkey|changeme|change[_-]me|dummy|sample|test[_-]?key|insert[_-]?here|replace[_-]?me|redacted|todo|fixme|not[_-]?a[_-]?real|fake|xxxxxx|00000000|12345678|abcdefgh|password123|qwerty|<[a-z_]+>|\$\{|undefined|null)/i;

const GENERIC_KEYWORD_RE = /(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|access[_-]?key|auth[_-]?key|webhook[_-]?secret|signing[_-]?secret|password|passwd|pwd|secret|token)\s*[:=]\s*['"`]([A-Za-z0-9_\-./+=$!@#%^&*]{12,})['"`]/g;

const JWT_RE = /\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})\b/g;

export function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function lineCol(content, index) {
  const before = content.slice(0, index);
  const lines = before.split('\n');
  return { line: lines.length, column: lines[lines.length - 1].length + 1 };
}

function snippetAt(content, line, radius = 2) {
  const lines = content.split('\n');
  const start = Math.max(0, line - 1 - radius);
  const end = Math.min(lines.length, line + radius);
  return lines.slice(start, end).map((l, i) => `${start + i + 1}| ${l.trim().slice(0, 400)}`).join('\n');
}

function isPlaceholder(value, context = '') {
  if (!value) return true;
  if (PLACEHOLDER_RE.test(value)) return true;
  if (/^[a-z]+(\s+[a-z]+){2,}$/i.test(value)) return true;
  if (/^[\d.]+$/.test(value)) return true;
  if (/^(true|false|enabled|disabled|default|production|development|staging)$/i.test(value)) return true;
  if (/(process\.env|import\.meta\.env|window\.|document\.|\.getItem\(|\.getParam)/.test(value)) return true;
  if (context && /(process\.env|import\.meta\.env)/.test(context)) return true;
  if (/[/\\]/.test(value) && /\.(js|css|png|svg|json|html)$/i.test(value)) return true;
  return false;
}

function decodeJwt(token) {
  try {
    const [h, p] = token.split('.');
    const header = JSON.parse(Buffer.from(h.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    const payload = JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    return { header, payload };
  } catch {
    return null;
  }
}

function genericEvidence(rule, value, content, index) {
  const { line, column } = lineCol(content, index);
  return { line, column, snippet: snippetAt(content, line, 0), value };
}

function findingFromRule(rule, script, value, content, index, extra = {}) {
  return makeFinding({
    type: rule.type || rule.id,
    title: extra.title || `${rule.name} exposed in client-side code`,
    category: 'secrets',
    severity: rule.severity,
    confidence: rule.confidence,
    cwe: rule.cwe || CWE_798,
    cvssKey: rule.cvssKey || 'secrets',
    summary: rule.summary,
    impact: rule.impact || extra.impact || `Exposure of ${rule.name.toLowerCase()} can allow an attacker to abuse the associated service. Treat as live until proven otherwise and verify safely with read-only calls.`,
    evidence: {
      file: script.url,
      scriptId: script.id,
      ...genericEvidence(rule, value, content, index),
      value,
    },
    poc: rule.poc || 'Review the cited asset. If the credential appears live, validate only with a read-only, non-destructive API call (for example, an identity lookup) from an isolated environment. Do not perform state-changing actions.',
    remediation: rule.remediation,
    references: rule.refs || [OWASP_SECRETS, CWE_798_URL],
    tags: ['secret', rule.id, script.kind || 'external'],
    source: 'static',
    ...extra,
  });
}

function scanJwt(script, token, content, index) {
  const decoded = decodeJwt(token);
  const { line, column } = lineCol(content, index);
  const header = decoded?.header || {};
  const payload = decoded?.payload || {};
  const alg = String(header.alg || 'unknown').toLowerCase();
  const claims = Object.keys(payload).slice(0, 8).join(', ');
  const weak = alg === 'none' || alg === 'hs256';
  const severity = alg === 'none' ? 'high' : 'medium';
  return makeFinding({
    type: 'hardcoded-jwt',
    title: `Hardcoded JWT in client-side code${alg === 'none' ? ' (alg: none)' : ''}`,
    category: 'secrets',
    severity,
    confidence: 'medium',
    cwe: CWE_798,
    cvssKey: 'secrets',
    summary: `A JWT is embedded in client-side code. Decoded header alg=${alg || 'unknown'}; claims include: ${claims || 'n/a'}. Hardcoded tokens can be replayed and may reveal signing configuration.${alg === 'none' ? ' The token uses alg=none, which indicates missing signature verification.' : ''}`,
    impact: 'If the token is valid, anyone can replay it to access the associated session or API. Exposed claims may disclose internal identifiers or roles.',
    evidence: {
      file: script.url, scriptId: script.id, line, column,
      snippet: snippetAt(content, line, 0), value: token,
      key: `jwt:${sha1(payload.sub || payload.jti || token.slice(0, 24)).slice(0, 8)}`,
    },
    poc: 'Decode the token (base64url) and inspect exp/sub/scope. Test replay against the associated API only if in scope; never use it to access other users\' data.',
    remediation: 'Remove hardcoded tokens from client assets, rotate them, and issue short-lived tokens per session from the backend with strong signing algorithms.',
    references: ['https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html', CWE_798_URL],
    tags: ['secret', 'jwt', 'hardcoded'],
    source: 'static',
  });
}

export function analyzeSecrets(scripts) {
  const findings = [];
  const seen = new Set();

  for (const script of scripts) {
    const content = script.content || '';
    if (!content) continue;
    const covered = [];
    const coveredValues = new Set();

    for (const rule of RULES) {
      let re;
      try {
        re = new RegExp(rule.re, rule.flags || 'g');
      } catch {
        continue;
      }
      let match;
      let guard = 0;
      while ((match = re.exec(content)) !== null && guard++ < 2000) {
        const raw = match[rule.group ?? 0] || match[0];
        const index = match.index + (match[0].indexOf(raw) >= 0 ? match[0].indexOf(raw) : 0);
        const value = raw.trim();
        if (!value || value.length > 2000) continue;
        if (rule.id !== 'private-key' && rule.id !== 'gcp-private-key' && isPlaceholder(value)) continue;
        if (rule.id === 'twilio-api-key' && !/twilio/i.test(content.slice(Math.max(0, index - 300), index + 300))) continue;

        const key = `${rule.id}|${hashValue(value)}`;
        if (seen.has(key) || coveredValues.has(value)) continue;
        const dupSpan = covered.some(([s, e]) => index >= s && index < e);
        if (dupSpan) continue;

        seen.add(key);
        coveredValues.add(value);
        covered.push([match.index, match.index + match[0].length]);
        findings.push(findingFromRule(rule, script, value, content, index));
      }
    }

    // JWT literal detection
    let jm;
    JWT_RE.lastIndex = 0;
    while ((jm = JWT_RE.exec(content)) !== null) {
      const token = jm[1];
      if (coveredValues.has(token) || isPlaceholder(token)) continue;
      const key = `jwt|${hashValue(token)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      coveredValues.add(token);
      findings.push(scanJwt(script, token, content, jm.index));
    }

    // Generic keyword-based secret rule
    let gm;
    const genericRe = new RegExp(GENERIC_KEYWORD_RE.source, 'g');
    while ((gm = genericRe.exec(content)) !== null) {
      const value = gm[1];
      if (value.length < 12 || value.length > 300) continue;
      if (isPlaceholder(value)) continue;
      if (coveredValues.has(value)) continue;
      const idx = gm.index + gm[0].indexOf(value);
      if (covered.some(([s, e]) => idx >= s && idx < e)) continue;
      if (shannonEntropy(value) < 3.25) continue;
      if (/^[a-z0-9]+(\.[a-z0-9]+)+$/i.test(value) && !/[A-Z]/.test(value)) continue;
      const keyStart = gm.index;
      const ctx = content.slice(Math.max(0, keyStart - 40), keyStart + gm[0].length);
      const keyword = (ctx.match(/(api[_-]?key|apikey|secret|token|password|passwd|pwd|private[_-]?key|client[_-]?secret)/i) || ['secret'])[0].toLowerCase();
      const highish = /secret|private|token|password|pwd/.test(keyword);
      const key = `generic|${hashValue(value)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      coveredValues.add(value);
      covered.push([gm.index, gm.index + gm[0].length]);
      const { line, column } = lineCol(content, idx);
      findings.push(makeFinding({
        type: 'generic-secret',
        title: `Possible hardcoded ${keyword.replace(/[_-]/g, ' ')} in client-side code`,
        category: 'secrets',
        severity: highish ? 'high' : 'medium',
        confidence: 'medium',
        cwe: CWE_798,
        cvssKey: 'secrets',
        summary: `A literal assigned to a '${keyword}' field has high entropy (${shannonEntropy(value).toFixed(1)} bits/char) and appears to be a credential. Generic detection can produce false positives — verify the value's purpose before reporting.`,
        impact: 'If the literal is a live credential, an attacker can extract it from the bundle and use it against the associated service.',
        evidence: { file: script.url, scriptId: script.id, line, column, snippet: snippetAt(content, line, 0), value },
        poc: 'Inspect the surrounding code to understand where the value is used and whether it is a placeholder, public identifier, or live secret. Validate only with a safe read-only call.',
        remediation: 'Move secrets server-side, rotate exposed values, and load client configuration from non-sensitive, scoped identifiers.',
        references: [OWASP_SECRETS, CWE_798_URL],
        tags: ['secret', 'generic', 'needs-verification'],
        source: 'static',
      }));
    }

    // Firebase client config — public by design, but rules must be checked.
    const fbMatch = content.match(/apiKey["']?\s*[:=]\s*["'](AIza[^"']+)["'][\s\S]{0,500}?(databaseURL|storageBucket|projectId)["']?\s*[:=]\s*["']([^"']+)["']/i);
    if (fbMatch) {
      const idx = fbMatch.index || 0;
      const { line, column } = lineCol(content, idx);
      const fbKey = `firebase|${hashValue(fbMatch[1])}`;
      if (!seen.has(fbKey)) {
        seen.add(fbKey);
        findings.push(makeFinding({
          type: 'firebase-config',
          title: 'Firebase configuration exposed in client bundle',
          category: 'config',
          severity: 'low',
          confidence: 'medium',
          cwe: 'CWE-200',
          cvssKey: 'source-map',
          summary: 'Firebase project configuration (API key, database/storage URL) is embedded in the client. Firebase web config is normally public, but weak Realtime Database/Firestore/Storage security rules would allow unauthorized data access.',
          impact: 'Only a finding if backend security rules are permissive. If they are, an attacker could read or modify application data.',
          evidence: { file: script.url, scriptId: script.id, line, column, snippet: snippetAt(content, line, 0), value: fbMatch[1] },
          poc: 'Identify the project ID. In a test account, attempt a read of the Realtime Database root or Storage listing. Stop if access is denied. Do not modify data.',
          remediation: 'Ensure Firebase security rules deny by default and scope access per authenticated user; restrict API key usage to intended APIs/referrers.',
          references: ['https://firebase.google.com/docs/rules', 'https://cwe.mitre.org/data/definitions/200.html'],
          tags: ['firebase', 'config'],
          source: 'static',
        }));
      }
    }
  }

  return findings;
}

function hashValue(value) {
  return sha1(String(value)).slice(0, 16);
}

export function redactForLog(value) {
  return maskSecret(value);
}

export const SECRET_RULE_COUNT = RULES.length;
