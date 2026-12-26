import * as acorn from 'acorn';
import * as walk from 'acorn-walk';
import { makeFinding } from '../findings.js';

const JQUERY_HTML_SINKS = new Set(['html', 'append', 'prepend', 'before', 'after', 'replaceWith', 'wrap', 'wrapInner', 'wrapAll', 'parseHTML', 'insertAdjacentHTML']);
const PURE_JS_EXEC = new Set(['eval']);
const TIMER_FUNCS = new Set(['setTimeout', 'setInterval']);
const LOCATION_ASSIGN = new Set(['assign', 'replace']);
const URL_CTORS = new Set(['URL', 'URLSearchParams']);
const POLLUTION_CALLEES = /(?:^|\.)(deepMerge|mergeDeep|deepExtend|deepAssign|mergeWith|defaultsDeep|merge|extend|set|setWith)$/i;

const SOURCE_ROOTS = new Set(['location']);
const SOURCE_PATHS = [
  /^(?:window\.|document\.|self\.)?location$/,
  /^(?:window\.|document\.|self\.)?location\.(?:search|hash|href|pathname|toString)$/,
  /^(?:window\.|document\.)?document\.(?:URL|documentURI|referrer|cookie)$/,
  /^(?:window\.)?name$/,
  /^(?:window\.)?(?:localStorage|sessionStorage)\.(?:getItem|[A-Za-z0-9_$]+)$/,
];
const SAFE_LOCATION_PROPS = /^(?:window\.|document\.|self\.)?location\.(?:origin|protocol|host|hostname|port|ancestorOrigins)$/;
const SAFE_FUNCTIONS = /(?:^|\.)(?:parseInt|parseFloat|Number|Boolean|BigInt)$/;
const SANITIZER_FUNCTIONS = /(?:^|\.)(?:DOMPurify\.sanitize|sanitizeHtml|sanitizeHTML|escapeHtml|escapeHTML|htmlEscape|escapeAttr|escapeAttribute|encodeURIComponent|encodeURI|filterXSS|xssFilter|striptags|he\.encode|validator\.escape|_.escape|safeHtml)$/i;

function unwrap(node) {
  let n = node;
  while (n && (n.type === 'ChainExpression' || n.type === 'ParenthesizedExpression')) n = n.expression;
  return n;
}

function memberPath(node) {
  const n = unwrap(node);
  if (!n) return '';
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression') {
    const obj = memberPath(n.object);
    let prop = '';
    if (!n.computed && n.property.type === 'Identifier') prop = n.property.name;
    else if (n.computed && n.property.type === 'Literal') prop = String(n.property.value);
    else if (n.computed) prop = '[]';
    return obj ? `${obj}.${prop}` : prop;
  }
  if (n.type === 'CallExpression') {
    const c = memberPath(n.callee);
    return `${c}()`;
  }
  if (n.type === 'Literal') return String(n.value);
  return '';
}

function isSourcePath(path) {
  if (!path) return false;
  if (SAFE_LOCATION_PROPS.test(path)) return false;
  if (SOURCE_PATHS.some((re) => re.test(path))) return true;
  // postMessage event.data is handled by the dedicated origin-check analysis, not as a generic source.
  if (SOURCE_ROOTS.has(path)) return true;
  if (/\.(?:setItem|removeItem|clear|key|length)$/i.test(path)) return false;
  return false;
}

function isSanitizerCall(node) {
  if (!node || node.type !== 'CallExpression') return false;
  const callee = memberPath(node.callee);
  if (SANITIZER_FUNCTIONS.test(callee)) return true;
  if (/\.replace$/.test(callee) && node.arguments.length >= 2) {
    const first = unwrap(node.arguments[0]);
    const second = unwrap(node.arguments[1]);
    if (first && first.type === 'Literal' && first.regex && /[<>&"']/.test(first.regex.pattern)) {
      if (second && (second.type === 'Literal' ? /&(?:lt|gt|amp|quot|#39|#x27);/.test(String(second.value)) : second.type === 'Identifier' || second.type === 'ArrowFunctionExpression' || second.type === 'FunctionExpression')) return true;
    }
  }
  return false;
}

function isSafeCoercionCall(node) {
  if (!node || node.type !== 'CallExpression') return false;
  return SAFE_FUNCTIONS.test(memberPath(node.callee));
}

function containsSource(node, tainted, depth = 0) {
  const n = unwrap(node);
  if (!n || typeof n !== 'object' || depth > 10) return false;
  const path = memberPath(n);
  if (path && SAFE_LOCATION_PROPS.test(path)) return false;
  if (path && isSourcePath(path)) return true;

  switch (n.type) {
    case 'Identifier':
      return tainted.has(n.name);
    case 'CallExpression': {
      if (isSanitizerCall(n) || isSafeCoercionCall(n)) return false;
      const callee = memberPath(n.callee);
      if (/(?:^|\.)getItem$/i.test(callee) && /(?:localStorage|sessionStorage)$/i.test(memberPath(n.callee.object || {}))) return true;
      if (/(?:getParameter|getQueryParam|getParam)$/i.test(callee)) return true;
      if (/\.get$/.test(callee)) {
        if (n.arguments.some((a) => containsSource(a, tainted, depth + 1))) return true;
        return containsSource(n.callee, tainted, depth + 1);
      }
      if (/URLSearchParams$/.test(callee)) return n.arguments.some((a) => containsSource(a, tainted, depth + 1));
      if (n.arguments.some((a) => containsSource(a, tainted, depth + 1))) return true;
      return containsSource(n.callee, tainted, depth + 1);
    }
    case 'NewExpression': {
      const callee = memberPath(n.callee);
      if (URL_CTORS.has(callee)) return n.arguments.some((a) => containsSource(a, tainted, depth + 1));
      return n.arguments.some((a) => containsSource(a, tainted, depth + 1));
    }
    case 'TemplateLiteral':
      return n.expressions.some((e) => containsSource(e, tainted, depth + 1));
    case 'BinaryExpression':
    case 'LogicalExpression':
      return containsSource(n.left, tainted, depth + 1) || containsSource(n.right, tainted, depth + 1);
    case 'ConditionalExpression':
      return containsSource(n.test, tainted, depth + 1) || containsSource(n.consequent, tainted, depth + 1) || containsSource(n.alternate, tainted, depth + 1);
    case 'MemberExpression':
      return containsSource(n.object, tainted, depth + 1) || (n.computed && containsSource(n.property, tainted, depth + 1));
    case 'ArrayExpression':
      return n.elements.some((e) => e && containsSource(e, tainted, depth + 1));
    case 'ObjectExpression':
      return n.properties.some((p) => p.type === 'Property' && containsSource(p.value, tainted, depth + 1));
    case 'AwaitExpression':
    case 'UnaryExpression':
    case 'UpdateExpression':
    case 'SpreadElement':
      return containsSource(n.argument, tainted, depth + 1);
    case 'AssignmentExpression':
      return containsSource(n.right, tainted, depth + 1);
    case 'SequenceExpression':
      return n.expressions.some((e) => containsSource(e, tainted, depth + 1));
    case 'TaggedTemplateExpression':
      return containsSource(n.tag, tainted, depth + 1) || containsSource(n.quasi, tainted, depth + 1);
    case 'YieldExpression':
      return containsSource(n.argument, tainted, depth + 1);
    default:
      return false;
  }
}

function describeSource(node, tainted, origins) {
  const n = unwrap(node);
  if (!n || n.type === 'Literal') return { label: 'attacker-controlled input', param: '' };
  const path = memberPath(n);
  if (path) {
    if (/\.get\b/.test(path) && n.type === 'CallExpression') {
      const arg = n.arguments?.[0];
      if (arg && arg.type === 'Literal') return { label: `URL parameter '${arg.value}'`, param: String(arg.value) };
    }
    if (isSourcePath(path)) {
      if (/hash/.test(path)) return { label: path, param: '#' };
      if (/search/.test(path)) return { label: path, param: '?query' };
      return { label: path, param: '' };
    }
  }
  if (n.type === 'Identifier' && tainted.has(n.name)) {
    const known = origins?.get(n.name);
    if (known) return known;
    return { label: `tainted variable '${n.name}'`, param: '' };
  }
  if (n.type === 'CallExpression') {
    if (n.callee?.type === 'MemberExpression') {
      const d = describeSource(n.callee.object, tainted, origins);
      if (d.label !== 'attacker-controlled input') return d;
    }
    for (const a of n.arguments || []) {
      const d = describeSource(a, tainted, origins);
      if (d.label !== 'attacker-controlled input') return d;
    }
  }
  if (n.type === 'NewExpression' && URL_CTORS.has(memberPath(n.callee))) {
    for (const a of n.arguments || []) {
      const d = describeSource(a, tainted, origins);
      if (d.label !== 'attacker-controlled input') return d;
    }
    const withParam = (n.arguments || []).find((a) => a.type === 'Literal' && typeof a.value === 'string' && a.value.length < 40 && !a.value.startsWith('http'));
    if (memberPath(n.callee) === 'URLSearchParams') {
      return { label: withParam ? `URL parameter '${withParam.value}'` : 'URL query parameters', param: withParam ? String(withParam.value) : '?query' };
    }
  }
  if (n.type === 'TemplateLiteral' || n.type === 'BinaryExpression' || n.type === 'LogicalExpression' || n.type === 'ConditionalExpression') {
    const expr = n.type === 'BinaryExpression' || n.type === 'LogicalExpression' ? [n.left, n.right] : n.type === 'ConditionalExpression' ? [n.consequent, n.alternate] : n.expressions;
    for (const e of expr) {
      if (unwrap(e)?.type === 'Literal') continue;
      const d = describeSource(e, tainted, origins);
      if (d.label !== 'attacker-controlled input') return d;
    }
  }
  if (n.type === 'MemberExpression') {
    const d = describeSource(n.object, tainted, origins);
    if (d.label !== 'attacker-controlled input') return d;
  }
  if (n.type === 'AwaitExpression') {
    if (n.argument) return describeSource(n.argument, tainted, origins);
  }
  return { label: path || n.type || 'attacker-controlled input', param: '' };
}

function snippetFor(content, line, radius = 2) {
  const lines = content.split('\n');
  const start = Math.max(0, line - 1 - radius);
  const end = Math.min(lines.length, line + radius);
  return lines.slice(start, end).map((l, i) => `${start + i + 1}| ${l.trim().slice(0, 400)}`).join('\n');
}

function parseScript(content) {
  const base = {
    ecmaVersion: 'latest',
    locations: true,
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
    allowHashBang: true,
    allowImportExportEverywhere: true,
  };
  const attempts = [
    { ...base, sourceType: 'script' },
    { ...base, sourceType: 'module' },
    { ...base, sourceType: 'script', allowReserved: 'never' },
  ];
  for (const opts of attempts) {
    try {
      return acorn.parse(content, opts);
    } catch { /* try next */ }
  }
  return null;
}

function collectTaint(ast) {
  const tainted = new Set();
  const origins = new Map();
  const recordOrigin = (name, expr) => {
    if (origins.has(name)) return;
    const o = describeSource(expr, tainted, origins);
    if (o && o.label && !/^(?:tainted variable|attacker-controlled input)/.test(o.label)) origins.set(name, o);
  };
  for (let pass = 0; pass < 4; pass++) {
    const before = tainted.size;
    walk.simple(ast, {
      VariableDeclarator(node) {
        if (node.id?.type === 'Identifier' && node.init && containsSource(node.init, tainted)) {
          tainted.add(node.id.name);
          recordOrigin(node.id.name, node.init);
        }
      },
      AssignmentExpression(node) {
        if (node.left?.type === 'Identifier' && containsSource(node.right, tainted)) {
          tainted.add(node.left.name);
          recordOrigin(node.left.name, node.right);
        }
      },
    });
    if (tainted.size === before) break;
  }
  return { tainted, origins };
}

function collectFunctions(ast, content) {
  const fns = new Map();
  walk.simple(ast, {
    FunctionDeclaration(node) {
      if (node.id?.name) fns.set(node.id.name, { node, text: content.slice(node.start, node.end) });
    },
    VariableDeclarator(node) {
      if (node.id?.type === 'Identifier' && node.init && (node.init.type === 'FunctionExpression' || node.init.type === 'ArrowFunctionExpression')) {
        fns.set(node.id.name, { node: node.init, text: content.slice(node.init.start, node.init.end) });
      }
    },
  });
  return fns;
}

function hasOriginCheck(text) {
  const originAccess = String(text || '');
  if (/\b(?:allowed|trusted|valid)Origins?\b/i.test(originAccess) && /(?:includes|indexOf|has)\s*\(/.test(originAccess)) return true;
  if (/\borigin\b\s*(?:===|!==|==|!=)\s*[^;\n]+/.test(originAccess)) return true;
  if (/(?:===|!==|==|!=)\s*(?:[A-Za-z_$][\w$]*\.)?origin\b/.test(originAccess)) return true;
  if (/\borigin\b\s*\.\s*(?:startsWith|endsWith|includes|indexOf|match|test)\s*\(/.test(originAccess)) return true;
  if (/new\s+URL\s*\([^)]*\)\.origin\s*(?:===|!==|==|!=)/.test(originAccess)) return true;
  return false;
}

function messageFinding(script, content, line, sinkName, opts = {}) {
  const severity = opts.dangerousSink ? 'high' : 'medium';
  return makeFinding({
    type: 'postmessage-no-origin',
    title: `postMessage listener processes event.data without origin validation${opts.dangerousSink ? ' (reaches a dangerous sink)' : ''}`,
    category: 'xss',
    severity,
    confidence: opts.dangerousSink ? 'high' : 'medium',
    cwe: 'CWE-346',
    cvssKey: 'xss',
    summary: `A 'message' event handler reads event.data without verifying event.origin${opts.dangerousSink ? ', and data flows into a DOM/JS execution sink in the same handler' : ''}. Any window that can obtain a reference to this page (opener, iframe parent, or popup) can send arbitrary messages.`,
    impact: opts.dangerousSink
      ? 'Because the handler writes attacker-controlled message data into an HTML/script sink, a malicious site that frames or opens the target can execute JavaScript in the target origin — leading to session/token theft or account takeover.'
      : 'A malicious or compromised origin can deliver arbitrary data to the handler. Impact depends on what the handler does with the data; avoid trusting it without origin checks.',
    evidence: {
      file: script.url, scriptId: script.id, line,
      snippet: snippetFor(content, line),
      sink: sinkName,
      source: 'message event.data',
      key: `postmsg:${line}:${sha1(sinkName).slice(0, 6)}`,
    },
    poc: 'Open the target page in an iframe from a different origin (or via window.open) and call frame.contentWindow.postMessage("<img src=x onerror=alert(document.domain)>", "*"). Inspect whether the message is processed. Use a harmless proof-of-concept only.',
    remediation: 'Check event.origin against an explicit allowlist (and event.source against expected windows) before reading event.data. Render untrusted message data with textContent or validate/sanitize it; never pass it to innerHTML/eval.',
    references: ['https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#postmessage', 'https://cwe.mitre.org/data/definitions/346.html'],
    tags: ['dom', 'postmessage', 'origin-validation'],
    source: 'static',
  });
}

export function analyzeSinks(scripts, ctx = {}) {
  const findings = [];
  const storageTokens = Number(ctx.storageTokens || 0);
  const hasTokenStorage = storageTokens > 0;

  for (const script of scripts) {
    const content = script.content || '';
    if (!content || content.length > 3_000_000) continue;
    const ast = parseScript(content);
    if (!ast) {
      findings.push(...regexFallback(script, content));
      continue;
    }
    const { tainted, origins } = collectTaint(ast);
    const functions = collectFunctions(ast, content);
    const seenKeys = new Set();

    const push = (finding) => {
      if (seenKeys.has(finding.evidence.key)) return;
      seenKeys.add(finding.evidence.key);
      findings.push(finding);
    };

    const makeXssFinding = (opts) => {
      const line = opts.line;
      const direct = opts.direct;
      const what = opts.sinkLabel;
      const param = opts.source.param;
      const payloadHint = opts.payloadHint || (param === '#' ? '#<img src=x onerror=alert(document.domain)>' : param === '?query' ? '?<param>=<img src=x onerror=alert(document.domain)>' : '<img src=x onerror=alert(document.domain)>');
      const title = `DOM XSS: ${opts.source.label} flows into ${what}`;
      const escalate = hasTokenStorage && opts.kind === 'html';
      push(makeFinding({
        type: opts.kind === 'js' ? 'dom-xss-eval' : 'dom-xss',
        title,
        category: 'xss',
        severity: opts.kind === 'js' ? 'high' : escalate ? 'high' : 'medium',
        confidence: direct ? 'high' : 'medium',
        cwe: 'CWE-79',
        cvssKey: 'xss',
        cvss: opts.kind === 'js' ? { score: 8.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N' } : undefined,
        summary: `${opts.source.label} can reach ${what}${direct ? '' : ' through a tainted variable'} in client-side code. No sanitisation or safe DOM API is visible in the dataflow.`,
        impact: `An attacker who convinces a victim to open a crafted link can execute arbitrary JavaScript in the target origin, read page data and perform actions as the victim.${hasTokenStorage ? ' Runtime inspection also found an auth-like token in browser storage, so this can likely escalate to full account takeover by exfiltrating the token.' : ''}`,
        evidence: {
          file: script.url, scriptId: script.id, line,
          snippet: snippetFor(content, line),
          sink: what, source: opts.source.label, param: param || '',
          key: `${opts.kind}:${line}:${what}`,
        },
        poc: `Manual verification: load the page with the attacker-controlled value set — ${payloadHint.replace('<param>', (opts.source.param && opts.source.param !== '#' && opts.source.param !== '?query' ? opts.source.param : 'q'))} — and observe whether the script executes. Confirm the exact source/sink path with the browser debugger before reporting.`,
        remediation: 'Use textContent / setAttribute / safe framework bindings instead of innerHTML, document.write or eval. If HTML is required, sanitize with a maintained library (e.g. DOMPurify) and apply Trusted Types plus a strict CSP as defence in depth. Validate and allowlist URL parameters.',
        references: ['https://portswigger.net/web-security/cross-site-scripting/dom-based', 'https://cwe.mitre.org/data/definitions/79.html'],
        tags: ['dom', 'xss', opts.kind === 'js' ? 'eval' : 'html-sink'].concat(hasTokenStorage ? ['escalation:token-storage'] : []),
        source: 'static',
      }));
    };

    const makeRedirectFinding = (opts) => {
      const line = opts.line;
      const param = opts.source.param;
      const payload = /^javascript:/i.test(opts.sinkLabel) ? 'javascript:alert(document.domain)' : 'https://attacker.example/phish';
      push(makeFinding({
        type: 'open-redirect',
        title: `Open redirect: ${opts.source.label} controls ${opts.sinkLabel}`,
        category: 'xss',
        severity: 'medium',
        confidence: opts.direct ? 'high' : 'medium',
        cwe: 'CWE-601',
        cvssKey: 'open-redirect',
        summary: `Attacker-influenced input (${opts.source.label}) is assigned to ${opts.sinkLabel} without an allowlist, so the page can be used to redirect users to an arbitrary external or javascript: URL.`,
        impact: 'Enables phishing from a trusted domain, OAuth/token leakage when redirects carry fragments or query tokens, and potentially JavaScript execution if a javascript: URL is accepted by a navigation sink.',
        evidence: {
          file: script.url, scriptId: script.id, line,
          snippet: snippetFor(content, line), sink: opts.sinkLabel, source: opts.source.label, param: param || '',
          key: `redirect:${line}:${opts.sinkLabel}`,
        },
        poc: `Set the source value to ${payload} (${param || 'see source'}) and observe the navigation. Use a harmless canary domain for proof.`,
        remediation: 'Validate redirect targets against a strict allowlist of paths/hosts, reject javascript: and protocol-relative URLs, and prefer server-side redirects.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html', 'https://cwe.mitre.org/data/definitions/601.html'],
        tags: ['dom', 'redirect'],
        source: 'static',
      }));
    };

    walk.ancestor(ast, {
      AssignmentExpression(node) {
        const left = node.left;
        if (left.type !== 'MemberExpression') return;
        const prop = !left.computed && left.property.type === 'Identifier' ? left.property.name : left.computed && left.property.type === 'Literal' ? String(left.property.value) : '';
        const leftPath = memberPath(left);
        const line = node.loc?.start.line || 1;
        const directSource = containsSource(node.right, new Set());
        const taintedSource = !directSource && containsSource(node.right, tainted);
        if (!directSource && !taintedSource) return;
        const source = describeSource(node.right, tainted, origins);

        if (prop === 'innerHTML' || prop === 'outerHTML' || prop === 'srcdoc') {
          makeXssFinding({ kind: 'html', sinkLabel: leftPath.replace(/^.*?(\w+\.\w+)$/, '$1'), source, line, direct: directSource });
        } else if (prop === 'href' && /^(?:window\.|document\.)?location\.href$/.test(leftPath)) {
          makeRedirectFinding({ sinkLabel: 'location.href', source, line, direct: directSource });
        } else if (prop === 'location' && /^(?:window|document|self)\.location$/.test(leftPath)) {
          makeRedirectFinding({ sinkLabel: leftPath, source, line, direct: directSource });
        } else if (prop === 'onmessage') {
          // handled at the end of this visitor
        } else if (prop.startsWith('on') && prop.length > 2) {
          // inline event handler property assigned from source is a JS execution sink
          makeXssFinding({ kind: 'js', sinkLabel: leftPath, source, line, direct: directSource, payloadHint: 'javascript payload' });
        }

        // window.onmessage = handler — message listener without origin validation
        if (/(?:^|\.)onmessage$/.test(leftPath)) {
          const value = node.right;
          if (value && (value.type === 'FunctionExpression' || value.type === 'ArrowFunctionExpression' || value.type === 'Identifier')) {
            let handlerText = '';
            let handlerLine = node.loc?.start.line || 1;
            if (value.type === 'Identifier' && functions.has(value.name)) {
              handlerText = functions.get(value.name).text;
              handlerLine = functions.get(value.name).node.loc?.start.line || handlerLine;
            } else if (value.type !== 'Identifier') {
              handlerText = content.slice(value.start, value.end);
              handlerLine = value.loc?.start.line || handlerLine;
            }
            if (handlerText && !hasOriginCheck(handlerText) && /\.data\b|\[['"]data['"]\]/.test(handlerText)) {
              const dangerousSink = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new Function|dangerouslySetInnerHTML|location\s*=|location\.href\s*=|\.html\s*\(|\.append\s*\(/.test(handlerText);
              if (dangerousSink) {
                const f = messageFinding(script, content, handlerLine, `${leftPath} = handler`, { dangerousSink });
                if (!seenKeys.has(f.evidence.key)) { seenKeys.add(f.evidence.key); findings.push(f); }
              }
            }
          }
        }
      },

      NewExpression(node) {
        const callee = memberPath(node.callee);
        if (callee === 'Function' || callee === 'window.Function') {
          const directSource = node.arguments.some((a) => containsSource(a, new Set()));
          const taintedSource = !directSource && node.arguments.some((a) => containsSource(a, tainted));
          if (directSource || taintedSource) {
            const source = describeSource(node.arguments[0], tainted, origins);
            makeXssFinding({ kind: 'js', sinkLabel: 'new Function()', source, line: node.loc?.start.line || 1, direct: directSource });
          }
        }
      },

      CallExpression(node) {
        const calleePath = memberPath(node.callee);
        const last = calleePath.split('.').pop() || '';
        const line = node.loc?.start.line || 1;

        const checkHtmlSink = (label) => {
          const directSource = containsSource(node.arguments[0], new Set());
          const taintedSource = !directSource && containsSource(node.arguments[0], tainted);
          if (directSource || taintedSource) {
            const source = describeSource(node.arguments[0], tainted, origins);
            makeXssFinding({ kind: 'html', sinkLabel: label, source, line, direct: directSource });
            return true;
          }
          return false;
        };

        // document.write / writeln, element.insertAdjacentHTML
        if (calleePath === 'document.write' || calleePath === 'document.writeln' || last === 'insertAdjacentHTML') {
          const arg = last === 'insertAdjacentHTML' ? node.arguments[1] : node.arguments[0];
          const directSource = containsSource(arg, new Set());
          const taintedSource = !directSource && containsSource(arg, tainted);
          if (directSource || taintedSource) {
            const source = describeSource(arg, tainted, origins);
            makeXssFinding({ kind: 'html', sinkLabel: calleePath, source, line, direct: directSource });
          }
          return;
        }

        // eval / window.eval
        if (PURE_JS_EXEC.has(calleePath) || calleePath === 'window.eval' || calleePath === 'globalThis.eval') {
          const arg = node.arguments[0];
          const directSource = containsSource(arg, new Set());
          const taintedSource = !directSource && containsSource(arg, tainted);
          if (directSource || taintedSource) {
            const source = describeSource(arg, tainted, origins);
            makeXssFinding({ kind: 'js', sinkLabel: `${calleePath}()`, source, line, direct: directSource });
          }
          return;
        }

        // setTimeout / setInterval with string-like attacker input
        if (TIMER_FUNCS.has(calleePath)) {
          const arg = node.arguments[0];
          if (arg && arg.type !== 'ArrowFunctionExpression' && arg.type !== 'FunctionExpression') {
            const directSource = containsSource(arg, new Set());
            const taintedSource = !directSource && containsSource(arg, tainted);
            if (directSource || taintedSource) {
              const source = describeSource(arg, tainted, origins);
              makeXssFinding({ kind: 'js', sinkLabel: `${calleePath}()`, source, line, direct: directSource });
            }
          }
          return;
        }

        // jQuery / generic HTML sinks
        if (JQUERY_HTML_SINKS.has(last)) {
          const isSelectorCall = calleePath.startsWith('$') || /\$\(/.test(calleePath) || /jQuery/i.test(calleePath);
          if (last === 'parseHTML' || isSelectorCall || last === 'html' || last === 'append' || last === 'prepend' || last === 'before' || last === 'after' || last === 'replaceWith' || last === 'wrap' || last === 'wrapInner' || last === 'wrapAll') {
            checkHtmlSink(`${calleePath}()`);
          }
        }

        // location.assign / location.replace / window.open
        if ((LOCATION_ASSIGN.has(last) && /location$/.test(memberPath(node.callee.object || {}))) || calleePath === 'window.open' || calleePath === 'open') {
          const arg = node.arguments[0];
          const directSource = containsSource(arg, new Set());
          const taintedSource = !directSource && containsSource(arg, tainted);
          if (directSource || taintedSource) {
            const source = describeSource(arg, tainted, origins);
            makeRedirectFinding({ sinkLabel: `${calleePath}()`, source, line, direct: directSource });
          }
          return;
        }

        // postMessage(...)
        if (last === 'postMessage' && node.arguments.length >= 2) {
          const target = node.arguments[1];
          if (target.type === 'Literal' && target.value === '*') {
            const first = node.arguments[0];
            const hasSource = containsSource(first, new Set()) || containsSource(first, tainted);
            if (hasSource && !seenKeys.has(`pm-send:${line}`)) {
              seenKeys.add(`pm-send:${line}`);
              findings.push(makeFinding({
                type: 'postmessage-wildcard',
                title: 'postMessage sends data using wildcard targetOrigin "*"',
                category: 'xss',
                severity: 'low',
                confidence: 'medium',
                cwe: 'CWE-345',
                cvssKey: 'xss',
                summary: 'Data is posted to another window with targetOrigin "*", so any origin that controls the receiving window (or has navigated it) can read the message, even if it contains sensitive data.',
                impact: 'Sensitive data included in the message (tokens, PII) could leak to a malicious origin that opened or embedded the page.',
                evidence: {
                  file: script.url, scriptId: script.id, line, snippet: snippetFor(content, line),
                  sink: 'postMessage(..., "*")', key: `pm-send:${line}`,
                },
                poc: 'Inspect what data is posted and whether a page opened via window.open/iframe from another origin can read it. Confirm the message includes sensitive values before reporting.',
                remediation: 'Specify the exact target origin (e.g. "https://app.example.com") instead of "*" and never send secrets via postMessage.',
                references: ['https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage', 'https://cwe.mitre.org/data/definitions/345.html'],
                tags: ['postmessage', 'origin-validation'],
                source: 'static',
              }));
            }
          }
          return;
        }

        // message event handlers
        if ((last === 'addEventListener' || last === 'attachEvent') && node.arguments.length >= 2) {
          const evt = node.arguments[0];
          if (evt?.type === 'Literal' && (evt.value === 'message' || evt.value === 'onmessage')) {
            const handlerNode = node.arguments[1];
            let handlerText = '';
            let handlerLine = line;
            if (handlerNode.type === 'Identifier' && functions.has(handlerNode.name)) {
              handlerText = functions.get(handlerNode.name).text;
              handlerLine = functions.get(handlerNode.name).node.loc?.start.line || line;
            } else if (handlerNode.type === 'FunctionExpression' || handlerNode.type === 'ArrowFunctionExpression') {
              handlerText = content.slice(handlerNode.start, handlerNode.end);
              handlerLine = handlerNode.loc?.start.line || line;
            }
            if (handlerText && !hasOriginCheck(handlerText) && /\.data\b|\[['"]data['"]\]/.test(handlerText)) {
              const dangerousSink = /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new Function|dangerouslySetInnerHTML|location\s*=|location\.href\s*=|\.html\s*\(|\.append\s*\(/.test(handlerText);
              if (dangerousSink) {
                const f = messageFinding(script, content, handlerLine, `${calleePath}('message', handler)`, { dangerousSink });
                if (!seenKeys.has(f.evidence.key)) { seenKeys.add(f.evidence.key); findings.push(f); }
              }
            }
          }
          return;
        }

        // Prototype pollution heuristic
        if (POLLUTION_CALLEES.test(calleePath)) {
          const lastPart = last.toLowerCase();
          const deepName = /deep|merge|extend|set/i.test(lastPart);
          const argText = node.arguments.map((a) => content.slice(a.start, a.end)).join(' ');
          const inputish = node.arguments.some((a) => containsSource(a, tainted) || containsSource(a, new Set())) || (node.arguments.some((a) => a.type === 'CallExpression' && /(?:^|\.)JSON\.parse$/.test(memberPath(a.callee)) && a.arguments.some((x) => containsSource(x, tainted) || containsSource(x, new Set()))));
          if (deepName && inputish && node.arguments.length >= 1) {
            const firstArgText = content.slice(node.arguments[0].start, node.arguments[0].end);
            const taintedArg = node.arguments.find((a) => containsSource(a, tainted) || containsSource(a, new Set()));
            const source = (taintedArg ? describeSource(taintedArg, tainted, origins) : null) || { label: 'attacker-controlled object', param: '' };
            if (!seenKeys.has(`pp:${line}:${lastPart}`)) {
              seenKeys.add(`pp:${line}:${lastPart}`);
              findings.push(makeFinding({
                type: 'prototype-pollution',
                title: `Potential prototype pollution via ${calleePath}()`,
                category: 'xss',
                severity: 'medium',
                confidence: 'low',
                cwe: 'CWE-1321',
                cvssKey: 'prototype-pollution',
                summary: `A deep merge/set-style call (${calleePath}) receives attacker-influenced or JSON-parsed input (${source.label}). If keys such as __proto__ or constructor.prototype are not filtered, attacker-controlled properties can be injected into Object.prototype.`,
                impact: 'Prototype pollution can alter application logic (auth bypass, privilege flags), cause client-side XSS via script gadgets, or lead to denial of service. Exploitability depends on the merge implementation and how polluted properties are consumed.',
                evidence: {
                  file: script.url, scriptId: script.id, line, snippet: snippetFor(content, line),
                  sink: `${calleePath}()`, source: source.label, param: source.param || '', value: firstArgText.slice(0, 160),
                  key: `pp:${line}:${lastPart}`,
                },
                poc: 'Trace the input source and the merge implementation. Try a key like __proto__[polluted]=yes or {"__proto__":{"isAdmin":true}} through the input path in a harmless way and check whether a fresh object inherits the property.',
                remediation: 'Use safe merge implementations that skip __proto__, constructor and prototype keys (e.g. Object.create(null) targets plus key filtering), freeze Object.prototype where feasible, and validate parsed JSON schemas.',
                references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/', 'https://cwe.mitre.org/data/definitions/1321.html'],
                tags: ['dom', 'prototype-pollution'],
                source: 'static',
              }));
            }
          }
        }
      },
    });
  }

  return findings;
}

function regexFallback(script, content) {
  const findings = [];
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    const line = i + 1;
    if (/\.(?:innerHTML|outerHTML|insertAdjacentHTML)\s*[+]?=|document\.write\s*\(|eval\s*\(/.test(lineText) && /(location\.(?:hash|search|href)|document\.(?:URL|referrer)|URLSearchParams|\.get\(|postMessage|event\.data)/.test(lineText)) {
      const isEval = /eval\s*\(/.test(lineText);
      const sink = (lineText.match(/([\w.]+(?:innerHTML|outerHTML|insertAdjacentHTML|write|eval))/i) || ['sink'])[0];
      findings.push(makeFinding({
        type: isEval ? 'dom-xss-eval' : 'dom-xss',
        title: `Potential DOM XSS: attacker-controlled input reaches ${sink}`,
        category: 'xss',
        severity: isEval ? 'high' : 'medium',
        confidence: 'low',
        cwe: 'CWE-79',
        cvssKey: 'xss',
        summary: 'A regex-based fallback detected a known DOM XSS source and sink on the same line. The file could not be parsed into an AST (possibly minified or non-standard syntax), so the dataflow was not confirmed.',
        impact: 'If the source is attacker-controllable and reaches the sink unsanitised, arbitrary JavaScript executes in the target origin.',
        evidence: { file: script.url, scriptId: script.id, line, snippet: snippetFor(content, line), sink, key: `fallback:${line}` },
        poc: 'Use the browser debugger and DOM breakpoints to confirm whether the source flows into the sink, then craft a harmless proof-of-concept payload.',
        remediation: 'Avoid innerHTML/eval with untrusted data; use textContent and a maintained sanitizer such as DOMPurify.',
        references: ['https://portswigger.net/web-security/cross-site-scripting/dom-based', 'https://cwe.mitre.org/data/definitions/79.html'],
        tags: ['dom', 'xss', 'unparsed-fallback'],
        source: 'static',
      }));
    }
  }
  return findings;
}

function sha1(value) {
  let hash = 0;
  for (let i = 0; i < String(value).length; i++) hash = (Math.imul(31, hash) + String(value).charCodeAt(i)) | 0;
  return Math.abs(hash).toString(16).padStart(8, '0');
}
