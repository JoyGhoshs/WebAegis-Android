function escHtml(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function safeUrl(u) {
  const s = String(u || '').trim();
  if (/^https?:\/\//i.test(s) || /^mailto:/i.test(s)) return escHtml(s);
  return '';
}

function inlineMarkdown(raw) {
  let s = escHtml(raw);
  const codes = [];
  s = s.replace(/`([^`\n]+)`/g, (_, code) => {
    const token = `\u0000CODE${codes.length}\u0000`;
    codes.push(`<span class="md-inline-code"><code>${code}</code><button type="button" class="md-inline-copy" data-action="copy-inline-code" data-copy="${code}" title="Copy code" aria-label="Copy code"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg></button></span>`);
    return token;
  });
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, label, url) => {
    const href = safeUrl(url);
    return href ? `<a href="${href}" target="_blank" rel="noopener noreferrer">${label}</a>` : label;
  });
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/__([^_]+)__/g, '<strong>$1</strong>');
  s = s.replace(/~~([^~]+)~~/g, '<del>$1</del>');
  s = s.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  s = s.replace(/(^|[^_])_([^_\n]+)_/g, '$1<em>$2</em>');
  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_, i) => codes[Number(i)] || '');
  return s;
}

function isTableSep(line) {
  return /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$/.test(line);
}

function splitTableRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|')) s = s.slice(0, -1);
  return s.split('|').map((c) => c.trim());
}

function renderBlocks(lines) {
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    const h = line.match(/^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/);
    if (h) {
      const level = Math.min(h[1].length + 1, 6);
      out.push(`<h${level}>${inlineMarkdown(h[2])}</h${level}>`);
      i++;
      continue;
    }
    if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)) {
      out.push('<hr>');
      i++;
      continue;
    }
    if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const head = splitTableRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      out.push(`<div class="md-table-wrap"><table class="md-table"><thead><tr>${head.map((c) => `<th>${inlineMarkdown(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${head.map((_, idx) => `<td>${inlineMarkdown(r[idx] || '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
      continue;
    }
    if (/^\s*>\s?/.test(line)) {
      const quote = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        quote.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      out.push(`<blockquote>${renderBlocks(quote)}</blockquote>`);
      continue;
    }
    const ul = line.match(/^\s*[-*+]\s+(.+)$/);
    const ol = line.match(/^\s*\d+[.)]\s+(.+)$/);
    if (ul || ol) {
      const ordered = Boolean(ol);
      const items = [];
      while (i < lines.length) {
        const m = ordered ? lines[i].match(/^\s*\d+[.)]\s+(.+)$/) : lines[i].match(/^\s*[-*+]\s+(.+)$/);
        if (!m) break;
        const buf = [m[1]];
        i++;
        while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !/^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) {
          buf.push(lines[i].trim());
          i++;
        }
        items.push(`<li>${inlineMarkdown(buf.join(' '))}</li>`);
      }
      out.push(`<${ordered ? 'ol' : 'ul'}>${items.join('')}</${ordered ? 'ol' : 'ul'}>`);
      continue;
    }
    const para = [line.trim()];
    i++;
    while (i < lines.length && lines[i].trim() && !/^\s{0,3}(#{1,6})\s+/.test(lines[i]) && !/^\s*([-*+]|\d+[.)])\s+/.test(lines[i]) && !/^\s*>\s?/.test(lines[i]) && !(lines[i].includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1]))) {
      para.push(lines[i].trim());
      i++;
    }
    out.push(`<p>${inlineMarkdown(para.join(' '))}</p>`);
  }
  return out.join('\n');
}

const CODE_KEYWORDS = new Set(('abstract async await break case catch class const continue debugger def default del delete do elif else enum except export extends false finally for from function global goto if implements import in instanceof interface is lambda let new nil none nonlocal not null or package pass public private protected raise return self static super switch this throw true try typeof undefined var void while with yield echo fi then else done local print select insert update delete create drop table where from join group order by limit and or as like in is not union exec sudo curl wget python python3 node npm apt apt-get git bash sh zsh powershell cmd').split(' '));

function highlightCode(raw, lang) {
  const src = String(raw ?? '');
  const l = String(lang || '').toLowerCase();
  const keywords = CODE_KEYWORDS;
  const parts = [];
  let i = 0;
  const push = (cls, text) => parts.push(cls ? `<span class="${cls}">${escHtml(text)}</span>` : escHtml(text));
  while (i < src.length) {
    const rest = src.slice(i);
    let m;
    if ((m = rest.match(/^(?:\/\/[^\n]*|#(?![A-Fa-f0-9]{6})[^\n]*|--[^\n]*)/)) && (l !== 'css' || rest.startsWith('/*'))) { push('tok-com', m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^\/\*[\s\S]*?\*\//))) { push('tok-com', m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/))) { push('tok-str', m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b/))) { push('tok-num', m[0]); i += m[0].length; continue; }
    if ((m = rest.match(/^[A-Za-z_$][A-Za-z0-9_$]*/))) {
      const word = m[0];
      const next = rest.slice(word.length).match(/^\s*\(/);
      if (keywords.has(word.toLowerCase())) push('tok-kw', word);
      else if (next) push('tok-fn', word);
      else if (/^[A-Z][A-Za-z0-9_]*$/.test(word)) push('tok-cls', word);
      else push('', word);
      i += word.length;
      continue;
    }
    push('', src[i]);
    i++;
  }
  return parts.join('');
}

export function renderMarkdown(text) {
  const raw = String(text ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!raw.trim()) return '';
  const lines = raw.split('\n');
  const parts = [];
  let buf = [];
  let i = 0;
  while (i < lines.length) {
    const fence = lines[i].match(/^\s*```\s*([A-Za-z0-9_+.#-]*)\s*$/);
    if (fence) {
      if (buf.length) { parts.push(renderBlocks(buf)); buf = []; }
      const lang = fence[1] || '';
      const code = [];
      i++;
      while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {
        code.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      const textCode = code.join('\n');
      parts.push(`<div class="md-code-block"><div class="md-code-head"><span class="md-code-lang">${escHtml(lang || 'text')}</span><button type="button" class="md-copy-btn" data-action="copy-code" aria-label="Copy code" title="Copy code"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg><span>Copy</span></button></div><pre class="md-code"${lang ? ` data-lang="${escHtml(lang)}"` : ''}><code class="language-${escHtml(lang || 'text')}">${highlightCode(textCode, lang)}</code></pre></div>`);
      continue;
    }
    buf.push(lines[i]);
    i++;
  }
  if (buf.length) parts.push(renderBlocks(buf));
  return `<div class="md">${parts.join('\n')}</div>`;
}

export function renderMarkdownText(text) {
  const html = renderMarkdown(text);
  return html.replace(/^<div class="md">/, '').replace(/<\/div>$/, '');
}
