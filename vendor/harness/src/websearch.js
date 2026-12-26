// Keyless internet research: web search (Bing RSS/HTML + DuckDuckGo lite fallback) and page fetch.
// No API keys required. All output is untrusted reference data.
import { randomUserAgent, randomAcceptLanguage } from './stealth.js';

const NAMED_ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ndash: '–', mdash: '—', hellip: '…',
  laquo: '«', raquo: '»', copy: '©', reg: '®', trade: '™', middot: '·', bull: '•',
};

export function decodeEntities(s) {
  return String(s || '').replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (m, e) => {
    if (e[0] === '#') {
      const hex = e[1].toLowerCase() === 'x';
      const code = hex ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m;
    }
    return NAMED_ENTITIES[e.toLowerCase()] ?? m;
  });
}

export function stripHtml(html) {
  return decodeEntities(String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
}

function unwrapCdata(s) {
  return String(s || '').replace(/^\s*<!\[CDATA\[/, '').replace(/\]\]>\s*$/, '').trim();
}

export function parseBingRss(xml) {
  const items = [];
  const re = /<item>([\s\S]*?)<\/item>/gi;
  let m;
  while ((m = re.exec(String(xml || ''))) && items.length < 30) {
    const block = m[1];
    const pick = (tag) => {
      const mm = new RegExp(`<${tag}>([\\s\\S]*?)<\\/${tag}>`, 'i').exec(block);
      return mm ? unwrapCdata(mm[1]) : '';
    };
    const title = stripHtml(pick('title'));
    const link = decodeEntities(pick('link')).trim();
    const snippet = stripHtml(pick('description')).slice(0, 360);
    const published = pick('pubDate').slice(0, 80);
    if (title && /^https?:\/\//i.test(link)) items.push({ title, url: link, snippet, published });
  }
  return items;
}

function unwrapBingUrl(url) {
  let u = decodeEntities(String(url || '')).trim();
  if (u.startsWith('/')) { try { u = new URL(u, 'https://www.bing.com').href; } catch { } }
  if (/bing\.com\/ck\/a/i.test(u)) {
    try {
      const enc = new URL(u).searchParams.get('u');
      if (enc && enc.startsWith('a1')) {
        const b = Buffer.from(enc.slice(2).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
        if (/^https?:\/\//i.test(b)) u = b;
      }
    } catch { }
  }
  return u;
}

export function parseBingHtml(html) {
  const items = [];
  const blocks = String(html || '').split(/<li[^>]*class="[^"]*\bb_algo\b[^"]*"[^>]*>/i).slice(1);
  for (const block of blocks) {
    if (items.length >= 30) break;
    const aMatch = /<h2[^>]*>[\s\S]*?<a[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i.exec(block);
    if (!aMatch) continue;
    const url = unwrapBingUrl(aMatch[1]);
    const title = stripHtml(aMatch[2]);
    const pMatch = /<p[^>]*>([\s\S]*?)<\/p>/i.exec(block);
    const snippet = stripHtml(pMatch ? pMatch[1] : '').slice(0, 360);
    if (title && /^https?:\/\//i.test(url)) items.push({ title, url, snippet, published: '' });
  }
  return items;
}

export function parseDdgLite(html) {
  const items = [];
  const re = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || ''))) && items.length < 30) {
    const attrs = m[1];
    const classMatch = /\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(attrs);
    const cls = classMatch ? (classMatch[1] ?? classMatch[2] ?? '') : '';
    if (!/\bresult-link\b/i.test(cls)) continue;
    const hrefMatch = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(attrs);
    if (!hrefMatch) continue;
    let url = decodeEntities(hrefMatch[1] ?? hrefMatch[2] ?? '').trim();
    try {
      if (url.startsWith('//')) url = 'https:' + url;
      else if (url.startsWith('/')) url = 'https://duckduckgo.com' + url;
      // DuckDuckGo lite sometimes wraps targets as /l/?uddg=<encoded>
      const u = new URL(url);
      if (/duckduckgo\.com$/i.test(u.hostname) && u.pathname === '/l/' && u.searchParams.get('uddg')) url = u.searchParams.get('uddg');
    } catch { }
    const title = stripHtml(m[2]);
    if (title && /^https?:\/\//i.test(url)) items.push({ title, url, snippet: '', published: '' });
  }
  return items;
}

export const SEARCH_ENGINES = ['bing-rss', 'bing-html', 'ddg-lite'];

export async function webSearch(query, { limit = 8, signal, fetchImpl = fetch, timeoutMs = 15000 } = {}) {
  const q = String(query || '').trim();
  if (!q) throw new Error('query is required');
  if (q.length > 400) throw new Error('query too long (max 400 chars)');
  const lim = Math.min(Math.max(1, Number(limit) || 8), 15);
  const encoded = encodeURIComponent(q);
  const engines = [
    { id: 'bing-rss', url: `https://www.bing.com/search?q=${encoded}&format=rss&mkt=en-US&setlang=en-US&cc=US`, accept: 'application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.5', parse: parseBingRss },
    { id: 'bing-html', url: `https://www.bing.com/search?q=${encoded}&setlang=en&mkt=en-US&cc=US`, accept: 'text/html,application/xhtml+xml', parse: parseBingHtml },
    { id: 'ddg-lite', url: `https://lite.duckduckgo.com/lite/?q=${encoded}`, accept: 'text/html,application/xhtml+xml', parse: parseDdgLite },
  ];
  const errors = [];
  for (const eng of engines) {
    if (signal?.aborted) throw new Error('Search cancelled');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), Math.min(Math.max(2000, Number(timeoutMs) || 15000), 30000));
    const onAbort = () => ctrl.abort();
    signal?.addEventListener?.('abort', onAbort, { once: true });
    try {
      const res = await fetchImpl(eng.url, {
        headers: { 'user-agent': randomUserAgent(), 'accept-language': randomAcceptLanguage(), accept: eng.accept },
        redirect: 'follow', signal: ctrl.signal,
      });
      const text = await res.text();
      if (!res.ok) { errors.push(`${eng.id}: HTTP ${res.status}`); continue; }
      const results = eng.parse(text).slice(0, lim);
      if (results.length) return { query: q, engine: eng.id, results, errors };
      errors.push(`${eng.id}: no results parsed`);
    } catch (e) {
      errors.push(`${eng.id}: ${String(e.message || e).split('\n')[0].slice(0, 140)}`);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onAbort);
    }
  }
  return { query: q, engine: 'none', results: [], errors };
}

function extractHtmlText(html) {
  const cleaned = String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<svg[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<nav[\s\S]*?<\/nav>/gi, ' ')
    .replace(/<footer[\s\S]*?<\/footer>/gi, ' ')
    .replace(/<header[\s\S]*?<\/header>/gi, ' ')
    .replace(/<(?:br|hr)\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|li|tr|h[1-6]|section|article|pre|blockquote|table|ul|ol|dt|dd)>/gi, '\n')
    .replace(/<(?:p|div|li|tr|h[1-6]|section|article|pre|blockquote|table|ul|ol|dt|dd)[^>]*>/gi, '\n');
  return decodeEntities(cleaned.replace(/<[^>]+>/g, ' '))
    .replace(/[ \t]+/g, ' ')
    .replace(/[ \t]*\n[ \t]*/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export async function webFetch(rawUrl, { maxChars = 7000, signal, fetchImpl = fetch, timeoutMs = 20000 } = {}) {
  let u;
  try { u = new URL(String(rawUrl || '').trim()); } catch { throw new Error('Invalid URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http/https URLs can be fetched');
  const lim = Math.min(Math.max(500, Number(maxChars) || 7000), 15000);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.min(Math.max(3000, Number(timeoutMs) || 20000), 45000));
  const onAbort = () => ctrl.abort();
  signal?.addEventListener?.('abort', onAbort, { once: true });
  try {
    const res = await fetchImpl(u.href, {
      headers: { 'user-agent': randomUserAgent(), accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5', 'accept-language': randomAcceptLanguage() },
      redirect: 'follow', signal: ctrl.signal,
    });
    const ct = String(res.headers?.get?.('content-type') || '').toLowerCase();
    let raw = '';
    try {
      if (res.body && typeof res.body.getReader === 'function') {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (total < 500000) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value?.length || 0;
          if (total >= 500000) { try { await reader.cancel(); } catch { } break; }
        }
        raw = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
      } else {
        raw = await res.text();
      }
    } catch { raw = ''; }
    let title = '';
    let text = raw;
    let links = [];
    const looksHtml = /html|xml/.test(ct) || /^\s*<(!doctype|html)/i.test(raw);
    if (looksHtml) {
      const tm = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(raw);
      title = stripHtml(tm ? tm[1] : '');
      const lre = /<a[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
      let lm;
      while ((lm = lre.exec(raw)) && links.length < 14) {
        try {
          const abs = new URL(decodeEntities(lm[1]), res.url || u.href);
          if (abs.protocol !== 'http:' && abs.protocol !== 'https:') continue;
          const t = stripHtml(lm[2]).slice(0, 90);
          if (t) links.push({ text: t, url: abs.href });
        } catch { }
      }
      text = extractHtmlText(raw);
    } else if (/json/.test(ct)) {
      try { text = JSON.stringify(JSON.parse(raw), null, 2); } catch { text = raw; }
    } else if (/^(image|audio|video|font)\//.test(ct)) {
      text = `[binary ${ct} content, ${raw.length} bytes]`;
    }
    text = String(text || '').replace(/\r\n/g, '\n').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
    const truncated = text.length > lim;
    return {
      url: res.url || u.href, status: res.status, ok: Boolean(res.ok), contentType: ct, title,
      text: text.slice(0, lim), links, truncated, bytes: raw.length,
    };
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('Fetch timed out');
    throw e;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener?.('abort', onAbort);
  }
}

export function formatSearchResults(res) {
  const lines = [];
  for (let i = 0; i < (res.results || []).length; i++) {
    const r = res.results[i];
    lines.push(`${i + 1}. ${r.title}`);
    lines.push(`   ${r.url}`);
    if (r.snippet) lines.push(`   ${r.snippet}`);
    if (r.published) lines.push(`   published: ${r.published}`);
  }
  return lines.join('\n');
}

export function formatFetchResult(res) {
  const out = [];
  out.push(`URL: ${res.url}`);
  out.push(`STATUS: ${res.status}${res.ok ? '' : ' (non-2xx)'} · ${res.contentType || 'unknown content-type'} · ${res.bytes} bytes`);
  if (res.title) out.push(`TITLE: ${res.title}`);
  out.push(`\nTEXT${res.truncated ? ' (truncated)' : ''}:\n${res.text || '(empty)'}`);
  if (res.links?.length) out.push(`\nLINKS:\n${res.links.slice(0, 10).map((l) => `- ${l.text} -> ${l.url}`).join('\n')}`);
  return out.join('\n');
}
