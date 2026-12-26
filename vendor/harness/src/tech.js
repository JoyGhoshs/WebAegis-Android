import { detectWappalyzer, classifyWaf } from './wappalyzer.js';

function uniqTech(list) {
  const out = [];
  const seen = new Set();
  for (const t of list) {
    if (!t || !t.name) continue;
    const key = `${t.name}|${t.version || ''}`.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(t);
  }
  return out;
}

function findVersion(text, patterns) {
  for (const re of patterns) {
    const m = re.exec(text);
    if (m && m[1]) return String(m[1]).slice(0, 24);
  }
  return '';
}

function mapWappCategory(cats) {
  const joined = (cats || []).join(' ');
  if (/web application firewall|firewall|ddos|bot management/i.test(joined)) return 'waf';
  if (/content delivery network|^cdn$/i.test(joined) && !/cms/i.test(joined)) return 'cdn';
  if (/cms|blog/i.test(joined)) return 'cms';
  if (/programming language/i.test(joined)) return 'language';
  if (/web server|http server|reverse proxy/i.test(joined)) return 'server';
  if (/javascript framework|javascript library|ui framework/i.test(joined)) return 'frontend';
  if (/framework/i.test(joined)) return 'framework';
  if (/analytics|tag manager|advertis|marketing|issue tracker|live chat|search engine|payment processor/i.test(joined)) return 'technology';
  return 'technology';
}

export function buildTechProfile({ target = '', headers = {}, pages = [], scripts = [], cookies = [], storage = {}, forms = [], endpoints = [], appMap = null, authStatus = null } = {}) {
  const tech = [];
  const lowerHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) lowerHeaders[String(k).toLowerCase()] = String(v || '');
  const server = lowerHeaders.server || '';
  const powered = lowerHeaders['x-powered-by'] || lowerHeaders['x-aspnet-version'] || lowerHeaders['x-generator'] || '';
  const cookieNames = (cookies || []).map((c) => String(c.name || '').toLowerCase());
  const pageUrls = (pages || []).map((p) => String(p.url || ''));
  const scriptUrls = (scripts || []).map((s) => String(s.url || ''));
  const htmlAll = (pages || []).map((p) => String(p.html || '')).join('\n').slice(0, 800000);
  const scriptContent = (scripts || []).map((s) => String(s.content || '')).join('\n').slice(0, 1500000);
  const allUrls = [...pageUrls, ...scriptUrls, ...(endpoints || []).map((e) => String(e.url || ''))];
  const paths = allUrls.map((u) => { try { return new URL(u).pathname + new URL(u).search; } catch { return u; } });
  const pathBlob = paths.join('\n');
  const corpus = `${pathBlob}\n${htmlAll}\n${scriptContent}`;
  const add = (name, category, source, version = '', research = '') => tech.push({ name, category, source, version, research });

  if (server) add(`Server: ${server.slice(0, 80)}`, 'server', 'response header', findVersion(server, [/(\d+(?:\.\d+)+)/]) || '', 'server version vulnerabilities default files');
  if (lowerHeaders['x-powered-by']) add(`X-Powered-By: ${lowerHeaders['x-powered-by'].slice(0, 80)}`, 'language', 'response header', findVersion(lowerHeaders['x-powered-by'], [/(\d+(?:\.\d+)+)/]) || '', 'framework version CVEs debug endpoints');
  if (lowerHeaders['x-aspnet-version'] || lowerHeaders['x-aspnetmvc-version']) add(`ASP.NET ${lowerHeaders['x-aspnet-version'] || lowerHeaders['x-aspnetmvc-version']}`.slice(0, 80), 'framework', 'response header', (lowerHeaders['x-aspnet-version'] || lowerHeaders['x-aspnetmvc-version'] || '').slice(0, 24), 'ASP.NET ViewState deserialization CVEs');
  if (/apache-coyote|tomcat|jetty/i.test(server) || cookieNames.includes('jsessionid') || /\.(?:jsp|do|action)(?:$|[?#])/i.test(pathBlob)) {
    add('Java / JSP / Servlet', 'language', server || (cookieNames.includes('jsessionid') ? 'JSESSIONID cookie' : 'JSP routes'), findVersion(server, [/Tomcat\/(\d+(?:\.\d+)+)/i, /(\d+\.\d+(?:\.\d+)?)/]) || '', 'Java JSP servlet Tomcat known CVEs session management');
  }
  if (cookieNames.some((c) => c.includes('asp.net')) || /\.aspx(?:$|[?#])/i.test(pathBlob) || /asp\.net/i.test(powered)) add('ASP.NET', 'framework', 'cookies/routes', '', 'ASP.NET MVC enumeration ViewState CVE');
  if (cookieNames.includes('phpsessid') || /\.php(?:$|[?#])/i.test(pathBlob) || /php/i.test(powered)) add('PHP', 'language', powered || 'PHPSESSID/routes', findVersion(powered, [/PHP\/(\d+(?:\.\d+)+)/i]) || '', 'PHP version CVEs config exposure');
  if (/express/i.test(powered) || cookieNames.includes('connect.sid')) add('Node.js / Express', 'framework', powered || 'connect.sid cookie', findVersion(powered, [/Express\/(\d+(?:\.\d+)+)/i]) || '', 'Express Node.js vulnerabilities debug endpoints');
  if (/gunicorn|werkzeug|django/i.test(server + powered) || cookieNames.includes('csrftoken')) add('Python / Django', 'framework', server || powered || 'csrftoken cookie', findVersion(server, [/gunicorn\/(\d+(?:\.\d+)+)/i]) || '', 'Django Flask debug endpoints CVEs');
  if (/passenger|phusion|rails/i.test(server) || cookieNames.some((c) => c.includes('session_id'))) add('Ruby on Rails', 'framework', server || 'session cookie', findVersion(server, [/(\d+\.\d+(?:\.\d+)?)/]) || '', 'Rails CVEs mass assignment routes');
  const cmsSignals = [
    ['WordPress', /wp-content|wp-includes|wp-json|wp-login|wordpress/i],
    ['Drupal', /drupal|sites\/default|drupal-settings-json/i],
    ['Joomla', /joomla|media\/system\/js|option=com_/i],
    ['Altoro Mutual', /altoro|testfire/i],
    ['SharePoint', /sharepoint|_layouts\//i],
    ['Magento', /magento|static\/version|requirejs-config/i],
  ];
  for (const [name, re] of cmsSignals) {
    if (re.test(corpus)) add(name, 'cms', 'page/script routes', '', `${name} default credentials admin paths CVEs`);
  }
  const generators = [...htmlAll.matchAll(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/gi)].map((m) => m[1]).slice(0, 4);
  for (const g of generators) add(g.slice(0, 80), 'cms', 'meta generator', findVersion(g, [/(\d+(?:\.\d+)+)/]) || '', 'CMS version CVEs default credentials');
  if (appMap?.technologies?.length) {
    for (const t of appMap.technologies) {
      if (t?.name && !/^Server:|^X-Powered-By:/.test(t.name)) add(String(t.name).slice(0, 80), 'library', t.source || 'app map');
    }
  }
  const libDefs = [
    ['jQuery', /jquery(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i, [/jQuery v?(\d+\.\d+(?:\.\d+)?)/i, /jquery[.-](\d+\.\d+(?:\.\d+)?)/i], 'jQuery prototype pollution XSS CVEs'],
    ['AngularJS', /angular(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i, [/angular[.-](\d+\.\d+(?:\.\d+)?)/i, /ng-version=["']([^"']+)["']/i], 'AngularJS sandbox escapes CVEs'],
    ['React', /react(?:-dom)?(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.production)?(?:\.min)?\.js/i, [/React\.version\s*=\s*["'](\d+\.\d+(?:\.\d+)?)["']/i], 'React version XSS vulnerabilities'],
    ['Vue.js', /vue(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i, [/Vue\.version\s*=\s*["'](\d+\.\d+(?:\.\d+)?)["']/i], 'Vue.js template injection CVEs'],
    ['Bootstrap', /bootstrap(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.bundle)?(?:\.min)?\.(?:js|css)/i, [/Bootstrap v?(\d+\.\d+(?:\.\d+)?)/i], 'Bootstrap version XSS CVEs'],
    ['Lodash', /lodash(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i, [/lodash[.-](\d+\.\d+(?:\.\d+)?)/i], 'lodash prototype pollution CVEs'],
    ['Moment.js', /moment(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i, [/moment[.-](\d+\.\d+(?:\.\d+)?)/i], 'moment.js CVEs'],
    ['Axios', /axios(?:[.-]?(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i, [/axios[.-](\d+\.\d+(?:\.\d+)?)/i], 'axios SSRF CVEs'],
  ];
  for (const [name, urlRe, verRes, research] of libDefs) {
    let version = '';
    for (const u of scriptUrls) {
      const m = urlRe.exec(u);
      if (m) { version = m[1] || ''; break; }
    }
    if (!version) version = findVersion(scriptContent, verRes) || findVersion(htmlAll, verRes);
    if (version || urlRe.test(scriptUrls.join(' '))) add(name, 'frontend', 'script asset', version, research);
  }

  const meta = {};
  for (const m of htmlAll.matchAll(/<meta[^>]+(?:name|property)=["']([^"']+)["'][^>]+content=["']([^"']*)["']/gi)) {
    const key = m[1].toLowerCase();
    if (!meta[key]) meta[key] = [];
    if (meta[key].length < 8) meta[key].push(m[2]);
  }
  const cookieMap = {};
  for (const c of cookies || []) if (c?.name) cookieMap[String(c.name)] = String(c.value || '');
  let wapp = [];
  try { wapp = detectWappalyzer({ headers: lowerHeaders, html: htmlAll, scriptContent, scriptUrls, cookies: cookieMap, meta }); } catch { wapp = []; }
  const IMPORTANT_RESEARCH = /wordpress|drupal|joomla|magento|sharepoint|laravel|django|rails|express|next\.js|nextjs|nuxt|spring|tomcat|struts|node\.?js|php|asp\.?net|jquery|angular|react|vue|bootstrap|lodash|moment|axios|ckeditor|tinymce|fckeditor|elfinder|kcfinder|phpmyadmin|cloudflare|akamai|imperva|incapsula|sucuri|aws waf|f5|big-?ip|modsecurity|wordfence/i;
  for (const w of wapp) {
    if (!w.name || w.name.length > 70) continue;
    const low = w.name.toLowerCase();
    const existing = tech.find((t) => t.name.toLowerCase() === low || (low.length > 3 && t.name.toLowerCase().includes(low)));
    if (existing) {
      if (w.version && !existing.version) existing.version = w.version;
      if (!existing.categories && w.categories?.length) existing.categories = w.categories;
      continue;
    }
    const category = mapWappCategory(w.categories);
    const label = `${w.name}${w.version ? ` ${w.version}` : ''}`;
    const research = IMPORTANT_RESEARCH.test(w.name) || ['cms', 'framework', 'language', 'frontend', 'waf'].includes(category)
      ? `${label} known vulnerabilities CVE exploit` : '';
    tech.push({ name: w.name, category, source: 'wappalyzer', version: w.version || '', research, categories: w.categories || [], impliedBy: w.impliedBy || '' });
  }
  const waf = classifyWaf(wapp, { headers: lowerHeaders, html: htmlAll, cookies });

  const apiDocsSet = new Set();
  for (const p of [...paths, ...(appMap?.privilegedRoutes || []).map((r) => String(r.path || ''))]) {
    if (/swagger|openapi|api-docs|graphql|redoc/i.test(p)) {
      try { apiDocsSet.add(p.slice(0, 160)); } catch { }
    }
  }
  const authHints = [];
  if (cookieNames.includes('jsessionid')) authHints.push('JSESSIONID session cookie');
  if (cookieNames.some((c) => c.includes('asp.net'))) authHints.push('ASP.NET session cookie');
  if (cookieNames.includes('phpsessid')) authHints.push('PHPSESSID session cookie');
  const storageKeys = [...(storage.localStorage || []), ...(storage.sessionStorage || [])].map((s) => String(s.key || '')).filter(Boolean);
  for (const k of storageKeys) if (/token|jwt|auth|session|role|user/i.test(k)) authHints.push(`storage.${k}`);
  if (authStatus?.ok) authHints.push('authenticated session available');
  if (forms.some((f) => f.hasPassword)) authHints.push('login form present');
  const regSignals = paths.filter((p) => /\/(?:register|signup|sign-up|sign_up|join|create-account|create_account|register\.do|register\.jsp|register\.php|signup\.html)/i.test(p));
  for (const p of regSignals.slice(0, 5)) authHints.push(`registration route ${p}`);
  const techList = uniqTech(tech).slice(0, 80);
  const PRIORITY = { cms: 0, language: 1, framework: 2, waf: 3, server: 4, frontend: 5, library: 6, cdn: 7 };
  const summaryList = [...techList].sort((a, b) => (PRIORITY[a.category] ?? 9) - (PRIORITY[b.category] ?? 9)).slice(0, 24);
  const summary = summaryList.map((t) => `${t.name}${t.version ? ` ${t.version}` : ''} (${t.category})`);
  if (waf.detected) summary.unshift(`WAF/CDN: ${waf.providers.join(', ')}${waf.challenge ? ' (challenge detected)' : ''}`);
  const researchQueries = [];
  const seenQ = new Set();
  const addQ = (q) => { const s = String(q || '').trim(); if (s && !seenQ.has(s.toLowerCase())) { seenQ.add(s.toLowerCase()); researchQueries.push(s); } };
  const researchTech = techList.filter((t) => ['cms', 'language', 'framework', 'frontend', 'waf', 'server'].includes(t.category) && !/^Server:|^X-Powered-By:/.test(t.name));
  for (const t of researchTech.filter((x) => !x.research).slice(0, 6)) addQ(`${t.name}${t.version ? ` ${t.version}` : ''} known vulnerabilities CVE exploit`);
  for (const t of researchTech.filter((x) => x.research && x.category !== 'server').slice(0, 4)) addQ(`${t.name}${t.version ? ` ${t.version}` : ''} known vulnerabilities CVE exploit`);
  for (const p of waf.providers.slice(0, 2)) addQ(`${p} WAF bypass techniques header manipulation`);
  if (apiDocsSet.size) addQ('Swagger OpenAPI exposed API documentation testing authorization');
  const label = (() => { try { return new URL(target).hostname; } catch { return target; } })();
  if (label) addQ(`${label} ${techList.filter((t) => t.category === 'cms').map((t) => t.name).join(' ')} default credentials login bypass`.trim());
  return {
    target: label, technologies: techList, server, apiDocs: [...apiDocsSet].slice(0, 20), authHints: [...new Set(authHints)].slice(0, 20),
    summary, researchQueries: researchQueries.slice(0, 10), waf, wappalyzerMatches: wapp.length,
    registrationLikely: regSignals.length > 0,
  };
}
