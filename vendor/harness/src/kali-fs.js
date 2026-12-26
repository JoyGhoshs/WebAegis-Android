export function createKaliFsClient({ baseUrl, token, fetchImpl = fetch, timeoutMs = 30000, prefix = '' } = {}) {
  const base = String(baseUrl || '').trim().replace(/\/+$/, '');
  const authToken = String(token || '').trim();
  if (!base) throw new Error('Kali workspace client is not configured (set KALI_TOOL_URL).');
  const pfx = String(prefix || '').trim().replace(/^\/+|\/+$/g, '');

  const mapPath = (raw) => {
    let s = String(raw ?? '.').trim().replace(/\\/g, '/');
    if (!s) s = '.';
    if (s.startsWith('/workspace')) s = s.slice('/workspace'.length).replace(/^\/+/, '') || '.';
    if (s.startsWith('/')) s = s.replace(/^\/+/, '');
    if (!pfx) return s;
    if (s === '.') return pfx;
    return s.startsWith(`${pfx}/`) || s === pfx ? s : `${pfx}/${s}`;
  };
  const unmapPath = (val) => {
    if (!pfx || typeof val !== 'string') return val;
    if (val === pfx) return '.';
    if (val.startsWith(`${pfx}/`)) return val.slice(pfx.length + 1);
    return val;
  };

  async function post(pathname, payload = {}, { timeoutMs: t = timeoutMs } = {}) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), Math.min(Math.max(1000, Number(t) || timeoutMs), 180000));
    try {
      const res = await fetchImpl(`${base}${pathname}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(authToken ? { 'X-WebAegis-Token': authToken } : {}) },
        body: JSON.stringify(payload || {}),
        signal: ctrl.signal,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.error) throw new Error(data.error || `Kali workspace HTTP ${res.status}`);
      return data;
    } catch (e) {
      const msg = String(e.message || e);
      if (/aborted/i.test(msg)) throw new Error(`Kali workspace request timed out after ${Math.round(t / 1000)}s`);
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  const call = (op, payload) => post(`/fs/${op}`, payload);
  return {
    configured: true,
    baseUrl: base,
    prefix: pfx,
    async list(path = '.') {
      let r;
      try { r = await call('list', { path: mapPath(path) }); }
      catch (e) {
        if (pfx && /not_found/i.test(String(e.message || ''))) { await call('mkdir', { path: pfx }).catch(() => {}); return { path: unmapPath(mapPath(path)), entries: [] }; }
        throw e;
      }
      return { ...r, path: unmapPath(r.path || mapPath(path)), entries: (r.entries || []).map((e) => ({ ...e, path: unmapPath(e.path) })) };
    },
    async read(path, opts = {}) {
      const r = await call('read', { path: mapPath(path), ...opts });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    async write(path, content, opts = {}) {
      const r = await call('write', { path: mapPath(path), content, ...opts });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    async patch(path, find, replace, opts = {}) {
      const r = await call('patch', { path: mapPath(path), find, replace, ...opts });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    async delete(path, opts = {}) {
      const r = await call('delete', { path: mapPath(path), ...opts });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    async mkdir(path) {
      const r = await call('mkdir', { path: mapPath(path) });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    async move(from, to) {
      const r = await call('move', { from: mapPath(from), to: mapPath(to) });
      return { ...r, from: unmapPath(r.from || mapPath(from)), to: unmapPath(r.to || mapPath(to)) };
    },
    async copy(from, to) {
      const r = await call('copy', { from: mapPath(from), to: mapPath(to) });
      return { ...r, from: unmapPath(r.from || mapPath(from)), to: unmapPath(r.to || mapPath(to)) };
    },
    async fetchUrl(url, path, opts = {}) {
      const r = await call('fetch', { url, path: mapPath(path), ...opts });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    async gitClone(url, dest) {
      const r = await call('git_clone', { url, dest: mapPath(dest) });
      return { ...r, path: unmapPath(r.path || mapPath(dest)) };
    },
    async exec(path, opts = {}) {
      const r = await post('/exec', { path: mapPath(path), ...opts }, { timeoutMs: opts.timeoutMs ? opts.timeoutMs + 5000 : 125000 });
      return { ...r, path: unmapPath(r.path || mapPath(path)) };
    },
    runBinary: (binary, args, opts = {}) => post('/run', { binary, args, timeoutMs: opts.timeoutMs || 30000 }, { timeoutMs: opts.timeoutMs ? opts.timeoutMs + 5000 : 35000 }),
  };
}
