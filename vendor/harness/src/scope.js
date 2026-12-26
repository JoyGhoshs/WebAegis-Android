function globToRegex(pattern) {
  const escaped = String(pattern || '').replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i');
}

export function hostMatchesPattern(pattern, host) {
  const p = String(pattern || '').trim();
  const h = String(host || '').toLowerCase().trim();
  if (!p || !h) return false;
  if (p.includes('*')) {
    let raw = p.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').replace(/:\d+$/, '').toLowerCase();
    if (raw.startsWith('*.')) {
      const base = raw.slice(2);
      return h === base || h.endsWith(`.${base}`);
    }
    try { return globToRegex(raw).test(h); } catch { return false; }
  }
  try { if (new RegExp(p, 'i').test(h)) return true; } catch { }
  try { if (new RegExp(p, 'i').test(`http://${h}/`) || new RegExp(p, 'i').test(`https://${h}/`)) return true; } catch { }
  return h.includes(p.toLowerCase());
}

export function urlMatchesPattern(pattern, url) {
  const p = String(pattern || '').trim();
  const u = String(url || '').trim();
  if (!p || !u) return false;
  if (p.includes('*')) {
    if (/^https?:\/\//i.test(p) || p.includes('/')) {
      try { return globToRegex(p).test(u); } catch { return false; }
    }
    try { return hostMatchesPattern(p, new URL(u).hostname); } catch { return false; }
  }
  try { return new RegExp(p, 'i').test(u); } catch { return u.toLowerCase().includes(p.toLowerCase()); }
}

export function hostInScope(patterns, host) {
  return (patterns || []).some((p) => hostMatchesPattern(p, host));
}

export function urlInScopePatterns(patterns, url) {
  return (patterns || []).some((p) => urlMatchesPattern(p, url));
}
