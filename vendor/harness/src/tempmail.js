const MAIL_API = 'https://api.mail.tm';

async function mailRequest(path, { method = 'GET', token = '', body } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const headers = { accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (token) headers.authorization = `Bearer ${token}`;
    const res = await fetch(`${MAIL_API}${path}`, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, signal: controller.signal });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = null; }
    if (!res.ok) {
      const msg = data?.['hydra:description'] || data?.message || data?.error || text.slice(0, 200);
      throw new Error(`Mail service HTTP ${res.status}: ${msg}`);
    }
    return data;
  } catch (e) {
    if (e.name === 'AbortError') throw new Error('Mail service timed out');
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export async function createTempMailbox() {
  const domains = await mailRequest('/domains?page=1');
  const list = Array.isArray(domains?.['hydra:member']) ? domains['hydra:member'] : (Array.isArray(domains) ? domains : []);
  const domain = list.find((d) => d && d.isActive !== false && d.domain)?.domain || list[0]?.domain;
  if (!domain) throw new Error('No disposable email domain available');
  const prefix = `webaegis${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
  const address = `${prefix}@${domain}`;
  const password = `Wg!${Math.random().toString(36).slice(2, 12)}${Date.now().toString(36)}`;
  await mailRequest('/accounts', { method: 'POST', body: { address, password } });
  const tokenRes = await mailRequest('/token', { method: 'POST', body: { address, password } });
  const token = tokenRes?.token || '';
  if (!token) throw new Error('Mailbox created but no access token returned');
  return { address, password, token };
}

export async function listTempInbox(token, { waitSeconds = 0, max = 15 } = {}) {
  const deadline = Date.now() + Math.min(Math.max(0, Number(waitSeconds) || 0), 45) * 1000;
  for (;;) {
    const data = await mailRequest('/messages?page=1', { token });
    const list = Array.isArray(data?.['hydra:member']) ? data['hydra:member'] : [];
    const messages = list.slice(0, max).map((m) => ({
      id: m.id, from: m.from?.address || '', subject: m.subject || '', intro: m.intro || '', seen: Boolean(m.seen), createdAt: m.createdAt || '',
    }));
    if (messages.length || Date.now() >= deadline) return messages;
    await new Promise((r) => setTimeout(r, 2000));
  }
}

export async function readTempMessage(token, id) {
  const data = await mailRequest(`/messages/${encodeURIComponent(String(id || ''))}`, { token });
  const html = Array.isArray(data?.html) ? data.html.join('\n') : String(data?.html || '');
  const text = String(data?.text || '').slice(0, 6000) || html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 6000);
  return { id: data?.id || id, from: data?.from?.address || '', subject: data?.subject || '', text, html: html.slice(0, 12000) };
}
