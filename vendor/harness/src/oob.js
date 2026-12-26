import fs from 'node:fs';
import path from 'node:path';
import { spawn as nodeSpawn } from 'node:child_process';
import { ROOT } from './store.js';
import { newId } from './findings.js';

const DEFAULT_POLL_MS = 2000;
const DEFAULT_WAIT_SECONDS = 15;
const DEFAULT_MAX_PAYLOADS = 20;

function clampInt(v, min, max, fb) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.trunc(n))) : fb;
}

function normalizeConfig(raw = {}) {
  const c = raw && typeof raw === 'object' ? raw : {};
  return {
    enabled: c.enabled !== false && process.env.INTERACTSH_DISABLED !== '1',
    server: String(c.server || process.env.INTERACTSH_SERVER || '').trim().slice(0, 300),
    token: String(c.token || process.env.INTERACTSH_TOKEN || '').trim().slice(0, 300),
    pollIntervalMs: clampInt(c.pollIntervalMs ?? process.env.INTERACTSH_POLL_INTERVAL_MS, 1000, 10000, DEFAULT_POLL_MS),
    waitSeconds: clampInt(c.waitSeconds, 3, 45, DEFAULT_WAIT_SECONDS),
    maxPayloads: clampInt(c.maxPayloads, 1, 80, DEFAULT_MAX_PAYLOADS),
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeInteraction(obj) {
  if (!obj || typeof obj !== 'object') return null;
  const protocol = String(obj.protocol || '').toLowerCase();
  const fullId = String(obj['full-id'] || obj.full_id || obj.fullId || obj.id || obj['unique-id'] || '').trim();
  if (!protocol && !fullId) return null;
  const rawRequest = String(obj['raw-request'] || obj.raw_request || obj.rawRequest || '').slice(0, 12000);
  const rawResponse = String(obj['raw-response'] || obj.raw_response || obj.rawResponse || '').slice(0, 8000);
  const remoteAddress = String(obj['remote-address'] || obj.remote_address || obj.remoteAddress || '');
  const timestamp = String(obj.timestamp || obj.time || new Date().toISOString());
  const qType = String(obj['q-type'] || obj.q_type || obj.qType || '');
  return {
    id: newId('oobev'),
    fullId,
    protocol,
    remoteAddress,
    rawRequest,
    rawResponse,
    qType,
    timestamp,
    receivedAt: new Date().toISOString(),
  };
}

export class OobManager {
  constructor({ scan, config = {}, log = () => {}, emit = () => {}, spawnImpl = null, binaryPath = '', dataDir = '', now = () => Date.now() } = {}) {
    this.scan = scan || null;
    this.log = log;
    this.emit = emit;
    this.spawnImpl = spawnImpl || nodeSpawn;
    this.now = now;
    this.config = normalizeConfig(config || scan?.config?.oob || {});
    this.binaryPath = String(binaryPath || process.env.INTERACTSH_CLIENT_BIN || 'interactsh-client');
    const scanKey = String(scan?.id || 'scan').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 80);
    this.dataDir = dataDir || path.join(ROOT, 'data', 'oast', scanKey);
    this.status = this.config.enabled ? 'idle' : 'disabled';
    this.error = '';
    this.child = null;
    this.payloads = [];
    this.tests = [];
    this.interactions = [];
    this._seen = new Set();
    this._starting = null;
    this._stdout = '';
    this._stderr = '';
    this._closed = false;
    this._runId = `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
    this.eventsFile = path.join(this.dataDir, `events-${this._runId}.jsonl`);
    this.sessionFile = path.join(this.dataDir, 'session.yaml');
    this.payloadFile = path.join(this.dataDir, `payloads-${this._runId}.txt`);
    if (this.scan) {
      this.scan.oob = this.scan.oob && typeof this.scan.oob === 'object' ? this.scan.oob : { tests: [], interactions: [] };
      if (!Array.isArray(this.scan.oob.tests)) this.scan.oob.tests = [];
      if (!Array.isArray(this.scan.oob.interactions)) this.scan.oob.interactions = [];
      this.tests = this.scan.oob.tests;
      this.syncScan();
    }
  }

  info() {
    return {
      enabled: this.config.enabled,
      status: this.status,
      provider: 'interactsh',
      server: this.config.server || 'public-default',
      error: this.error,
      payloadCount: this.payloads.length,
      unusedPayloads: this.payloads.filter((p) => !p.used).length,
      interactionCount: this.interactions.length,
      testCount: this.tests.length,
    };
  }

  syncScan() {
    if (!this.scan) return;
    this.scan.oob = this.scan.oob && typeof this.scan.oob === 'object' ? this.scan.oob : {};
    this.scan.oob.provider = 'interactsh';
    this.scan.oob.server = this.config.server || 'public-default';
    this.scan.oob.status = this.status;
    this.scan.oob.error = this.error;
    this.scan.oob.payloadCount = this.payloads.length;
    this.scan.oob.interactionCount = this.interactions.length;
    this.scan.oob.tests = this.tests;
    this.scan.oob.interactions = this.interactions.slice(-150);
  }

  async start() {
    if (!this.config.enabled) {
      this.status = 'disabled';
      this.error = 'OOB/Interactsh is disabled for this assessment.';
      this.syncScan();
      return this.info();
    }
    if (this.status === 'ready') return this.info();
    if (this._starting) return this._starting;
    this._starting = this._start();
    try { return await this._starting; } finally { this._starting = null; }
  }

  async _start() {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      try { fs.rmSync(this.eventsFile, { force: true }); } catch { }
      try { fs.rmSync(this.payloadFile, { force: true }); } catch { }
      this.status = 'starting';
      this.error = '';
      this.syncScan();
      const args = [
        '-duc', '-no-http-fallback', '-json',
        '-o', this.eventsFile,
        '-sf', this.sessionFile,
        '-ps', '-psf', this.payloadFile,
        '-n', String(this.config.maxPayloads),
        '-pi', String(Math.max(1, Math.round(this.config.pollIntervalMs / 1000))),
      ];
      if (this.config.server) args.push('-s', this.config.server);
      if (this.config.token) args.push('-t', this.config.token);
      const env = { ...process.env, HOME: this.dataDir, XDG_CONFIG_HOME: this.dataDir, PDCP_API_KEY: '' };
      const child = this.spawnImpl(this.binaryPath, args, { cwd: this.dataDir, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
      this.child = child;
      let spawnError = null;
      child.on('error', (e) => {
        spawnError = e;
        this.status = e?.code === 'ENOENT' ? 'unavailable' : 'error';
        this.error = e?.code === 'ENOENT'
          ? `interactsh-client binary not found (${this.binaryPath}); install it in the harness image or set INTERACTSH_CLIENT_BIN.`
          : `Failed to start interactsh-client: ${String(e.message || e).slice(0, 200)}`;
        this.syncScan();
        this.log('warn', `OOB unavailable: ${this.error}`);
      });
      child.on('exit', (code, signal) => {
        if (this.child === child) this.child = null;
        if (this._closed || this.status === 'disabled') return;
        if (this.status === 'ready' || this.status === 'starting') {
          this.status = code === 0 ? 'stopped' : 'error';
          if (code !== 0 && code !== null) this.error = `interactsh-client exited (code=${code}${signal ? `, signal=${signal}` : ''}): ${this._stderr.replace(/\s+/g, ' ').slice(0, 220)}`;
          else if (code === null && signal) this.error = `interactsh-client exited via ${signal}`;
          if (this.status === 'error') this.log('warn', `OOB client exited: ${this.error}`);
          this.syncScan();
        }
      });
      child.stdout?.on('data', (buf) => this._onStdout(buf.toString('utf8')));
      child.stderr?.on('data', (buf) => { this._stderr = (this._stderr + buf.toString('utf8')).slice(-8000); });
      const deadline = this.now() + 30000;
      while (this.now() < deadline) {
        if (spawnError) throw spawnError;
        if (this.status === 'unavailable' || this.status === 'error') throw new Error(this.error || 'interactsh-client failed to start');
        if (this.status === 'starting' || this.status === 'ready') {
          const loaded = this._loadPayloadFile();
          if (loaded.length) {
            this.payloads = loaded;
            this.status = 'ready';
            this.error = '';
            this.syncScan();
            this.log('info', `OOB/Interactsh ready (${this.payloads.length} unique payload(s); server=${this.config.server || 'public-default'}).`);
            return this.info();
          }
        }
        if (!this.child) throw new Error(this._stderr.replace(/\s+/g, ' ').slice(0, 240) || 'interactsh-client exited before generating payloads');
        await sleep(150);
      }
      throw new Error('Timed out waiting for interactsh-client to generate payloads (check egress/DNS/network to the Interactsh server).');
    } catch (e) {
      this.status = this.status === 'unavailable' ? 'unavailable' : 'error';
      this.error = String(e?.message || e).slice(0, 300);
      this.syncScan();
      this.log('warn', `OOB start failed: ${this.error}`);
      if (this.child && this.status !== 'unavailable') { try { this.child.kill('SIGINT'); } catch { } }
      return this.info();
    }
  }

  _loadPayloadFile() {
    try {
      if (!fs.existsSync(this.payloadFile)) return [];
      const lines = fs.readFileSync(this.payloadFile, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const out = [];
      for (const line of lines) {
        const host = line.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim().toLowerCase();
        if (!host || !host.includes('.') || out.some((p) => p.host === host)) continue;
        out.push({
          id: `oobp_${out.length + 1}`,
          host,
          url: `http://${host}`,
          httpsUrl: `https://${host}`,
          used: false,
          shared: false,
          createdAt: new Date().toISOString(),
        });
      }
      return out.slice(0, this.config.maxPayloads);
    } catch { return []; }
  }

  _onStdout(text) {
    this._stdout = (this._stdout + text).slice(-20000);
    let idx;
    while ((idx = this._stdout.indexOf('\n')) >= 0) {
      const line = this._stdout.slice(0, idx).trim();
      this._stdout = this._stdout.slice(idx + 1);
      if (!line.startsWith('{')) continue;
      try {
        const obj = JSON.parse(line);
        if (Array.isArray(obj)) { for (const item of obj) this._ingest(item); }
        else this._ingest(obj);
      } catch { /* ignore non-JSON log lines */ }
    }
  }

  _ingest(obj) {
    const ev = normalizeInteraction(obj);
    if (!ev) return null;
    const key = `${ev.fullId}|${ev.protocol}|${ev.remoteAddress}|${ev.timestamp}|${ev.rawRequest.slice(0, 120)}`;
    if (this._seen.has(key)) return null;
    this._seen.add(key);
    this.interactions.push(ev);
    if (this.interactions.length > 500) this.interactions = this.interactions.slice(-500);
    this.syncScan();
    this.emit('oob', { ...ev, raw: undefined });
    this.log('info', `OOB interaction: ${ev.protocol || 'unknown'} from ${ev.remoteAddress || 'unknown'} for ${ev.fullId || 'payload'}${ev.qType ? ` (${ev.qType})` : ''}`);
    return ev;
  }

  async generate({ label = '' } = {}) {
    if (this.status !== 'ready') await this.start();
    if (this.status !== 'ready' || !this.payloads.length) {
      return { error: this.error || 'OOB/Interactsh is unavailable in this environment.', status: this.status, enabled: this.config.enabled };
    }
    let payload = this.payloads.find((p) => !p.used);
    if (payload) payload.used = true;
    else {
      payload = this.payloads[Math.floor(Math.random() * this.payloads.length)];
      payload.shared = true;
    }
    const testId = newId('oobt');
    const pathToken = `t_${Math.random().toString(36).slice(2, 12)}`;
    const url = `${payload.url}/${pathToken}`;
    const httpsUrl = `${payload.httpsUrl}/${pathToken}`;
    const out = {
      test_id: testId,
      payload_id: payload.id,
      host: payload.host,
      url,
      https_url: httpsUrl,
      dns_payload: payload.host,
      path_token: pathToken,
      shared_payload: Boolean(payload.shared),
      label: String(label || '').slice(0, 120),
      created_at: new Date().toISOString(),
    };
    this.tests.push(out);
    if (this.tests.length > 200) this.tests.splice(0, this.tests.length - 200);
    this.syncScan();
    return out;
  }

  matchesInteraction(ev, { payloadId = '', host = '', testId = '', token = '' } = {}) {
    const test = testId ? this.tests.find((t) => t.test_id === testId || t.id === testId) : null;
    const payload = payloadId ? this.payloads.find((p) => p.id === payloadId) : (test ? this.payloads.find((p) => p.id === test.payload_id) : null);
    const wantHost = String(host || payload?.host || test?.host || '').toLowerCase();
    const wantToken = String(token || test?.path_token || '').toLowerCase();
    const text = `${ev.fullId || ''} ${ev.rawRequest || ''} ${ev.rawResponse || ''}`.toLowerCase();
    if (wantHost && text.includes(wantHost)) {
      if (wantToken && /http|https/.test(ev.protocol || '') && ev.rawRequest) {
        return ev.rawRequest.toLowerCase().includes(wantToken);
      }
      return true;
    }
    if (wantToken && text.includes(wantToken)) return true;
    return false;
  }

  async poll({ payloadId = '', host = '', testId = '', token = '', waitSeconds } = {}) {
    if (this.status !== 'ready') await this.start();
    if (this.status !== 'ready') {
      return { matched: false, result: 'infra_error', interactions: [], error: this.error || 'OOB unavailable', status: this.info() };
    }
    const wait = clampInt(waitSeconds, 0, 45, this.config.waitSeconds);
    const deadline = this.now() + wait * 1000;
    const matchNow = () => this.interactions.filter((ev) => this.matchesInteraction(ev, { payloadId, host, testId, token }));
    let hits = matchNow();
    while (!hits.length && this.now() < deadline) {
      if (this.status === 'error' || this.status === 'unavailable' || this.status === 'stopped') break;
      await sleep(150);
      hits = matchNow();
    }
    if (hits.length) {
      this.syncScan();
      return { matched: true, result: 'confirmed', interactions: hits.slice(-10), status: this.info(), waitedMs: Math.max(0, wait * 1000 - Math.max(0, deadline - this.now())) };
    }
    return {
      matched: false,
      result: this.status === 'ready' ? 'unconfirmed' : 'infra_error',
      interactions: [],
      status: this.info(),
      error: this.status === 'ready' ? '' : (this.error || 'OOB infrastructure unavailable'),
    };
  }

  async close() {
    this._closed = true;
    const child = this.child;
    this.child = null;
    if (child) {
      try { child.kill('SIGINT'); } catch { }
      await sleep(250);
      try { if (!child.killed) child.kill('SIGKILL'); } catch { }
    }
    if (this.status === 'ready' || this.status === 'starting') this.status = 'stopped';
    this.syncScan();
  }
}

export { normalizeConfig as normalizeOobConfig };
