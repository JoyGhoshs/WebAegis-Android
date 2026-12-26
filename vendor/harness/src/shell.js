// Unrestricted agent shell + package installation runner.
// Runs commands through the OS shell (cmd/PowerShell on Windows, bash/sh on POSIX) with:
//  - audit metadata (command, cwd, exit code, duration, capped output)
//  - configurable timeout with process-tree kill
//  - optional run budget (0 = unlimited)
// The reference Docker stack runs the harness as root inside its container so tool_install works.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './store.js';

const MAX_OUTPUT_CHARS = 220000;
const PACKAGE_RE = /^[A-Za-z0-9@][A-Za-z0-9@._+/~=-]{0,199}$/;

export function findBinaryPath(name) {
  const n = String(name || '').trim();
  if (!n) return '';
  if (n.includes('/') || n.includes('\\')) {
    try { return fs.existsSync(n) ? path.resolve(n) : ''; } catch { return ''; }
  }
  const dirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32'
    ? (process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').map((e) => e.trim()).filter(Boolean)
    : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidates = process.platform === 'win32' && ext
        ? [path.join(dir, n.toLowerCase().endsWith(ext.toLowerCase()) ? n : n + ext), path.join(dir, n)]
        : [path.join(dir, n)];
      for (const c of candidates) {
        try {
          const st = fs.statSync(c);
          if (st.isFile()) return c;
        } catch { /* keep looking */ }
      }
    }
  }
  return '';
}

export function binaryOnPath(name) {
  return Boolean(findBinaryPath(name));
}

export function detectPackageManagers() {
  const found = [];
  const checks = [
    ['apt', ['apt-get']], ['apk', ['apk']], ['dnf', ['dnf']], ['yum', ['yum']], ['pacman', ['pacman']],
    ['brew', ['brew']], ['winget', ['winget']], ['choco', ['choco']], ['scoop', ['scoop']],
    ['pip', ['pip3', 'pip']], ['npm', ['npm']], ['go', ['go']], ['gem', ['gem']], ['cargo', ['cargo']],
  ];
  for (const [id, bins] of checks) {
    if (bins.some((b) => binaryOnPath(b))) found.push(id);
  }
  return found;
}

function preferredManagerOrder() {
  if (process.platform === 'win32') return ['winget', 'choco', 'scoop', 'pip', 'npm', 'go', 'gem', 'cargo'];
  if (process.platform === 'darwin') return ['brew', 'pip', 'npm', 'go', 'gem', 'cargo'];
  return ['apt', 'apk', 'dnf', 'yum', 'pacman', 'pip', 'npm', 'go', 'gem', 'cargo'];
}

function resolveManager(explicit) {
  const installed = detectPackageManagers();
  if (explicit) {
    const id = String(explicit).trim().toLowerCase().replace(/^(apt-get|aptitude)$/, 'apt').replace(/^(pip3|python-pip)$/, 'pip');
    if (!installed.includes(id)) throw new Error(`Package manager '${explicit}' is not available on this machine. Detected: ${installed.join(', ') || 'none'}`);
    return id;
  }
  for (const id of preferredManagerOrder()) if (installed.includes(id)) return id;
  return '';
}

function quoteArg(arg) {
  const s = String(arg);
  if (process.platform === 'win32') return `"${s.replace(/"/g, '')}"`;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function shellFromName(name) {
  return String(name || '').toLowerCase();
}

export class ShellRunner {
  constructor({ cwd = ROOT, timeoutMs = 120000, maxRuns = 60, maxOutput = 24000 } = {}) {
    this.cwd = cwd && fs.existsSync(cwd) ? cwd : ROOT;
    this.timeoutMs = Math.min(Math.max(1000, Number(timeoutMs) || 120000), 600000);
    const mr = Number(maxRuns);
    this.maxRuns = Number.isFinite(mr) && mr >= 0 ? Math.min(Math.trunc(mr), 2000) : 60;
    this.maxOutput = Math.min(Math.max(1000, Number(maxOutput) || 24000), 120000);
    this.runs = 0;
    this.history = [];
  }

  get remaining() {
    return this.maxRuns === 0 ? Infinity : Math.max(0, this.maxRuns - this.runs);
  }

  extendRuns(n) {
    if (this.maxRuns === 0) return Infinity;
    this.maxRuns = Math.min(this.maxRuns + Math.max(0, Math.trunc(Number(n) || 0)), 5000);
    return this.remaining;
  }

  get configured() { return true; }

  status() {
    return {
      available: true, platform: process.platform, shell: this._shellLabel(), cwd: this.cwd,
      maxRuns: this.maxRuns, remaining: this.remaining === Infinity ? 'unlimited' : this.remaining,
      packageManagers: detectPackageManagers(),
    };
  }

  _shellLabel() {
    if (process.platform === 'win32') {
      if (binaryOnPath('pwsh')) return 'pwsh';
      if (binaryOnPath('powershell')) return 'powershell';
      return process.env.ComSpec || 'cmd.exe';
    }
    return fs.existsSync('/bin/bash') ? 'bash' : 'sh';
  }

  _resolveShell(override) {
    const sh = shellFromName(override);
    if (process.platform === 'win32') {
      const exeFor = () => {
        if (binaryOnPath('pwsh')) return { exe: 'pwsh', label: 'pwsh' };
        if (binaryOnPath('powershell')) return { exe: 'powershell', label: 'powershell' };
        return { exe: process.env.ComSpec || 'cmd.exe', label: 'cmd' };
      };
      const cmdShell = () => ({ exe: process.env.ComSpec || 'cmd.exe', argsFor: (cmd) => ['/d', '/s', '/c', cmd], label: 'cmd' });
      const psShell = (exe, label) => ({
        exe, label,
        // Propagate native exit codes ($LASTEXITCODE) and cmdlet failure ($?) through PowerShell.
        argsFor: (cmd) => ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', `${cmd}\n$__jspOk = $?\n$__jspCode = $LASTEXITCODE\nif ($null -ne $__jspCode) { exit $__jspCode }\nif ($__jspOk) { exit 0 } else { exit 1 }`],
      });
      if (sh === 'cmd') return cmdShell();
      if (sh === 'powershell' || sh === 'pwsh' || !sh) {
        const { exe, label } = exeFor();
        return label === 'cmd' ? cmdShell() : psShell(exe, label);
      }
      const { exe, label } = exeFor();
      return label === 'cmd' ? cmdShell() : psShell(exe, label);
    }
    if (sh === 'bash') return { exe: '/bin/bash', argsFor: (cmd) => ['-c', cmd], label: 'bash' };
    if (sh === 'sh') return { exe: '/bin/sh', argsFor: (cmd) => ['-c', cmd], label: 'sh' };
    if (fs.existsSync('/bin/bash')) return { exe: '/bin/bash', argsFor: (cmd) => ['-c', cmd], label: 'bash' };
    return { exe: '/bin/sh', argsFor: (cmd) => ['-c', cmd], label: 'sh' };
  }

  async run({ command, cwd, timeoutMs, shell } = {}) {
    const cmd = String(command ?? '').trim();
    if (!cmd) throw new Error('command is required');
    if (cmd.length > 20000) throw new Error('command is too long (max 20000 chars)');
    let workdir = this.cwd;
    if (cwd) {
      workdir = path.resolve(this.cwd, String(cwd));
      try { if (!fs.statSync(workdir).isDirectory()) throw new Error('not a directory'); } catch { throw new Error(`Working directory does not exist: ${workdir}`); }
    }
    if (this.maxRuns > 0 && this.runs >= this.maxRuns) throw new Error(`Shell run budget exhausted (${this.maxRuns} commands per scan).`);
    const timeout = Math.min(Math.max(1000, Number(timeoutMs) || this.timeoutMs), 600000);
    const sh = this._resolveShell(shell);
    this.runs++;
    const t0 = Date.now();
    // cmd.exe cannot use a UNC path as its working directory; map it with pushd from a local dir.
    let spawnCwd = workdir;
    let effectiveCmd = cmd;
    if (process.platform === 'win32' && sh.label === 'cmd' && /^\\\\/.test(workdir)) {
      spawnCwd = process.env.SystemRoot || 'C:\\Windows';
      effectiveCmd = `pushd "${workdir}" && ${cmd}`;
    }
    const args = sh.argsFor(effectiveCmd);
    const result = await new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      let stdoutTrunc = false;
      let stderrTrunc = false;
      let timedOut = false;
      let settled = false;
      let child;
      try {
        child = spawn(sh.exe, args, {
          cwd: spawnCwd,
          env: { ...process.env, WEBAEGIS_SHELL: '1', CI: process.env.CI || '1' },
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
          detached: process.platform !== 'win32',
        });
      } catch (e) {
        resolve({ ok: false, exitCode: -1, timedOut: false, stdout: '', stderr: String(e.message || e), output: String(e.message || e), truncated: false, durationMs: Date.now() - t0, command: cmd, cwd: workdir, shell: sh.label });
        return;
      }
      const killTree = () => {
        try {
          if (process.platform === 'win32') {
            if (child.pid) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
          } else if (child.pid) {
            try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
          }
        } catch { try { child.kill('SIGKILL'); } catch { } }
      };
      const timer = setTimeout(() => { timedOut = true; killTree(); }, timeout);
      child.stdout?.on('data', (buf) => {
        const s = buf.toString('utf8');
        if (stdout.length < MAX_OUTPUT_CHARS) stdout += s.slice(0, MAX_OUTPUT_CHARS - stdout.length);
        if (stdout.length >= MAX_OUTPUT_CHARS) stdoutTrunc = true;
      });
      child.stderr?.on('data', (buf) => {
        const s = buf.toString('utf8');
        if (stderr.length < MAX_OUTPUT_CHARS) stderr += s.slice(0, MAX_OUTPUT_CHARS - stderr.length);
        if (stderr.length >= MAX_OUTPUT_CHARS) stderrTrunc = true;
      });
      const finish = (code, signal) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const exitCode = typeof code === 'number' ? code : (timedOut ? -1 : -1);
        const combined = stdout + (stderr ? `${stdout ? '\n' : ''}[stderr]\n${stderr}` : '');
        const out = { ok: exitCode === 0 && !timedOut, exitCode, signal: signal || '', timedOut, stdout, stderr, output: combined, truncated: stdoutTrunc || stderrTrunc, durationMs: Date.now() - t0, command: cmd, cwd: workdir, shell: sh.label };
        this.history.push({ command: cmd.slice(0, 300), ok: out.ok, exitCode, at: new Date().toISOString() });
        if (this.history.length > 200) this.history.splice(0, this.history.length - 200);
        resolve(out);
      };
      child.on('error', (e) => { if (!stdout && !stderr) stderr = String(e.message || e); finish(-1, ''); });
      child.on('close', (code, signal) => finish(code, signal));
    });
    return result;
  }

  async which(binary) {
    return findBinaryPath(String(binary || ''));
  }

  _installCommands(manager, packages) {
    const q = packages.map(quoteArg).join(' ');
    const single = (cmd) => [cmd];
    const isRoot = process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() === 0;
    let sudo = '';
    if (process.platform !== 'win32' && !isRoot && manager !== 'pip' && manager !== 'npm' && manager !== 'go' && manager !== 'gem' && manager !== 'cargo') {
      if (binaryOnPath('sudo')) sudo = 'sudo -n ';
      else throw new Error(`Installing system packages with ${manager} requires root (run as root or use a user-level manager like pip/npm/go/gem/cargo).`);
    }
    switch (manager) {
      case 'apt': return single(`(apt-get update -qq || true) && env DEBIAN_FRONTEND=noninteractive ${sudo}apt-get install -y --no-install-recommends ${q}`);
      case 'apk': return single(`${sudo}apk add --no-cache ${q}`);
      case 'dnf': return single(`${sudo}dnf install -y ${q}`);
      case 'yum': return single(`${sudo}yum install -y ${q}`);
      case 'pacman': return single(`${sudo}pacman -Sy --noconfirm ${q}`);
      case 'brew': return single(`brew install ${q}`);
      case 'winget': return packages.map((p) => `winget install --accept-package-agreements --accept-source-agreements --silent ${quoteArg(p)}`);
      case 'choco': return single(`choco install -y ${q}`);
      case 'scoop': return single(`scoop install ${q}`);
      case 'pip': {
        const pip = binaryOnPath('pip3') ? 'pip3' : 'pip';
        return single(`env PIP_BREAK_SYSTEM_PACKAGES=1 ${pip} install ${q}`);
      }
      case 'npm': return single(`npm install -g ${q}`);
      case 'go': return single(`go install ${q}`);
      case 'gem': return single(`gem install --no-document ${q}`);
      case 'cargo': return single(`cargo install ${q}`);
      default: throw new Error(`Unsupported package manager: ${manager}`);
    }
  }

  async install({ packages, manager, reason = '' } = {}) {
    const rawList = Array.isArray(packages) ? packages : String(packages ?? '').split(/[\s,]+/);
    const list = [...new Set(rawList.map((p) => String(p || '').trim()).filter(Boolean))].slice(0, 20);
    if (!list.length) throw new Error('packages is required (package name or list of names)');
    for (const p of list) {
      if (!PACKAGE_RE.test(p)) throw new Error(`Invalid package name: '${p}'. Use plain package names (letters, digits, @ . _ + / ~ = -).`);
    }
    const mgr = resolveManager(manager);
    if (!mgr) throw new Error('No supported package manager found on this machine (apt/apk/dnf/yum/pacman/brew/winget/choco/scoop/pip/npm/go/gem/cargo).');
    const commands = this._installCommands(mgr, list);
    const results = [];
    const started = Date.now();
    for (const command of commands) {
      try {
        const res = await this.run({ command, timeoutMs: 300000 });
        results.push(res);
        if (!res.ok) break;
      } catch (e) {
        results.push({ ok: false, exitCode: -1, timedOut: false, output: String(e.message || e), stdout: '', stderr: String(e.message || e), durationMs: 0, command, cwd: this.cwd, shell: this._shellLabel(), truncated: false });
        break;
      }
    }
    const ok = results.length > 0 && results.every((r) => r.ok);
    const last = results[results.length - 1] || {};
    const output = results.map((r) => r.output || '').join('\n').trim();
    return {
      ok, manager: mgr, packages: list, reason: String(reason || '').slice(0, 220),
      commandPreview: commands.join(' && ').slice(0, 900), commands,
      exitCode: last.exitCode ?? -1, timedOut: Boolean(last.timedOut),
      durationMs: Date.now() - started, output, results,
    };
  }
}

export { PACKAGE_RE, ROOT };
