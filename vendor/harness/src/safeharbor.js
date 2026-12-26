const DESTRUCTIVE_HTTP_RE = /\b(drop\s+(?:table|database)|truncate\s+table|delete\s+from|delete\s+user|shutdown|reboot|rm\s+-rf|mkfs|dd\s+if=|format\s+[a-z]:)\b/i;
const DESTRUCTIVE_SHELL_RE = /(?:^|[;&|]\s*)(rm|rmdir|del|erase|shred|unlink|mv|move|mkfs|dd|fdisk|parted|shutdown|reboot|halt|poweroff|kill|pkill|killall|chmod|chown|truncate|sed\s+-i|tee)\b/i;
const DESTRUCTIVE_PATTERN_LIST = [
  ['local delete', /\b(?:os\.remove|os\.unlink|os\.rmdir|os\.removedirs|shutil\.rmtree|fs\.unlink\w*|fs\.rm\w*|unlink\s*\(|rmdir\s*\()/i],
  ['local edit/rename', /\b(?:os\.rename|os\.replace|os\.truncate|os\.chmod|os\.chown|shutil\.move|fs\.rename\w*|fs\.truncate\w*|rename\s*\(|chmod\s*\(|file_put_contents\s*\()/i],
  ['shell execution', /\b(?:os\.system|subprocess\.(?:run|Popen|call|check_call|check_output)|child_process|shell_exec|passthru|execSync|spawnSync)\b/i],
  ['destructive shell command', DESTRUCTIVE_SHELL_RE],
  ['destructive HTTP method/payload', /\bDELETE\b|drop\s+table|truncate\s+table|delete\s+from/i],
];

export function safeCopyPath(filePath) {
  const s = String(filePath || '').replace(/\\/g, '/');
  const parts = s.split('/');
  const base = parts.pop() || 'poc.txt';
  const dir = parts.length ? parts.join('/') + '/' : '';
  if (/\.safe(?:\.[^./]+)?$/i.test(base) || /\.safe\./i.test(base)) return s;
  const idx = base.lastIndexOf('.');
  if (idx > 0) return `${dir}${base.slice(0, idx)}.safe${base.slice(idx)}`;
  return `${dir}${base}.safe`;
}

export function detectLanguage(filePath, content = '') {
  const ext = (String(filePath || '').match(/\.([A-Za-z0-9]+)$/) || [])[1]?.toLowerCase() || '';
  if (ext === 'py') return 'python';
  if (['js', 'mjs', 'cjs', 'ts'].includes(ext)) return 'javascript';
  if (ext === 'php') return 'php';
  if (['sh', 'bash', 'zsh'].includes(ext)) return 'shell';
  if (ext === 'rb') return 'ruby';
  if (ext === 'pl') return 'perl';
  if (ext === 'go') return 'go';
  if (ext === 'java') return 'java';
  const text = String(content || '');
  if (/^\s*(?:#!.*python|import\s+\w|from\s+\w+\s+import\s+)/m.test(text)) return 'python';
  if (/^\s*#!.*(?:bash|sh)\b/m.test(text)) return 'shell';
  if (/<\?php/.test(text)) return 'php';
  if (/\brequire\(['"](?:fs|child_process|http|https)['"]\)/.test(text)) return 'javascript';
  return 'unknown';
}

export function analyzeDestructivePatterns(content = '') {
  const text = String(content || '');
  const hits = [];
  for (const [label, re] of DESTRUCTIVE_PATTERN_LIST) {
    const m = text.match(re);
    if (m) hits.push({ label, sample: String(m[0]).slice(0, 80) });
  }
  return hits;
}

function pythonHeader() {
  return `# === WebAegis SAFE HARBOR MODE - destructive/local-edit and remote destructive operations are blocked at runtime ===
import os as _sh_os, re as _sh_re, shutil as _sh_shutil, subprocess as _sh_subprocess, builtins as _sh_builtins
_sh_blocked = []
def _sh_note(name, detail):
    item = f"{name}: {str(detail)[:240]}"
    _sh_blocked.append(item)
    print(f"[safe-harbor] blocked {item}", flush=True)
def _sh_block(name, *args, **kwargs):
    _sh_note(name, args)
    return None
_sh_shell_destructive = _sh_re.compile(r"(^|[;&|]\\s*)(rm|rmdir|del|erase|shred|mkfs|dd|fdisk|parted|shutdown|reboot|halt|poweroff|kill|pkill|killall|chmod|chown|truncate|mv|move|format|sed\\s+-i|tee)\\b", _sh_re.I)
_sh_http_destructive = _sh_re.compile(r"\\b(drop\\s+(?:table|database)|truncate\\s+table|delete\\s+from|delete\\s+user|shutdown|reboot|rm\\s+-rf|mkfs|dd\\s+if=)\\b", _sh_re.I)
def _sh_cmd_ok(cmd):
    s = cmd if isinstance(cmd, str) else " ".join(str(x) for x in cmd)
    if _sh_shell_destructive.search(s) or ">" in s or ">>" in s:
        _sh_note("shell", s)
        return False
    return True
for _sh_name in ("remove","unlink","rmdir","removedirs","rename","replace","truncate","chmod","chown","lchmod","lchown"):
    if hasattr(_sh_os, _sh_name):
        setattr(_sh_os, _sh_name, (lambda *a, _sh_nm=_sh_name, **k: _sh_block("os." + _sh_nm, *a, **k)))
for _sh_name in ("rmtree","move"):
    if hasattr(_sh_shutil, _sh_name):
        setattr(_sh_shutil, _sh_name, (lambda *a, _sh_nm=_sh_name, **k: _sh_block("shutil." + _sh_nm, *a, **k)))
_sh_orig_system = _sh_os.system
def _sh_safe_system(cmd):
    if not _sh_cmd_ok(cmd):
        return 1
    return _sh_orig_system(cmd)
_sh_os.system = _sh_safe_system
_sh_orig_popen = _sh_subprocess.Popen
class _sh_SafePopen(_sh_orig_popen):
    def __init__(self, args, *a, **k):
        if not _sh_cmd_ok(args):
            args = "true" if k.get("shell") else ["true"]
        super().__init__(args, *a, **k)
_sh_subprocess.Popen = _sh_SafePopen
for _sh_fn in ("run","call","check_call","check_output"):
    if hasattr(_sh_subprocess, _sh_fn):
        _sh_orig_fn = getattr(_sh_subprocess, _sh_fn)
        def _sh_make_wrapper(fn=_sh_orig_fn):
            def _wrapper(cmd, *a, **k):
                if not _sh_cmd_ok(cmd):
                    return _sh_subprocess.CompletedProcess(cmd, 1, "", "safe-harbor blocked")
                return fn(cmd, *a, **k)
            return _wrapper
        setattr(_sh_subprocess, _sh_fn, _sh_make_wrapper())
try:
    import requests as _sh_requests
    _sh_orig_request = _sh_requests.Session.request
    class _sh_BlockedResponse:
        status_code = 0
        ok = False
        text = "[safe-harbor blocked]"
        content = b""
        headers = {}
        def json(self): return {}
        def raise_for_status(self): return None
    def _sh_safe_request(self, method, url, *a, **k):
        m = str(method or "GET").upper()
        body = k.get("data") or k.get("json") or ""
        if m == "DELETE" or _sh_http_destructive.search(f"{url} {body}"):
            _sh_note("http." + m, f"{url} {str(body)[:120]}")
            return _sh_BlockedResponse()
        return _sh_orig_request(self, method, url, *a, **k)
    _sh_requests.Session.request = _sh_safe_request
    _sh_requests.request = lambda method, url, *a, **k: _sh_requests.Session().request(method, url, *a, **k)
except Exception:
    pass
# === END SAFE HARBOR ===
`;
}

function javascriptHeader() {
  return `// === WebAegis SAFE HARBOR MODE - destructive/local-edit and remote destructive operations are blocked ===
(() => {
  const note = (name, detail) => console.log('[safe-harbor] blocked ' + name + ': ' + String(detail).slice(0, 240));
  const destructive = /(?:^|[;&|]\\s*)(rm|rmdir|del|erase|shred|mkfs|dd|fdisk|parted|shutdown|reboot|halt|poweroff|kill|pkill|killall|chmod|chown|truncate|mv|move|format|sed\\s+-i|tee)\\b/i;
  const httpDestructive = /\\b(drop\\s+(?:table|database)|truncate\\s+table|delete\\s+from|delete\\s+user)\\b/i;
  try {
    const fs = require('fs');
    for (const k of ['unlink','unlinkSync','rm','rmSync','rmdir','rmdirSync','rename','renameSync','truncate','truncateSync','chmod','chmodSync','chown','chownSync']) {
      if (typeof fs[k] === 'function') fs[k] = function (...a) { note('fs.' + k, a[0]); if (k.endsWith('Sync')) return undefined; };
    }
  } catch (e) {}
  try {
    const cp = require('child_process');
    for (const k of ['exec','execSync','spawn','spawnSync','execFile','execFileSync']) {
      if (typeof cp[k] === 'function') cp[k] = function (cmd, ...rest) {
        const s = Array.isArray(cmd) ? cmd.join(' ') : String(cmd);
        if (destructive.test(s) || s.includes('>')) { note('child_process.' + k, s); if (k.endsWith('Sync')) return Buffer.from('[safe-harbor blocked]'); const ee = new (require('events').EventEmitter)(); setTimeout(() => ee.emit('close', 1), 0); return ee; }
        note('child_process.' + k, s);
        return k.endsWith('Sync') ? Buffer.from('[safe-harbor blocked]') : undefined;
      };
    }
  } catch (e) {}
  for (const mod of ['http', 'https']) {
    try {
      const m = require(mod);
      const orig = m.request;
      m.request = function (...args) {
        const opt = args[0] && typeof args[0] === 'object' ? args[0] : {};
        const detached = []; for (const k of ['method','path','host','hostname','port','protocol','headers']) if (opt[k] !== undefined) detached.push(opt[k]);
        const s = detached.join(' ') + ' ' + args.filter((a) => typeof a === 'string').join(' ');
        if (/\\bDELETE\\b/i.test(s) || httpDestructive.test(s)) { note(mod + '.request', s); throw new Error('safe-harbor blocked destructive HTTP request'); }
        return orig.apply(m, args);
      };
    } catch (e) {}
  }
})();
`;
}

function phpHeader() {
  return `<?php
if (!function_exists('_webaegis_sh_block')) {
  function _webaegis_sh_block($name, ...$args) { echo "[safe-harbor] blocked {$name}\\n"; return null; }
  function _webaegis_sh_shell($name, $cmd, ...$rest) { $s = is_array($cmd) ? implode(' ', $cmd) : (string)$cmd; if (preg_match('/(?:^|[;&|]\\s*)(rm|rmdir|del|erase|shred|mkfs|dd|shutdown|reboot|kill|chmod|chown|truncate|mv|sed\\s+-i|tee)\\b/i', $s) || str_contains($s, '>')) { return _webaegis_sh_block($name, $s); } return null; }
}
`;
}

function transformPhp(text) {
  let out = String(text || '');
  out = out.replace(/\bunlink\s*\(/gi, "_webaegis_sh_block('unlink', ");
  out = out.replace(/\brmdir\s*\(/gi, "_webaegis_sh_block('rmdir', ");
  out = out.replace(/\brename\s*\(/gi, "_webaegis_sh_block('rename', ");
  out = out.replace(/\bchmod\s*\(/gi, "_webaegis_sh_block('chmod', ");
  out = out.replace(/\bfile_put_contents\s*\(/gi, "_webaegis_sh_block('file_put_contents', ");
  for (const fn of ['system', 'exec', 'shell_exec', 'passthru', 'popen']) {
    out = out.replace(new RegExp(`\\b${fn}\\s*\\(`, 'gi'), `_webaegis_sh_shell('${fn}', `);
  }
  if (/<\?php/i.test(out)) return out.replace(/<\?php/i, phpHeader().trimEnd());
  return out;
}

function transformShell(text) {
  const lines = String(text || '').split(/\r?\n/);
  return lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return line;
    if (DESTRUCTIVE_SHELL_RE.test(trimmed) || /(^|[^>])>{1,2}\s*\S/.test(trimmed) || /\bcurl\b.*-X\s*DELETE\b/i.test(trimmed)) {
      return `echo "[safe-harbor] blocked destructive line: ${trimmed.replace(/"/g, "'").slice(0, 120)}"`;
    }
    return line;
  }).join('\n');
}

export function generateSafeHarbor(filePath, content) {
  const text = String(content ?? '');
  const language = detectLanguage(filePath, text);
  const hits = analyzeDestructivePatterns(text);
  let safeContent = text;
  let strategy = 'copy-with-review-note';
  let supported = true;
  let notes = [];
  if (language === 'python') {
    strategy = 'runtime-monkeypatch-hook';
    safeContent = pythonHeader() + '\n' + text;
    notes.push('Python runtime hook blocks local delete/edit/rename/chmod ops, destructive shell commands and destructive HTTP requests (DELETE / destructive payloads).');
  } else if (language === 'javascript') {
    strategy = 'runtime-monkeypatch-hook';
    safeContent = javascriptHeader() + '\n' + text;
    notes.push('Node runtime hook blocks destructive fs/child_process calls and destructive HTTP requests.');
  } else if (language === 'php') {
    strategy = 'call-rewrite-hook';
    safeContent = transformPhp(text);
    notes.push('PHP destructive calls (unlink/rmdir/rename/chmod/file_put_contents) and shell execution are routed through safe-harbor blockers.');
  } else if (language === 'shell') {
    strategy = 'line-rewrite';
    safeContent = transformShell(text);
    notes.push('Shell lines containing destructive commands or output redirection are replaced with safe echo placeholders.');
  } else {
    supported = false;
    strategy = 'manual-review-required';
    notes.push('Unsupported language for automatic safe-harbor rewrite; reviewer must inspect and confirm no destructive operations before testing.');
  }
  if (hits.length) notes.push(`Static scan flagged: ${hits.map((h) => h.label).join(', ')}.`);
  return {
    language, strategy, supported, blockedPatterns: hits, notes,
    safeContent, safePath: safeCopyPath(filePath),
  };
}
