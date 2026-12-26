#!/usr/bin/env python3
"""WebAegis Kali toolbox — argv-only execution server (no shell).

Security rails:
  * token-protected (X-WebAegis-Token, constant-time compare)
  * binary allowlist (the same tools defined in harness/src/tool-catalog.js)
  * argv lists only (subprocess without shell), validated length/characters
  * hard timeout, output cap, no working-dir persistence (/workspace is tmpfs)
  * runs as an unprivileged user inside the Kali container; port is internal only
"""
import hashlib
import hmac
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED = [
    "whatweb", "nmap", "nuclei", "ffuf", "dalfox", "sqlmap", "nikto", "dig", "katana",
    "whois", "subfinder", "amass", "dnsx", "httpx-toolkit", "httpx", "naabu", "dnsrecon",
    "dnsenum", "fierce", "gobuster", "feroxbuster", "dirsearch", "wfuzz", "arjun", "wpscan",
    "wafw00f", "commix", "sslscan", "testssl", "testssl.sh", "joomscan", "cve2poc",
    "waybackurls", "vulnx", "pd-httpx",
]
TOKEN = os.environ.get("KALI_TOKEN", "")
ALLOW_NO_AUTH = os.environ.get("KALI_ALLOW_NO_AUTH", "") == "1"
MAX_BODY = 2621440
MAX_OUTPUT = 200000
MAX_ARGS = 30
MAX_FILE_BYTES = 1050000
MAX_FETCH_BYTES = 4194304
READ_MAX_BYTES = 200000
WORKSPACE = "/workspace"
ALLOW_PRIVATE_FETCH = os.environ.get("KALI_ALLOW_PRIVATE_FETCH", "") == "1"


def _relpath(path):
    if path == WORKSPACE:
        return "."
    return os.path.relpath(path, WORKSPACE)


def safe_workspace_path(raw, allow_root=False):
    s = str(raw if raw is not None else ".").strip().replace("\\", "/")
    if not s:
        s = "."
    if "\x00" in s or "\n" in s or "\r" in s:
        raise ValueError("invalid path")
    if s.startswith("/workspace"):
        rel = s[len("/workspace"):].lstrip("/")
    elif s.startswith("/"):
        raise ValueError("path must be inside /workspace")
    else:
        rel = s
    norm = os.path.normpath(os.path.join(WORKSPACE, rel))
    real = os.path.realpath(norm)
    if real != WORKSPACE and not real.startswith(WORKSPACE + os.sep):
        raise ValueError("path escapes /workspace")
    if real == WORKSPACE and not allow_root:
        raise ValueError("operation not allowed on workspace root")
    return real


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_public_url(url):
    try:
        parsed = urllib.parse.urlparse(str(url))
    except Exception:
        raise ValueError("invalid url")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("only http/https URLs are allowed")
    if ALLOW_PRIVATE_FETCH:
        return parsed
    host = parsed.hostname.lower()
    if host in ("localhost", "localhost.localdomain"):
        raise ValueError("private/loopback hosts are blocked")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except Exception:
        raise ValueError("host resolution failed")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ValueError("private/loopback hosts are blocked")
    return parsed


def auth_ok(headers):
    if ALLOW_NO_AUTH and not TOKEN:
        return True
    sent = headers.get("X-WebAegis-Token", "")
    return bool(TOKEN) and hmac.compare_digest(str(sent), TOKEN)


def wordlist_inventory():
    roots = [("/opt/wordlists", "webaegis"), ("/usr/share/seclists", "seclists")]
    lists = []
    for root, label in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in (".cache", ".git", "__pycache__"))
            for name in sorted(filenames):
                if not name.lower().endswith((".txt", ".lst", ".dict")) or name.upper() == "MANIFEST.TXT":
                    continue
                full = os.path.join(dirpath, name)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if st.st_size > 80 * 1024 * 1024:
                    continue
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                lines = None
                if st.st_size <= 8 * 1024 * 1024:
                    try:
                        with open(full, "rb") as fh:
                            lines = sum(1 for _ in fh)
                    except OSError:
                        lines = None
                sample = []
                try:
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        for _ in range(8):
                            line = fh.readline().strip()
                            if line and not line.startswith("#"):
                                sample.append(line[:120])
                            if len(sample) >= 5:
                                break
                except OSError:
                    pass
                lists.append({
                    "name": name, "relpath": rel, "path": full, "root": label,
                    "size": st.st_size, "lines": lines, "sample": sample,
                })
                if len(lists) >= 250:
                    break
            if len(lists) >= 250:
                break
    return {"ok": True, "wordlists": lists, "roots": [r for r, _ in roots if os.path.isdir(r)]}


class Handler(BaseHTTPRequestHandler):
    server_version = "WebAegisTools/1.0"

    def _send(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # Do not log tokens; minimal access log.
        print("[tools] " + (fmt % args), flush=True)

    def do_GET(self):
        route = self.path.split("?", 1)[0]
        if route not in ("/health", "/wordlists"):
            return self._send(404, {"error": "not_found"})
        if not auth_ok(self.headers):
            return self._send(401, {"error": "unauthorized"})
        if route == "/wordlists":
            return self._send(200, wordlist_inventory())
        available = [b for b in ALLOWED if shutil.which(b)]
        return self._send(200, {"ok": True, "available": available, "allowed": ALLOWED, "time": int(time.time())})

    def do_POST(self):
        if self.path not in ("/run", "/exec") and not self.path.startswith("/fs/"):
            return self._send(404, {"error": "not_found"})
        if not auth_ok(self.headers):
            return self._send(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._send(400, {"error": "bad_length"})
        if length <= 0 or length > MAX_BODY:
            return self._send(413, {"error": "body_too_large"})
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return self._send(400, {"error": "bad_json"})
        if self.path == "/exec":
            return self.handle_exec(payload)
        if self.path.startswith("/fs/"):
            return self.handle_fs(self.path[4:], payload)
        binary = str(payload.get("binary", ""))
        if binary not in ALLOWED:
            return self._send(400, {"error": "binary_not_allowed"})
        args = payload.get("args")
        if not isinstance(args, list) or not (0 <= len(args) <= MAX_ARGS):
            return self._send(400, {"error": "bad_args"})
        clean = []
        for a in args:
            if not isinstance(a, str) or len(a) > 500 or "\x00" in a or "\n" in a or "\r" in a:
                return self._send(400, {"error": "bad_arg"})
            clean.append(a)
        exe = shutil.which(binary)
        if not exe:
            return self._send(400, {"error": "binary_not_installed", "binary": binary})
        try:
            timeout_ms = int(payload.get("timeoutMs", 60000))
        except Exception:
            timeout_ms = 60000
        timeout_s = max(1.0, min(timeout_ms / 1000.0, 170.0))
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "XDG_CACHE_HOME": "/tmp/.cache",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TERM": "dumb",
            "NO_COLOR": "1",
        }
        t0 = time.time()
        try:
            proc = subprocess.run(
                [exe] + clean, cwd="/workspace", env=env, capture_output=True, text=True,
                timeout=timeout_s, shell=False,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            timed_out = False
            code = proc.returncode
        except subprocess.TimeoutExpired as e:
            out = ((e.stdout or "") if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace"))
            out += ((e.stderr or "") if isinstance(e.stderr, str) else (e.stderr or b"").decode("utf-8", "replace"))
            out += f"\n[tools] timed out after {timeout_s:.0f}s"
            timed_out = True
            code = -1
        except Exception as e:  # pragma: no cover
            return self._send(500, {"error": "exec_error", "detail": str(e)[:200]})
        duration = int((time.time() - t0) * 1000)
        out = out[:MAX_OUTPUT]
        return self._send(200, {
            "ok": code == 0 and not timed_out, "exitCode": code, "timedOut": timed_out,
            "output": out, "durationMs": duration, "binary": binary,
        })

    def handle_fs(self, op, payload):
        try:
            if op == "list":
                path = safe_workspace_path(payload.get("path", "."), allow_root=True)
                if not os.path.exists(path):
                    return self._send(404, {"error": "not_found"})
                entries = []
                if os.path.isfile(path):
                    st = os.stat(path)
                    entries.append({"name": os.path.basename(path), "path": _relpath(path), "type": "file", "size": st.st_size, "mtime": int(st.st_mtime)})
                else:
                    for name in sorted(os.listdir(path), key=lambda n: (not os.path.isdir(os.path.join(path, n)), n.lower()))[:600]:
                        full = os.path.join(path, name)
                        try:
                            st = os.stat(full)
                            entries.append({"name": name, "path": _relpath(full), "type": "dir" if os.path.isdir(full) else "file", "size": 0 if os.path.isdir(full) else st.st_size, "mtime": int(st.st_mtime)})
                        except OSError:
                            continue
                return self._send(200, {"ok": True, "path": _relpath(path), "entries": entries})
            if op == "read":
                path = safe_workspace_path(payload.get("path"))
                if not os.path.exists(path):
                    return self._send(404, {"error": "not_found"})
                if os.path.isdir(path):
                    return self._send(400, {"error": "path_is_directory"})
                size = os.path.getsize(path)
                try:
                    offset = max(0, int(payload.get("offset", 0)))
                    limit = min(max(1, int(payload.get("limit", READ_MAX_BYTES))), READ_MAX_BYTES)
                except Exception:
                    return self._send(400, {"error": "bad_range"})
                with open(path, "rb") as f:
                    f.seek(offset)
                    data = f.read(limit)
                is_binary = b"\x00" in data[:4096]
                text = "" if is_binary else data.decode("utf-8", "replace")
                return self._send(200, {
                    "ok": True, "path": _relpath(path), "size": size, "offset": offset, "readBytes": len(data),
                    "truncated": offset + len(data) < size, "binary": is_binary, "sha256": sha256_file(path),
                    "lines": 0 if is_binary else text.count("\n") + (1 if text and not text.endswith("\n") else 0),
                    "content": text,
                })
            if op == "write":
                path = safe_workspace_path(payload.get("path"))
                content = payload.get("content")
                if not isinstance(content, str):
                    return self._send(400, {"error": "content_must_be_string"})
                data = content.encode("utf-8")
                if len(data) > MAX_FILE_BYTES:
                    return self._send(413, {"error": "content_too_large"})
                append = bool(payload.get("append", False))
                parent = os.path.dirname(path)
                if parent and not os.path.isdir(parent):
                    if payload.get("create_parents", True) is False:
                        return self._send(404, {"error": "parent_not_found"})
                    os.makedirs(parent, exist_ok=True)
                if os.path.isdir(path):
                    return self._send(400, {"error": "path_is_directory"})
                with open(path, "ab" if append else "wb") as f:
                    f.write(data)
                return self._send(200, {"ok": True, "path": _relpath(path), "bytes": len(data), "appended": append, "size": os.path.getsize(path), "sha256": sha256_file(path)})
            if op == "patch":
                path = safe_workspace_path(payload.get("path"))
                if not os.path.exists(path) or os.path.isdir(path):
                    return self._send(404, {"error": "file_not_found"})
                find = payload.get("find")
                replace = payload.get("replace")
                if not isinstance(find, str) or not find:
                    return self._send(400, {"error": "find_required"})
                if not isinstance(replace, str):
                    return self._send(400, {"error": "replace_required"})
                replace_all = payload.get("all", True) is not False
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
                count = text.count(find)
                if count == 0:
                    return self._send(400, {"error": "find_not_found"})
                updated = text.replace(find, replace) if replace_all else text.replace(find, replace, 1)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(updated)
                return self._send(200, {"ok": True, "path": _relpath(path), "replacements": count if replace_all else 1, "size": os.path.getsize(path), "sha256": sha256_file(path)})
            if op == "delete":
                path = safe_workspace_path(payload.get("path"))
                if not os.path.exists(path):
                    return self._send(404, {"error": "not_found"})
                if os.path.isdir(path):
                    if payload.get("recursive") is not True:
                        try:
                            os.rmdir(path)
                        except OSError:
                            return self._send(400, {"error": "directory_not_empty_set_recursive"})
                    else:
                        shutil.rmtree(path)
                else:
                    os.remove(path)
                return self._send(200, {"ok": True, "path": _relpath(path), "deleted": True})
            if op == "mkdir":
                path = safe_workspace_path(payload.get("path"))
                os.makedirs(path, exist_ok=True)
                return self._send(200, {"ok": True, "path": _relpath(path)})
            if op in ("move", "copy"):
                src = safe_workspace_path(payload.get("from"))
                dst = safe_workspace_path(payload.get("to"))
                if not os.path.exists(src):
                    return self._send(404, {"error": "source_not_found"})
                os.makedirs(os.path.dirname(dst) or WORKSPACE, exist_ok=True)
                if op == "move":
                    shutil.move(src, dst)
                elif os.path.isdir(src):
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)
                return self._send(200, {"ok": True, "from": _relpath(src), "to": _relpath(dst), "op": op})
            if op == "fetch":
                url = str(payload.get("url", "")).strip()
                check_public_url(url)
                dst = safe_workspace_path(payload.get("path"))
                try:
                    max_bytes = min(max(1024, int(payload.get("max_bytes", MAX_FETCH_BYTES))), MAX_FETCH_BYTES)
                except Exception:
                    max_bytes = MAX_FETCH_BYTES
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"})
                try:
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        final = resp.geturl()
                        check_public_url(final)
                        data = resp.read(max_bytes + 1)
                        if len(data) > max_bytes:
                            return self._send(413, {"error": "download_too_large", "max_bytes": max_bytes})
                        ctype = resp.headers.get("Content-Type", "")
                except urllib.error.HTTPError as e:
                    return self._send(400, {"error": f"fetch_http_{e.code}"})
                except Exception as e:
                    return self._send(400, {"error": f"fetch_failed: {str(e)[:180]}"})
                os.makedirs(os.path.dirname(dst) or WORKSPACE, exist_ok=True)
                with open(dst, "wb") as f:
                    f.write(data)
                return self._send(200, {"ok": True, "path": _relpath(dst), "url": url, "final_url": final, "bytes": len(data), "content_type": ctype, "sha256": sha256_file(dst)})
            if op == "git_clone":
                url = str(payload.get("url", "")).strip()
                check_public_url(url)
                dst = safe_workspace_path(payload.get("dest") or payload.get("path") or "pocs/repo")
                if os.path.exists(dst) and (not os.path.isdir(dst) or os.listdir(dst)):
                    return self._send(400, {"error": "destination_exists"})
                os.makedirs(os.path.dirname(dst) or WORKSPACE, exist_ok=True)
                exe = shutil.which("git")
                if not exe:
                    return self._send(400, {"error": "git_not_installed"})
                env = {"PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"), "HOME": "/tmp", "TMPDIR": "/tmp", "GIT_TERMINAL_PROMPT": "0", "LANG": "C.UTF-8"}
                try:
                    proc = subprocess.run([exe, "clone", "--depth", "1", url, dst], cwd=WORKSPACE, env=env, capture_output=True, text=True, timeout=90, shell=False)
                except subprocess.TimeoutExpired:
                    return self._send(200, {"ok": False, "error": "git_clone_timeout", "output": "timeout"})
                out = ((proc.stdout or "") + (proc.stderr or ""))[:20000]
                return self._send(200, {"ok": proc.returncode == 0, "exitCode": proc.returncode, "path": _relpath(dst), "url": url, "output": out})
            return self._send(404, {"error": "unknown_fs_op"})
        except FileNotFoundError:
            return self._send(404, {"error": "not_found"})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(500, {"error": f"fs_error: {str(e)[:200]}"})

    def handle_exec(self, payload):
        try:
            path = safe_workspace_path(payload.get("path"))
            if not os.path.isfile(path):
                return self._send(404, {"error": "script_not_found"})
            args = payload.get("args")
            if args is None:
                args = []
            if not isinstance(args, list) or len(args) > 20:
                return self._send(400, {"error": "bad_args"})
            clean = []
            for a in args:
                if not isinstance(a, str) or len(a) > 500 or "\x00" in a or "\n" in a or "\r" in a:
                    return self._send(400, {"error": "bad_arg"})
                clean.append(a)
            ext = os.path.splitext(path)[1].lower()
            inferred = {".py": "python3", ".sh": "bash", ".bash": "bash", ".js": "node", ".mjs": "node", ".php": "php", ".rb": "ruby", ".pl": "perl"}.get(ext, "")
            runner = str(payload.get("runner") or inferred).lower()
            runners = {"python3": ["python3"], "bash": ["bash"], "sh": ["sh"], "node": ["node", "nodejs"], "php": ["php"], "ruby": ["ruby"], "perl": ["perl"]}
            if runner not in runners:
                return self._send(400, {"error": "unsupported_runner"})
            exe = None
            for cand in runners[runner]:
                exe = shutil.which(cand)
                if exe:
                    break
            if not exe:
                return self._send(400, {"error": "runner_not_installed", "runner": runner})
            try:
                timeout_ms = int(payload.get("timeoutMs", 60000))
            except Exception:
                timeout_ms = 60000
            timeout_s = max(1.0, min(timeout_ms / 1000.0, 120.0))
            env = {
                "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
                "HOME": "/tmp", "TMPDIR": "/tmp", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "NO_COLOR": "1",
            }
            t0 = time.time()
            try:
                proc = subprocess.run([exe, path] + clean, cwd=WORKSPACE, env=env, capture_output=True, text=True, timeout=timeout_s, shell=False)
                out = (proc.stdout or "") + (proc.stderr or "")
                timed_out = False
                code = proc.returncode
            except subprocess.TimeoutExpired as e:
                out = ((e.stdout or "") if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace"))
                out += ((e.stderr or "") if isinstance(e.stderr, str) else (e.stderr or b"").decode("utf-8", "replace"))
                out += f"\n[exec] timed out after {timeout_s:.0f}s"
                timed_out = True
                code = -1
            return self._send(200, {
                "ok": code == 0 and not timed_out, "exitCode": code, "timedOut": timed_out,
                "output": out[:MAX_OUTPUT], "durationMs": int((time.time() - t0) * 1000),
                "runner": runner, "path": _relpath(path),
            })
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            return self._send(500, {"error": f"exec_error: {str(e)[:200]}"})


if __name__ == "__main__":
    if not TOKEN and not ALLOW_NO_AUTH:
        raise SystemExit("KALI_TOKEN must be set (or set KALI_ALLOW_NO_AUTH=1 for local development only)")
    host = os.environ.get("KALI_BIND", "0.0.0.0")
    port = int(os.environ.get("KALI_PORT", "9099"))
    print(f"[tools] WebAegis Kali toolbox listening on {host}:{port}", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
