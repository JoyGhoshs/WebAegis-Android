import shutil
import subprocess
import sys

CHECKS = {
    "whatweb": ["--version"],
    "nmap": ["-sT", "-Pn", "-n", "-p", "7788", "127.0.0.1"],
    "dig": ["-v"],
    "nuclei": ["-version"],
    "katana": ["-version"],
    "waybackurls": ["-h"],
    "vulnx": ["--help"],
    "ffuf": ["-V"],
    "nikto": ["-Version"],
    "dalfox": ["version"],
    "sqlmap": ["--version"],
    "whois": ["--version"],
    "subfinder": ["-version"],
    "amass": ["-version"],
    "dnsx": ["-version"],
    "pd-httpx": ["-u", "http://127.0.0.1:7788/api/health", "-silent", "-status-code"],
    "naabu": ["-host", "127.0.0.1", "-s", "c", "-p", "7788", "-silent"],
    "dnsrecon": ["-h"],
    "dnsenum": ["--help"],
    "fierce": ["--help"],
    "gobuster": ["--help"],
    "feroxbuster": ["--version"],
    "dirsearch": ["--version"],
    "wfuzz": ["--version"],
    "arjun": ["-h"],
    "wpscan": ["--version"],
    "wafw00f": ["--version"],
    "commix": ["--version"],
    "sslscan": ["--version"],
    "testssl": ["--version"],
    "joomscan": ["--version"],
    "cve2poc": ["--help"],
    "interactsh-client": ["-version"],
}

CRASH = (
    "panic:",
    "segmentation fault",
    "traceback (most recent call last)",
    "netlinkrib",
    "permission denied",
    "operation not permitted",
    "illegal instruction",
)


def check(name, args, presence):
    if not shutil.which(name):
        return "missing", ""
    if presence:
        return "ok", ""
    try:
        result = subprocess.run([name, *args], capture_output=True, text=True, errors="replace", timeout=90, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    output = (result.stdout + result.stderr).strip()
    lowered = output.lower()
    if result.returncode < 0 or any(marker in lowered for marker in CRASH):
        return "broken", output[-300:]
    return "ok", output.splitlines()[-1][:110] if output else ""


def main():
    presence = "--presence" in sys.argv
    failed = []
    for name, args in CHECKS.items():
        state, detail = check(name, args, presence)
        if state != "ok":
            failed.append(name)
        print(f"{state:8} {name} {detail}".rstrip(), flush=True)
    print(f"{len(CHECKS) - len(failed)}/{len(CHECKS)} passed; failed: {', '.join(failed) or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
