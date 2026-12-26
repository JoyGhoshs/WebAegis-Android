#!/bin/bash
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export TMPDIR=/tmp
export LANG=C.UTF-8
export NODE_ENV=production
export CHROME_PATH=/usr/bin/chromium
export HOST=127.0.0.1
export PORT="${PORT:-7788}"
export KALI_BIND=127.0.0.1
export KALI_PORT="${KALI_PORT:-9099}"
export KALI_TOOL_URL="http://127.0.0.1:$KALI_PORT"
export MAX_CONCURRENT_SCANS=1
export PYTHONUNBUFFERED=1
export PYTHONDONTWRITEBYTECODE=1

mkdir -p /workspace /tmp/.cache /opt/webaegis/harness/data

python3 /opt/webaegis/tools_server.py &
tools_pid=$!
cd /opt/webaegis/harness
node src/server.js &
server_pid=$!

trap 'kill $tools_pid $server_pid 2>/dev/null' EXIT INT TERM
wait $server_pid
