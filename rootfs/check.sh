#!/bin/bash
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export CHROME_PATH=/usr/bin/chromium
export HOST=127.0.0.1
export PORT=7788

node /opt/webaegis/smoke.mjs
smoke=$?

mode_file=/opt/webaegis/harness/data/android-device.json
saved_mode=$(cat "$mode_file" 2>/dev/null)
for mode in desktop mobile; do
  echo "{\"device\":\"$mode\"}" >"$mode_file"
  WEBAEGIS_DEVICE_TEST=1 node /opt/webaegis/android/device-test.mjs
done
if [ -n "$saved_mode" ]; then echo "$saved_mode" >"$mode_file"; else rm -f "$mode_file"; fi

node /opt/webaegis/harness/src/server.js >/tmp/check-server.log 2>&1 &
server=$!
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1 && break
  sleep 1
done

python3 /opt/webaegis/toolcheck.py
tools=$?

kill $server 2>/dev/null
echo "check finished smoke=$smoke tools=$tools"
exit $((smoke | tools))
