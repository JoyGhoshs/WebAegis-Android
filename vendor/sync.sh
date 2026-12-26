#!/usr/bin/env bash
set -euo pipefail

# Refreshes the vendored harness and docker-kali sources from the upstream
# working tree. Run this only inside the full monorepo, where ../../harness and
# ../../docker exist. In the standalone published android/ repository the vendored
# copies under this directory are the source of truth and this script is not used.

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"

[ -d "$SRC/harness" ] || { echo "upstream harness not found at $SRC/harness" >&2; exit 1; }

rsync -a --delete \
  --exclude node_modules --exclude data --exclude .env --exclude .git \
  --exclude '__pycache__' --exclude '*Zone.Identifier' \
  "$SRC/harness/" "$HERE/harness/"

mkdir -p "$HERE/docker-kali"
rsync -a --delete --exclude '__pycache__' --exclude '*Zone.Identifier' \
  "$SRC/docker/kali/CVE2PoC/" "$HERE/docker-kali/CVE2PoC/"
rsync -a --exclude '*Zone.Identifier' \
  "$SRC/docker/kali/tools_server.py" "$HERE/docker-kali/tools_server.py"
rsync -a --delete --exclude '__pycache__' --exclude '*Zone.Identifier' \
  "$SRC/docker/kali/wordlists/" "$HERE/docker-kali/wordlists/"

echo "vendored harness + docker-kali refreshed into $HERE"
