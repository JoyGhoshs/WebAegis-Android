#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CONTEXT="$(cd "$HERE/.." && pwd)"
OUT="$HERE/../out"
IMAGE=webaegis-android-rootfs:arm64

mkdir -p "$OUT"
docker buildx build --platform linux/arm64 --load -t "$IMAGE" -f "$HERE/Dockerfile" "$CONTEXT"

id="$(docker create --platform linux/arm64 "$IMAGE" /bin/true)"
trap 'docker rm -f "$id" >/dev/null' EXIT
docker export "$id" | python3 "$HERE/flatten.py" "$OUT/rootfs.tar.gz"
sha256sum "$OUT/rootfs.tar.gz" | tee "$OUT/rootfs.tar.gz.sha256"
