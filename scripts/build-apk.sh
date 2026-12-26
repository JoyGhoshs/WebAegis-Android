#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/env.sh"
cd "$HERE/.."
[ -f app/src/main/jniLibs/arm64-v8a/libproot.so ] || bash native/build-proot.sh
[ -f out/rootfs.tar.gz ] || bash rootfs/build-rootfs.sh
[ -f app/src/main/assets/ui/fonts.css ] || bash scripts/build-fonts.sh
gradle --no-daemon :app:assembleDebug "$@"
mkdir -p out
cp app/build/outputs/apk/debug/app-debug.apk out/webaegis-debug.apk
ls -l out/webaegis-debug.apk
