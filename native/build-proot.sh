#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/../scripts/env.sh"

PROOT_REPO=https://github.com/termux/proot.git
PROOT_COMMIT=a3350dc7284a216d5b6864e22a45f343775f4f22
TALLOC_VERSION=2.4.2
TALLOC_SHA256=85ecf9e465e20f98f9950a52e9a411e14320bc555fa257d87697b7e7a9b1d8a6
API=28

SRC="$WA_TOOLS/src"
WORK="$WA_TOOLS/build/proot"
OUT="$HERE/../app/src/main/jniLibs/arm64-v8a"
TC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$TC/aarch64-linux-android$API-clang"

mkdir -p "$SRC" "$OUT"
rm -rf "$WORK"
mkdir -p "$WORK"

[ -d "$SRC/proot" ] || git clone -q "$PROOT_REPO" "$SRC/proot"
git -C "$SRC/proot" checkout -q "$PROOT_COMMIT"

cd "$SRC"
[ -f "talloc-$TALLOC_VERSION.tar.gz" ] || curl -fsSLO "https://www.samba.org/ftp/talloc/talloc-$TALLOC_VERSION.tar.gz"
echo "$TALLOC_SHA256  talloc-$TALLOC_VERSION.tar.gz" | sha256sum -c -

tar -xzf "talloc-$TALLOC_VERSION.tar.gz" -C "$WORK"
TALLOC="$WORK/talloc-$TALLOC_VERSION"
mkdir -p "$WORK/include" "$WORK/lib"
cp "$TALLOC/talloc.h" "$WORK/include/"
"$CC" -O2 -fPIC -I"$HERE/talloc" -I"$TALLOC" -c "$TALLOC/talloc.c" -o "$WORK/lib/talloc.o"
"$TC/llvm-ar" rcs "$WORK/lib/libtalloc.a" "$WORK/lib/talloc.o"

cp -r "$SRC/proot/src" "$WORK/proot-src"
make -C "$WORK/proot-src" -j"$(nproc)" proot loader/loader \
  CC="$CC" \
  STRIP="$TC/llvm-strip" \
  OBJCOPY="$TC/llvm-objcopy" \
  OBJDUMP="$TC/llvm-objdump" \
  HAS_LOADER_32BIT= \
  PROOT_UNBUNDLE_LOADER=/nonexistent \
  CPPFLAGS="-D_FILE_OFFSET_BITS=64 -D_GNU_SOURCE -I. -I$WORK/proot-src -I$WORK/include" \
  LDFLAGS="-L$WORK/lib -ltalloc -Wl,-z,noexecstack -Wl,-z,max-page-size=16384"

"$TC/llvm-strip" "$WORK/proot-src/proot" -o "$OUT/libproot.so"
cp "$WORK/proot-src/loader/loader" "$OUT/libproot_loader.so"

file "$OUT"/*.so
"$TC/llvm-readelf" -d "$OUT/libproot.so" | grep NEEDED
