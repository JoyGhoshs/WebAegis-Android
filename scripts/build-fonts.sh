#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MAIN="$HERE/../app/src/main"
OUT="$MAIN/assets/ui/fonts.css"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fetch() {
  local package="$1" name="${1##*/}"
  mkdir -p "$WORK/$name"
  local url
  url="$(curl -fsSL "https://registry.npmjs.org/$package/latest" | grep -o '"tarball":"[^"]*"' | cut -d'"' -f4)"
  curl -fsSL "$url" | tar -xz -C "$WORK/$name" --strip-components=1
}

face() {
  local family="$1" file="$2" weights="$3" extra="${4:-}"
  printf '@font-face{font-family:"%s";font-style:normal;font-weight:%s;%sfont-display:block;src:url(data:font/woff2;base64,%s) format("woff2")}\n' \
    "$family" "$weights" "$extra" "$(base64 -w0 "$file")"
}

fetch @fontsource-variable/ibm-plex-sans
fetch @fontsource/ibm-plex-mono
{
  face "IBM Plex Sans" "$WORK/ibm-plex-sans/files/ibm-plex-sans-latin-standard-normal.woff2" "100 700" "font-stretch:85% 100%;"
  for weight in 400 500 600; do
    face "IBM Plex Mono" "$WORK/ibm-plex-mono/files/ibm-plex-mono-latin-$weight-normal.woff2" "$weight"
  done
} > "$WORK/fonts.css"
mv "$WORK/fonts.css" "$OUT"

mkdir -p "$MAIN/res/font" "$MAIN/assets/licenses"
CDN="https://cdn.jsdelivr.net"
curl -fsSL "$CDN/fontsource/fonts/ibm-plex-sans@5/latin-400-normal.ttf" -o "$MAIN/res/font/plex_regular.ttf"
curl -fsSL "$CDN/fontsource/fonts/ibm-plex-sans@5/latin-600-normal.ttf" -o "$MAIN/res/font/plex_semibold.ttf"
curl -fsSL "$CDN/npm/@ibm/plex-sans@1.1.0/LICENSE.txt" -o "$MAIN/assets/licenses/ibm-plex.txt"
ls -l "$OUT" "$MAIN/res/font" "$MAIN/assets/licenses"
