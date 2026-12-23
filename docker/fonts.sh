#!/bin/sh
# Assembles the web fonts the viewer serves itself: one stylesheet plus only the woff2 files it
# refers to. Runs in the "fonts" build stage of app.Dockerfile, after npm install.
set -eu

out=/out
css=$out/fonts.css
mkdir -p "$out"
: > "$css"

# add <package> <stylesheet>...   appends those @font-face rules, pointing them at /fonts/<package>/
add() {
  pkg=$1
  shift
  mkdir -p "$out/$pkg"
  for sheet in "$@"; do
    sed "s#url(./files/#url(/fonts/$pkg/#g" "node_modules/@fontsource/$pkg/$sheet.css" >> "$css"
  done
}

add chakra-petch   latin-400 latin-600 latin-700
add jetbrains-mono latin-400 latin-700

# woff2 only: every browser that can run the viewer reads it
sed -i "s#, url([^)]*\.woff) format('woff')##g" "$css"

grep -o '/fonts/[a-z-]*/[^)]*\.woff2' "$css" | sort -u | while read -r url; do
  pkg=$(echo "$url" | cut -d/ -f3)
  cp "node_modules/@fontsource/$pkg/files/$(basename "$url")" "$out/$pkg/"
done

echo "fonts: $(find "$out" -name '*.woff2' | wc -l) files, $(du -sh "$out" | cut -f1)"
