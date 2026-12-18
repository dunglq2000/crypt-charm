#!/usr/bin/env bash
# TikZ sources docs/hinh/*.tex -> docs/hinh/*.svg (text converted to paths, so
# the SVG needs no font). Needs LuaLaTeX (TeX Live: tikz, fontspec, unicode-math,
# Fira fonts) and dvisvgm. The SVGs are committed: building the docs does not
# need LaTeX.   Usage: scripts/build_diagrams.sh [name ...]   (make diagrams)
set -euo pipefail
cd "$(dirname "$0")/../docs/hinh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
names=("$@")
[ ${#names[@]} -gt 0 ] || names=($(ls *.tex | sed 's/\.tex$//'))
for n in "${names[@]}"; do
  if ! lualatex -interaction=nonstopmode -halt-on-error -output-directory="$tmp" "$n.tex" > /dev/null; then
    grep -A5 '^!' "$tmp/$n.log" | head -20
    exit 1
  fi
  if grep -q "Missing character" "$tmp/$n.log"; then
    grep "Missing character" "$tmp/$n.log" | sort -u
    exit 1
  fi
  dvisvgm --pdf --no-fonts --exact-bbox --optimize --verbosity=1 -o "$n.svg" "$tmp/$n.pdf"
  echo "docs/hinh/$n.svg"
done
