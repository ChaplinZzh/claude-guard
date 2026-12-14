#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base="${1:-.local/baseline}"
/usr/bin/python3 -IB - "$base" <<'PY'
import re,sys,pathlib
b=pathlib.Path(sys.argv[1]).read_text().split()
if len(b)!=2 or not all(re.fullmatch('[0-9a-f]{64}',x) for x in b):
    sys.exit('Invalid baseline')
PY
a="Claude Guard.app"
if [[ -e "$a" || -L "$a" ]]; then echo "Move the existing build first" >&2; exit 1; fi
stage=$(mktemp -d ./.stage.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
out="$stage/$a"
mkdir -p "$out/Contents/"{MacOS,Resources}
cp Info.plist "$out/Contents/"
cp relay.py Guard.icns "$out/Contents/Resources/"
cp "$base" "$out/Contents/Resources/baseline"
swiftc -module-cache-path "$stage/cache" main.swift -o "$out/Contents/MacOS/ClaudeGuard"
codesign --force --sign - "$out"
codesign --verify --deep --strict "$out"
mv "$out" "$a"
