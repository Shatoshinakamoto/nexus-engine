#!/usr/bin/env bash
# DRV-10 CLI smoke: baseline, fresh, silent change detected (exit 1), rewrite = modified (exit 0).
# Works in a new temporary folder that is left for the OS temp cleaner (this script deletes nothing).
set -euo pipefail
bin="$1"
d="$(mktemp -d "${TMPDIR:-/tmp}/drv10-smoke.XXXXXX")"
head -c 300000 /dev/urandom > "$d/m.bin"
"$bin" integrity-check --ledger "$d/l.json" "$d/m.bin" | grep -q '"verdict":"baseline"'
"$bin" integrity-check --ledger "$d/l.json" "$d/m.bin" | grep -q '"verdict":"fresh"'
python3 -I -c "import os,sys;p=sys.argv[1];st=os.stat(p);b=bytearray(open(p,'rb').read());b[5]^=1;open(p,'wb').write(b);os.utime(p,ns=(st.st_atime_ns,st.st_mtime_ns))" "$d/m.bin"
if "$bin" integrity-check --max-age-days 0 --ledger "$d/l.json" "$d/m.bin" > "$d/out" 2>/dev/null; then echo "silent change NOT detected"; exit 1; fi
grep -q '"verdict":"changed"' "$d/out"
head -c 10 /dev/urandom > "$d/m.bin"
"$bin" integrity-check --max-age-days 0 --ledger "$d/l.json" "$d/m.bin" | grep -q '"verdict":"modified"'
echo DRV10-CLI-SMOKE-OK
