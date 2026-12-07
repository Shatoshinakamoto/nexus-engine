#!/usr/bin/env bash
# Six-repository documenter run: check, summary, roadmap parity with the Python census, memory verify.
set -euo pipefail
B="$1"; shift
fail=0; pass=0
for r in nexus-engine P2P-AI P2P-AI-IDE P2P-AI-Private TandemForge arena-nexus-engine; do
  root="/home/user/$r"
  echo "== $r ($(git -C "$root" rev-parse --short HEAD))"
  "$B" docs check --root="$root" | tail -1 || true
  "$B" docs summary --root="$root" --days=7 --json > /dev/null && echo "summary: ok" && pass=$((pass+1))
  if "$B" docs memory-verify "$root/docs/project-memory" > /dev/null; then echo "memory-verify: ok"; pass=$((pass+1)); else echo "memory-verify: FAIL"; fail=$((fail+1)); fi
  if [ -f "$root/scripts/universal_roadmap_inventory.py" ]; then
    tmp="$(mktemp -d)"
    git -C "$root" archive HEAD | tar -x -C "$tmp"
    (cd "$tmp" && python3 -I scripts/universal_roadmap_inventory.py > /dev/null)
    if diff <("$B" docs roadmap --totals --root="$root") <(sed -n '/^ENTRIES_TOTAL/,/^TABLE_STATUS_ROWS/p' "$tmp/docs/roadmap/UNIVERSAL-ROADMAP-TOTALS.txt"); then
      echo "roadmap parity: ok"; pass=$((pass+1)); else echo "roadmap parity: FAIL"; fail=$((fail+1)); fi
    rm -rf "$tmp"
  fi
done
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
