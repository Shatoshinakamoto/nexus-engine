#!/usr/bin/env bash
# Windows CRLF reproduction on Linux: core.autocrlf=true converts LF->CRLF on checkout. Checks verify before and
# after the .gitattributes fix, and the re-checkout recipe on a checkout made before the fix.
set -uo pipefail
R=/home/user/nexus-engine; NEW=$(git -C "$R" rev-parse HEAD); OLD=$(git -C "$R" rev-parse HEAD~1)
for c in "$OLD" "$NEW"; do
  d=$(mktemp -d /var/tmp/crlfco.XXXX); git -c core.autocrlf=true clone -q --no-checkout "$R" "$d"
  git -C "$d" -c core.autocrlf=true checkout -q "$c"
  echo "== fresh checkout ${c:0:8}: CRLF files fast-anything $(grep -rlI $'\r' "$d/third_party/fast-anything" | wc -l), agency-agents $(grep -rlI $'\r' "$d/third_party/agency-agents" | wc -l)"
  (cd "$d" && python3 -I scripts/vendor/fast_anything_sync.py verify 2>&1 | tail -1; python3 -I scripts/vendor/agency_agents_sync.py verify 2>&1 | tail -1)
  rm -rf "$d"
done
d=$(mktemp -d /var/tmp/crlfco.XXXX); git -c core.autocrlf=true clone -q --no-checkout "$R" "$d"; cd "$d"; git config core.autocrlf true
git checkout -q "$OLD"; git checkout -q "$NEW"
echo "== old checkout updated to ${NEW:0:8}: CRLF $(grep -rlI $'\r' third_party/fast-anything | wc -l)"
python3 -I scripts/vendor/fast_anything_sync.py verify 2>&1 | tail -3
git rm -r -q --cached third_party/fast-anything && git checkout HEAD -- third_party/fast-anything
echo "== after recipe: CRLF $(grep -rlI $'\r' third_party/fast-anything | wc -l)"
python3 -I scripts/vendor/fast_anything_sync.py verify 2>&1 | tail -1
cd /; rm -rf "$d"
