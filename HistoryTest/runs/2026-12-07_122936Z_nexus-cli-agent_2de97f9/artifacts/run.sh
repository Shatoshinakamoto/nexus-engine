#!/usr/bin/env bash
# CLI-2 real run: nexus agent on a sample repo with a real model on nexus-runtime (loopback).
# Usage: run.sh NEXUS_BIN ENDPOINT MODEL OUTDIR
set -euo pipefail
BIN="$1"; EP="$2"; MODEL="$3"; OUT="$4"
REPO="$(mktemp -d)"
cd "$REPO"
printf '%s\n' '"""Small statistics helpers."""' '' '' 'def mean(xs):' '    """Average of a non-empty list."""' '    return sum(xs) / len(xs)' '' '' 'def median(xs):' '    """Middle value of a non-empty list."""' '    s = sorted(xs)' '    n = len(s)' '    mid = n // 2' '    if n % 2 == 1:' '        return s[mid]' '    return s[mid]' > stats.py
printf '%s\n' 'from stats import mean, median' '' 'assert mean([1, 2, 3]) == 2' 'assert median([3, 1, 2]) == 2' 'assert median([4, 1, 3, 2]) == 2.5, median([4, 1, 3, 2])' 'print("all tests passed")' > test_stats.py
git init -q && git add . && git -c user.email=[REDACTED:email] -c user.name=t commit -qm init
TASK='The test @test_stats.py fails for median of an even-length list. Fix @stats.py so the test passes.'
for mode in auto-edit ask; do
  git checkout -q . ; git clean -qfdx
  start=$(date +%s)
  python3 -I /tmp/agfinal/agdrive.py "$OUT/$mode.log" "$BIN" --endpoint "$EP" --model "$MODEL" --mode "$mode" \
    --max-steps 10 --max-tokens 600 --warm --show-answers --check '["python3","test_stats.py"]' "$TASK"
  echo "$mode seconds=$(( $(date +%s) - start ))" >> "$OUT/summary.txt"
  git diff > "$OUT/$mode.diff"
  PYTHONDONTWRITEBYTECODE=1 python3 test_stats.py >> "$OUT/summary.txt" 2>&1 && echo "$mode: test passes after the run" >> "$OUT/summary.txt" || echo "$mode: test FAILS after the run" >> "$OUT/summary.txt"
done
git checkout -q . ; git clean -qfdx
start=$(date +%s)
python3 -I /tmp/agfinal/agdrive.py "$OUT/plan.log" "$BIN" --endpoint "$EP" --model "$MODEL" --mode plan --max-steps 8 --max-tokens 600 --warm \
  'Plan how to add a mode() function to @stats.py with a test. Do not change files.'
echo "plan seconds=$(( $(date +%s) - start ))" >> "$OUT/summary.txt"
if git diff --quiet && [ -z "$(git status --porcelain)" ]; then echo "plan: no files changed" >> "$OUT/summary.txt"; else echo "plan: FILES CHANGED" >> "$OUT/summary.txt"; fi
rm -rf "$REPO"
