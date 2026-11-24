#!/usr/bin/env bash
# Scratch helper: the core unit tests 40 times in a row; prints one line per run and fails if any run failed.
set -uo pipefail
bad=0
for i in $(seq 1 40); do
  out=$(cargo test -p claude-rust-core --lib 2>&1); code=$?
  echo "run $i: exit=$code $(printf '%s\n' "$out" | grep '^test result')"
  if [ "$code" -ne 0 ]; then bad=$((bad+1)); printf '%s\n' "$out"; fi
done
echo "runs that failed: $bad of 40"
[ "$bad" -eq 0 ]
