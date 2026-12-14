#!/bin/bash
# NTI-136 gate: summaries of two NEW held-out commits (chosen before any output; see choice.txt) with the 7B
# local model on the native runtime. Same scorer as NTI-135 (coverage + independent grounding re-check).
set -uo pipefail
N=/tmp/nti136/nexus
M=qwen2.5-7b-instruct-q4_k_m
cd /tmp/nti135/clone || exit 1
for c in "$@"; do
  s=$(date +%s)
  $N explain "$c~1..$c" --json --summarize --model "$M" -o "/tmp/nti136/out/$c.json"
  echo "$c rc=$? seconds=$(( $(date +%s) - s ))"
done
