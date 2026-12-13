#!/bin/bash
# NTI-135 gate: plain-English summaries of two held-out commits (chosen before any output was seen) with the
# 7B local model on the native runtime; the scorer checks coverage and re-checks grounding independently.
set -uo pipefail
N=/tmp/nti135/nexus-52014fa3
M=qwen2.5-7b-instruct-q4_k_m
cd /tmp/nti135/clone || exit 1
for c in 5391c739 8a7053be; do
  s=$(date +%s)
  $N explain "$c~1..$c" --json --summarize --model "$M" -o "/tmp/nti135/out/$c.json"
  echo "$c rc=$? seconds=$(( $(date +%s) - s ))"
done
python3 -I /tmp/nti135/in/score.py /tmp/nti135/out
