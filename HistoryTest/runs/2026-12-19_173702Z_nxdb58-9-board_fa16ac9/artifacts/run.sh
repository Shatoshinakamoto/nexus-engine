#!/usr/bin/env bash
# NXDB-58.9 retest: blackboard specialists (greedy, one each) on the 64 problems whose greedy answer fails its
# public tests; compared against the archived adaptive best-of-4 (T=0.8 samples). Resumable.
set -euo pipefail
L=/home/user/nexus-engine/scripts/lcb/nexus_lcb.py
E=http://127.0.0.1:11500
B=qwen2.5-coder-1.5b-instruct-q4_k_m
declare -A R
R[edge]="Act as a careful edge-case specialist: before writing code, consider the smallest, largest and boundary inputs allowed by the constraints, and make sure the program handles each of them."
R[algo]="Act as an algorithms specialist: choose an exact algorithm whose running time fits the input limits, and keep the code short and direct."
R[tester]="Act as a tester: first trace the example tests from the statement by hand, then write a program that reproduces their outputs exactly."
for r in edge algo tester; do
  echo "STEP $r $(date -u +%T)"
  python3 -I $L gen --problems fail-public.jsonl --out out/sp-$r.jsonl --endpoint $E --model $B --n 1 --temperature 0 --max-tokens 1000 --request-timeout 900 --extra-instruction "${R[$r]}"
done
echo "STEP done $(date -u +%T)"
