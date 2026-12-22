#!/usr/bin/env bash
# NXDB-49-1 cloud smoke: LCB v6 easy 40 (seed 1), greedy, 3 models (instruct, base, store merge 0.5/0.5).
set -euo pipefail
L=/home/user/nexus-engine/scripts/lcb/nexus_lcb.py
E=http://127.0.0.1:11510
mkdir -p out
for m in q05-instruct-st q05-merged q05-base-st; do
  echo "GEN $m $(date -u +%T)"
  python3 -I "$L" gen --problems easy40.jsonl --out "out/$m.samples.jsonl" --endpoint "$E" --model "$m" --n 1 --temperature 0 --max-tokens 1000 --request-timeout 900
  python3 -I "$L" eval --problems easy40.jsonl --samples "out/$m.samples.jsonl" --out "out/$m.results.jsonl"
  python3 -I "$L" score --results "out/$m.results.jsonl" --out "out/$m.score.json"
done
echo "DONE $(date -u +%T)"
