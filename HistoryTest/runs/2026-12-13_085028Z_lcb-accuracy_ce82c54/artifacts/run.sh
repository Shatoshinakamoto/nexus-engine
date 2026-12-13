#!/usr/bin/env bash
# Scratch driver for the accuracy retest (thread "Retest dropped features for accuracy gains"). Resumable.
set -euo pipefail
L=/home/user/nexus-engine/scripts/lcb/nexus_lcb.py
M=/home/user/nexus-engine/scripts/lcb/accuracy_modes.py
P=/home/user/lcbdata/set80.jsonl
O=/home/user/acc/out
E=http://127.0.0.1:11500
B=qwen2.5-coder-1.5b-instruct-q4_k_m
S=qwen2.5-coder-0.5b-instruct-q4_k_m
echo "STEP g15 $(date -u +%T)"
python3 -I $L gen --problems $P --out $O/g15.jsonl --endpoint $E --model $B --n 1 --temperature 0 --max-tokens 1000 --request-timeout 900
echo "STEP g05 $(date -u +%T)"
python3 -I $L gen --problems $P --out $O/g05.jsonl --endpoint $E --model $S --n 1 --temperature 0 --max-tokens 1000 --request-timeout 900
echo "STEP repair $(date -u +%T)"
python3 -I $M repair --problems $P --samples $O/g15.jsonl --out $O/r15.jsonl --stats $O/r15-stats.json --rounds 2 --endpoint $E --model $B --temperature 0 --max-tokens 1000 --request-timeout 900
echo "STEP extra-samples $(date -u +%T)"
# Adaptive committee: extra samples only where the greedy answer fails its PUBLIC tests (written by repair stats pass).
python3 -I - "$P" "$O/r15.jsonl" "$O/fail-public.jsonl" <<'PY'
import json,sys
probs={json.loads(l)["question_id"]:l for l in open(sys.argv[1])}
fails=[json.loads(l)["question_id"] for l in open(sys.argv[2]) if json.loads(l)["acc_rounds"]>0]
open(sys.argv[3],"w").write("".join(probs[q] for q in fails))
print(len(fails),"problems need more samples")
PY
python3 -I $L gen --problems $O/fail-public.jsonl --out $O/s15.jsonl --endpoint $E --model $B --n 3 --temperature 0.8 --seed 100 --max-tokens 1000 --request-timeout 900
echo "STEP done $(date -u +%T)"
