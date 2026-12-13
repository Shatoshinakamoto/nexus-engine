#!/usr/bin/env bash
# Scratch: ACC-5 Focus samples. Off-check on one problem first (must equal s15), then the capped run.
set -euo pipefail
cd /home/user/acc
L=/home/user/nexus-engine/scripts/lcb/nexus_lcb.py
B=qwen2.5-coder-1.5b-instruct-q4_k_m
NEXUS_SAMPLER_ENTROPY_CAP=1.0 nohup /home/user/nexus-engine/target/release/nexus-runtime serve --models-dir /home/user/acc/serve --host 127.0.0.1 --port 11502 > focus/serve.log 2>&1 &
sleep 8
echo "STEP focus $(date -u +%T)"
python3 -I $L gen --problems /home/user/lcbdata/set80.jsonl --out focus/f15.jsonl --endpoint http://127.0.0.1:11502 --model $B --n 3 --temperature 0.8 --seed 100 --max-tokens 1000 --request-timeout 900
echo "STEP done $(date -u +%T)"
