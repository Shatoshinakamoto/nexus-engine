#!/usr/bin/env bash
# Scratch: resume the extra samples (1.5B only loaded), then 7B alone for the escalation set.
set -euo pipefail
cd /home/user/acc
python3 -I /home/user/nexus-engine/scripts/lcb/nexus_lcb.py gen --problems out/fail-public.jsonl --out out/s15.jsonl --endpoint http://127.0.0.1:11500 --model qwen2.5-coder-1.5b-instruct-q4_k_m --n 3 --temperature 0.8 --seed 100 --max-tokens 1000 --request-timeout 900
echo "STEP extra-done $(date -u +%T)"
pkill -f "nexus-runtime serve" || true
sleep 3
mkdir -p serve7 && ln -f /home/user/models/qwen2.5-coder-7b-instruct-q4_k_m.gguf serve7/
nohup /home/user/nexus-engine/target/release/nexus-runtime serve --models-dir /home/user/acc/serve7 --host 127.0.0.1 --port 11501 > serve7.log 2>&1 &
sleep 5
python3 -I /home/user/nexus-engine/scripts/lcb/nexus_lcb.py gen --problems out/fail-public.jsonl --out out/g7f.jsonl --endpoint http://127.0.0.1:11501 --model qwen2.5-coder-7b-instruct-q4_k_m --n 1 --temperature 0 --max-tokens 1000 --request-timeout 1800
echo "STEP 7b-done $(date -u +%T)"
