#!/usr/bin/env bash
# usage: bench3.sh label nservers env... : N runtimes each serving one 96-token request at the same time
set -euo pipefail
label=$1; ns=$2; shift 2
srvs=()
for i in $(seq 1 "$ns"); do env "$@" [REDACTED:hostname]/nexus-engine/target/release/nexus-runtime serve --models-dir [REDACTED:hostname]/models/qwen2.5-0.5b-instruct-gguf --port $((11500+i)) > /tmp/osub/$label.$i.log 2>&1 & srvs+=($!); done
sleep 8
for i in $(seq 1 "$ns"); do curl -s -m 300 127.0.0.1:$((11500+i))/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen2.5-0.5b-instruct-q8_0","temperature":0,"max_tokens":4,"messages":[{"role":"user","content":"hi"}]}' >/dev/null; done
t0=$(date +%s.%N)
for i in $(seq 1 "$ns"); do curl -s -m 900 127.0.0.1:$((11500+i))/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen2.5-0.5b-instruct-q8_0","temperature":0,"max_tokens":96,"messages":[{"role":"user","content":"Write a long story about a lighthouse keeper."}]}' > /tmp/osub/$label.out.$i & done
wait $(jobs -p | tail -n "$ns") 2>/dev/null || true
t1=$(date +%s.%N)
for s in "${srvs[@]}"; do kill $s; done; wait 2>/dev/null || true
tot=0; for i in $(seq 1 "$ns"); do n=$(python3 -c "import json;print(json.load(open('/tmp/osub/$label.out.$i'))['usage']['completion_tokens'])"); tot=$((tot+n)); done
python3 -c "print('$label servers=$ns tokens=$tot', round($t1-$t0,1),'s', round($tot/($t1-$t0),2),'tok/s total')"
