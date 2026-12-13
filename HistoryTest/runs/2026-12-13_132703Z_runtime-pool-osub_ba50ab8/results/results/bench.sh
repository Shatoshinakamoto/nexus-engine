#!/usr/bin/env bash
# usage: bench.sh label hogs env...   -> prints label hogs tok/s for one 128-token greedy request
set -euo pipefail
label=$1; hogs=$2; shift 2
port=11490
env "$@" [REDACTED:hostname]/nexus-engine/target/release/nexus-runtime serve --models-dir [REDACTED:hostname]/models/qwen2.5-0.5b-instruct-gguf --port $port > /tmp/osub/$label.srv.log 2>&1 &
srv=$!
sleep 6
# warm-up
curl -s -m 600 127.0.0.1:$port/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen2.5-0.5b-instruct-q8_0","temperature":0,"max_tokens":16,"messages":[{"role":"user","content":"hi"}]}' > /dev/null
pids=()
for i in $(seq 1 "$hogs"); do ( while :; do :; done ) & pids+=($!); done
t0=$(date +%s.%N)
out=$(curl -s -m 900 127.0.0.1:$port/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen2.5-0.5b-instruct-q8_0","temperature":0,"max_tokens":128,"messages":[{"role":"user","content":"Write a long story about a lighthouse keeper."}]}')
t1=$(date +%s.%N)
for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
kill $srv; wait $srv 2>/dev/null || true
n=$(echo "$out" | python3 -c "import json,sys;print(json.load(sys.stdin)['usage']['completion_tokens'])")
python3 -c "print('$label', $hogs, $n, round($n/($t1-$t0),2), 'tok/s', round($t1-$t0,1),'s')"
