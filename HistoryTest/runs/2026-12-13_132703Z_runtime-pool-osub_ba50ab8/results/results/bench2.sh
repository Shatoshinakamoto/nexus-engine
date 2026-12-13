#!/usr/bin/env bash
# usage: bench2.sh label env...  -> long-prompt request (prefill ~1000 tokens + 64 out) while a cargo build runs
set -euo pipefail
label=$1; shift
port=11491
env "$@" [REDACTED:hostname]/nexus-engine/target/release/nexus-runtime serve --models-dir [REDACTED:hostname]/models/qwen2.5-coder-1.5b-instruct-gguf --port $port > /tmp/osub/$label.srv.log 2>&1 &
srv=$!
sleep 8
python3 - > /tmp/osub/body.json <<'PY'
import json
ctx=" ".join(f"Fact {i}: the item number {i} is stored on shelf {i*7%31} in room {i%5}." for i in range(80))
print(json.dumps({"model":"qwen2.5-coder-1.5b-instruct-q8_0","temperature":0,"max_tokens":64,"messages":[{"role":"system","content":ctx},{"role":"user","content":"Where is item 42 stored?"}]}))
PY
curl -s -m 600 127.0.0.1:$port/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen2.5-coder-1.5b-instruct-q8_0","temperature":0,"max_tokens":4,"messages":[{"role":"user","content":"hi"}]}' >/dev/null
rm -rf /tmp/osub/tgt
( cd [REDACTED:hostname]/nexus-engine && CARGO_TARGET_DIR=/tmp/osub/tgt cargo build -q --release -p nexus-runtime > /tmp/osub/cargo.log 2>&1 ) & cb=$!
sleep 20
t0=$(date +%s.%N)
out=$(curl -s -m 1200 127.0.0.1:$port/v1/chat/completions -H 'Content-Type: application/json' -d @/tmp/osub/body.json)
t1=$(date +%s.%N)
running=$(kill -0 $cb 2>/dev/null && echo yes || echo no)
kill $cb 2>/dev/null || true; pkill -f "CARGO_TARGET_DIR=/tmp/osub/tgt" || true; pkill -f "/tmp/osub/tgt" || true
kill $srv; wait $srv 2>/dev/null || true
echo "$out" | python3 -c "import json,sys;d=json.load(sys.stdin);u=d['usage'];print('$label', u['prompt_tokens'], u['completion_tokens'], round($t1-$t0,1),'s cargo_still_running=$running')"
