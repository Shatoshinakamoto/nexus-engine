#!/usr/bin/env bash
# usage: bench7.sh label maxtok env... : Qwen2.5-0.5B Q4_K_M, ~1,800-token prompt, greedy; prints time + reply hash
set -euo pipefail
label=$1; mt=$2; shift 2
port=11496
env "$@" [REDACTED:hostname]/nexus-engine/target/release/nexus-runtime serve --models-dir [REDACTED:hostname]/models/qwen2.5-coder-1.5b-q4km --port $port > /tmp/osub/$label.srv.log 2>&1 &
srv=$!
sleep 6
python3 - "$mt" > /tmp/osub/body7.json <<'PY'
import json,sys
ctx=" ".join(f"Fact {i}: the item number {i} is stored on shelf {i*7%31} in room {i%5}." for i in range(40))
print(json.dumps({"model":"qwen2.5-coder-1.5b-instruct-q4_k_m","temperature":0,"max_tokens":int(sys.argv[1]),"messages":[{"role":"system","content":ctx},{"role":"user","content":"Repeat the facts about items 40 to 50 exactly."}]}))
PY
curl -s -m 600 127.0.0.1:$port/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen2.5-coder-1.5b-instruct-q4_k_m","temperature":0,"max_tokens":2,"messages":[{"role":"user","content":"hi"}]}' >/dev/null
t0=$(date +%s.%N)
out=$(curl -s -m 1200 127.0.0.1:$port/v1/chat/completions -H 'Content-Type: application/json' -d @/tmp/osub/body7.json)
t1=$(date +%s.%N)
kill $srv; wait $srv 2>/dev/null || true
echo "$out" | python3 -c "import json,sys,hashlib;d=json.load(sys.stdin);u=d['usage'];c=d['choices'][0]['message']['content'];print('$label', u['prompt_tokens'], u['completion_tokens'], round($t1-$t0,2),'s', hashlib.sha256(c.encode()).hexdigest()[:12])"
