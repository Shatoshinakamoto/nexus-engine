#!/usr/bin/env bash
# Sends N round-robin requests through a router and counts Ollama model loads (OLLAMA_MAX_LOADED_MODELS=1).
# Usage: rr_run.sh <name> <url> <auth-header-or-empty> <model> <n>
set -euo pipefail
name="$1"; url="$2"; auth="$3"; model="$4"; n="$5"
out="/tmp/runs/$name"; rm -rf "$out"; mkdir -p "$out"
for m in qwen3:0.6b qwen3:1.7b qwen2.5:0.5b; do curl -s --noproxy '*' localhost:11434/api/generate -d "{\"model\":\"$m\",\"keep_alive\":0}" >/dev/null; done
sleep 2
before=$(grep -c 'msg="loading first model"\|msg="loading model via llama-server"' /tmp/ol/serve2.log || true)
start=$(date +%s)
for i in $(seq 1 "$n"); do
  curl -s --noproxy '*' -m 600 "$url" ${auth:+-H "$auth"} -H content-type:application/json \
    -d "{\"model\":\"$model\",\"max_tokens\":20,\"messages\":[{\"role\":\"user\",\"content\":\"Say hi\"}],\"stream\":false}" \
    | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('model'), (d.get('choices') or [{}])[0].get('finish_reason'), d.get('error'))" >> "$out/answers.txt"
done
end=$(date +%s)
after=$(grep -c 'msg="loading model via llama-server"' /tmp/ol/serve2.log || true)
before2=$(grep -c 'msg="loading model via llama-server"' /tmp/ol/serve2.log || true)
echo "requests=$n seconds=$((end-start))" > "$out/summary.txt"
cat "$out/answers.txt" >> "$out/summary.txt"
