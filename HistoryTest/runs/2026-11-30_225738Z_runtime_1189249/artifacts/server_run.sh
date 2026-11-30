#!/usr/bin/env bash
# NFL-1 server run: the runtime lists direct models in /api/tags and answers /api/chat for them by name.
set -euo pipefail
M=${NFL_MODELS:?set NFL_MODELS}
export OLLAMA_MODELS="$M/ollama" LMSTUDIO_MODELS="$M/none"
PORT=11496
./target/release/nexus-runtime serve --host 127.0.0.1 --port "$PORT" --models-dir "$M/files" > /tmp/nfl-serve.log 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sf "http://127.0.0.1:$PORT/health" >/dev/null && break; sleep 0.2; done
echo "=== GET /v1/nexus/direct-load"; curl -s "http://127.0.0.1:$PORT/v1/nexus/direct-load"; echo
echo "=== GET /api/tags (names and formats)"; curl -s "http://127.0.0.1:$PORT/api/tags" | python3 -c 'import json,sys; [print(m["name"], m["details"]["format"], m["size"]) for m in json.load(sys.stdin)["models"]]'
for model in ollama--qwen2.5--0.5b qwen2.5-0.5b-instruct-q8_0; do
  echo "=== POST /api/chat $model"
  curl -s "http://127.0.0.1:$PORT/api/chat" -H 'content-type: application/json' \
    -d "{\"model\":\"$model\",\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":\"What is the capital of Japan? One word.\"}],\"options\":{\"temperature\":0,\"num_predict\":16}}" \
    | python3 -c 'import json,sys; r=json.load(sys.stdin); print(r.get("message",{}).get("content"), r.get("error"))'
done
echo "=== refusals"
curl -s -o /dev/null -w "traversal name: %{http_code}\n" "http://127.0.0.1:$PORT/api/chat" -H 'content-type: application/json' -d '{"model":"../ollama","stream":false,"messages":[{"role":"user","content":"hi"}]}'
curl -s -w " unknown key: %{http_code}\n" "http://127.0.0.1:$PORT/v1/nexus/direct-load" -H 'content-type: application/json' -H 'origin: http://127.0.0.1' -d '{"enabled":true,"path":"/etc"}'
echo "=== turn off, list again"
curl -s "http://127.0.0.1:$PORT/v1/nexus/direct-load" -H 'content-type: application/json' -d '{"enabled":false}'; echo
curl -s "http://127.0.0.1:$PORT/api/tags" | python3 -c 'import json,sys; print("models listed:", len(json.load(sys.stdin)["models"]))'
curl -s "http://127.0.0.1:$PORT/v1/nexus/direct-load" -H 'content-type: application/json' -d '{"enabled":true}' >/dev/null
rm -f "$M/files/direct-load.json"
