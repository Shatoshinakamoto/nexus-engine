#!/usr/bin/env bash
# Real check: nexus-proxy with the P2P-AI profile in front of a nexus-runtime WITHOUT it that has an automatic private database.
set -euo pipefail
BIN=$1; D=$(mktemp -d); trap 'kill $RT $PX $P2 2>/dev/null || true; rm -rf "$D"' EXIT
RP=18311; PP=18312; mkdir -p "$D/models"; cp "$2" "$D/models/tiny.gguf"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$D/token"; T=$(cat "$D/token")
NEXUS_DIRECT_LOAD=1 NEXUS_SWARM_SETTINGS=$D/swarm.json "$BIN/nexus-runtime" serve --port $RP --models-dir "$D/models" 2>"$D/rt.log" & RT=$!
"$BIN/nexus-proxy" --port $PP --runtime-url http://127.0.0.1:$RP --db-path "$D/state.db" --profile p2p-ai --p2p-token-file "$D/token" --p2p-max-tokens 64 >"$D/px.log" 2>&1 & PX=$!
"$BIN/nexus-proxy" --port 18314 --runtime-url http://127.0.0.1:$RP --db-path "$D/state2.db" >/dev/null 2>&1 & P2=$!
for u in $RP $PP 18314; do for _ in $(seq 100); do curl -sf -o /dev/null http://127.0.0.1:$u/health && break; sleep 0.1; done; done
rt(){ curl -s -H 'content-type: application/json' "http://127.0.0.1:$RP$1" -d "$2"; }
px(){ curl -s -w ' HTTP %{http_code}' -H "authorization: Bearer $T" -H 'content-type: application/json' "http://127.0.0.1:$PP$1" -d "$2"; }
M='"messages":[{"role":"user","content":"when is the rocket orbit timing"}]'
count(){ grep -oE '"prompt_(eval_count|tokens)":[0-9]+' | head -1; }
echo "runtime, no database:        $(rt /api/chat "{\"model\":\"tiny\",\"stream\":false,\"options\":{\"num_predict\":1},$M}" | count)"
rt /v1/nexus/catdb/config '{"enabled":true,"auto_bound":true}' >/dev/null
rt /v1/nexus/catdb/op '{"op":"create","db":"private","model":"tiny"}' >/dev/null
rt /v1/nexus/catdb/op '{"op":"teach","db":"private","category":"science/space","source":"diary","text":"The rocket orbit timing is a secret of the owner of this computer."}' >/dev/null
echo "runtime, owner's own chat:   $(rt /api/chat "{\"model\":\"tiny\",\"stream\":false,\"options\":{\"num_predict\":1},$M}" | count)"
echo "proxy without the profile:   $(curl -s -H 'content-type: application/json' http://127.0.0.1:18314/api/chat -d "{\"model\":\"tiny\",\"stream\":false,\"options\":{\"num_predict\":1},$M}" | count)"
for extra in '' '"nexus_auto_context":true,'; do
echo "proxy /api/chat [$extra]:  $(px /api/chat "{\"model\":\"tiny\",\"stream\":false,$extra\"options\":{\"num_predict\":1},$M}" | count)"
echo "proxy /v1/chat [$extra]:   $(px /v1/chat/completions "{\"model\":\"tiny\",\"max_tokens\":1,$extra$M}" | count)"
done
echo "proxy, named database:       $(px /api/chat "{\"model\":\"tiny\",\"nexus_catdb\":\"private\",$M}")"
echo "proxy, 65 tokens:            $(px /api/chat "{\"model\":\"tiny\",\"options\":{\"num_predict\":65},$M}")"
echo "proxy, -1 tokens:            $(px /api/generate "{\"model\":\"tiny\",\"prompt\":\"a\",\"options\":{\"num_predict\":-1}}")"
