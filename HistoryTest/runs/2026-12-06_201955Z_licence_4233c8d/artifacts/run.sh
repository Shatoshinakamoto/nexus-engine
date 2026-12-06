#!/usr/bin/env bash
# LIC-10b live check: nexus-runtime honours `nexus_licence_pool` (P2P-AI profile on, real GGUF).
# A direct GGUF has no optional parts, so any pool must be refused (fail closed); a plain request still answers;
# malformed pools are refused; the P2P-AI handshake lists licence_pool_v1.
set -euo pipefail
BIN="$1"; M="/tmp/lic10b/models"; PORT=11498
TOK="$(mktemp)"; trap 'rm -f "$TOK"' EXIT
# SECURITY: random 48-byte token from the OS CSPRNG, kept in a 0600 temp file, never printed.
head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TOK"; chmod 600 "$TOK"
"$BIN" serve --models-dir "$M" --port "$PORT" --profile p2p-ai --p2p-token-file "$TOK" > /tmp/lic10b/server.log 2>&1 &
PID=$!; trap 'kill $PID 2>/dev/null; rm -f "$TOK"' EXIT
AUTH="Authorization: Bearer $(cat "$TOK")"
for _ in $(seq 1 150); do curl -s -o /dev/null "http://127.0.0.1:$PORT/health" && break; sleep 0.2; done
pass=0; fail=0
check() { # name, path, body, expected http code, expected substring
  local out code
  out=$(curl -s -w '\n%{http_code}' -X POST "http://127.0.0.1:$PORT$2" -H "$AUTH" -H 'content-type: application/json' -d "$3")
  code=$(printf '%s' "$out" | tail -1)
  if [ "$code" = "$4" ] && printf '%s' "$out" | grep -q -- "$5"; then r=PASS; pass=$((pass+1)); else r=FAIL; fail=$((fail+1)); fi
  printf '%s %s | HTTP %s | %s\n' "$r" "$1" "$code" "$(printf '%s' "$out" | head -1 | cut -c1-200)"
}
hs=$(curl -s -H "$AUTH" "http://127.0.0.1:$PORT/nexus/p2p/profile")
if printf '%s' "$hs" | grep -q '"licence_pool_v1"'; then echo "PASS handshake lists licence_pool_v1"; pass=$((pass+1)); else echo "FAIL handshake: $hs"; fail=$((fail+1)); fi
G='"model":"stories15m","prompt":"Once upon a time","stream":false,"options":{"num_predict":8}'
check A_plain_generate /api/generate "{$G}" 200 '"done":true'
check B_pool_on_gguf_refused /api/generate "{$G,\"nexus_licence_pool\":{\"exclude\":[\"nc-expert\"]}}" 400 'licence pool'
check C_pool_chat_refused /api/chat '{"model":"stories15m","messages":[{"role":"user","content":"hi"}],"stream":false,"options":{"num_predict":8},"nexus_licence_pool":{"exclude":["nc-expert"]}}' 400 'licence pool'
check D_pool_openai_refused /v1/chat/completions '{"model":"stories15m","messages":[{"role":"user","content":"hi"}],"max_tokens":8,"nexus_licence_pool":{"exclude":["nc-expert"]}}' 400 'licence pool'
check E_empty_list_refused /api/generate "{$G,\"nexus_licence_pool\":{\"exclude\":[]}}" 400 'nexus_licence_pool must be'
check F_bad_id_refused /api/generate "{$G,\"nexus_licence_pool\":{\"exclude\":[\"a b\"]}}" 400 'nexus_licence_pool must be'
check G_unknown_key_refused /api/generate "{$G,\"nexus_licence_pool\":{\"exclude\":[\"x\"],\"include\":[\"y\"]}}" 400 'nexus_licence_pool must be'
echo "passed $pass failed $fail"
[ "$fail" = 0 ]
