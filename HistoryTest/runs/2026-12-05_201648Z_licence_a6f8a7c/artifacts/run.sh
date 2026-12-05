#!/usr/bin/env bash
# LIC-6 live check: the runtime loader's opt-in licence gate on a real GGUF.
set -euo pipefail
BIN="$1"; M="/tmp/licgate/models"; PORT=11497
case_run() { # name, accepted(or -), allow_unknown(or -), readme(or -)
  local name="$1" acc="$2" unk="$3" readme="$4"
  rm -f "$M/README.md"; [ "$readme" != "-" ] && printf '%b' "$readme" > "$M/README.md"
  local envs=(env -u NEXUS_LICENCE_ACCEPTED -u NEXUS_LICENCE_ALLOW_UNKNOWN)
  [ "$acc" != "-" ] && envs+=("NEXUS_LICENCE_ACCEPTED=$acc")
  [ "$unk" != "-" ] && envs+=("NEXUS_LICENCE_ALLOW_UNKNOWN=$unk")
  "${envs[@]}" "$BIN" serve --models-dir "$M" --port "$PORT" > "/tmp/licgate/server_$name.log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$PORT/api/tags" && break; sleep 0.2; done
  local out code
  out=$(curl -s -w '\n%{http_code}' -X POST "http://127.0.0.1:$PORT/api/generate" -H 'content-type: application/json' \
        -d '{"model":"stories15m","prompt":"Once upon a time","stream":false,"options":{"num_predict":8}}')
  code=$(printf '%s' "$out" | tail -1)
  printf '%s | accepted=%s allow_unknown=%s card=%s | HTTP %s | %s\n' "$name" "$acc" "$unk" "$( [ "$readme" = - ] && echo none || printf '%b' "$readme" | grep -E 'license' | tr '\n' ' ')" "$code" "$(printf '%s' "$out" | head -1 | cut -c1-220)"
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null || true
}
case_run A_gate_off - - -
case_run B_unknown_refused mit - -
case_run C_unknown_allowed mit 1 -
case_run D_mit_card_loads mit - '---\nlicense: mit\n---\n'
case_run E_qwen_research_denied mit,apache-2.0 - '---\nlicense: other\nlicense_name: qwen-research\n---\n'
case_run F_qwen_research_accepted qwen-research - '---\nlicense: other\nlicense_name: qwen-research\n---\n'
case_run G_invalid_policy not-a-licence - '---\nlicense: mit\n---\n'
