#!/usr/bin/env bash
# Throwaway benchmark driver: one LCB gen pass against a fresh nexus-runtime serve with the given env settings.
set -euo pipefail
label="$1"; models="$2"; model="$3"; problems="$4"; shift 4
out="[REDACTED:hostname]/bslruns/${label}.jsonl"; mkdir -p [REDACTED:hostname]/bslruns; rm -f "$out"
port=11481
env "$@" [REDACTED:hostname]/nexus-engine/target/release/nexus-runtime serve --models-dir "$models" --port "$port" > "[REDACTED:hostname]/bslruns/${label}.server.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
for i in $(seq 1 120); do curl -sf "http://127.0.0.1:${port}/api/tags" >/dev/null && break; sleep 1; done
python3 -I [REDACTED:hostname]/nexus-engine/scripts/lcb/nexus_lcb.py gen --problems "$problems" --out "$out" \
  --endpoint "http://127.0.0.1:${port}" --model "$model" --temperature 0 --max-tokens 768 --seed 0 2>> "[REDACTED:hostname]/bslruns/${label}.gen.log"
echo "done $label"
