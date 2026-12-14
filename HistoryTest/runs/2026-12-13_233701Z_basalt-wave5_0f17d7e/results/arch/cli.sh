#!/usr/bin/env bash
# Throwaway BSL-3 matrix: CLI runs of Qwen3.5-0.8B with/without MTP chance windows, interleaved reps.
set -euo pipefail
bin=[REDACTED:hostname]/nexus-engine/target/release/nexus-runtime
model=[REDACTED:hostname]/models/qwen35-0.8b-gguf/Qwen3.5-0.8B-Q8_0.gguf
prompt="$(cat /tmp/bsl4/spec/p2.txt)"
out=/tmp/bsl3/out
run() { # label env...
  local label="$1"; shift
  env "$@" "$bin" run --chat --json --max-tokens 400 --temp 0 --prompt "$prompt" "$model" > "$out/$label.json" 2> "$out/$label.err"
  python3 -I -c "import json,sys;d=json.load(open(sys.argv[1]));print(sys.argv[2],round(d['tokens_per_sec'],2),d.get('speculative'))" "$out/$label.json" "$label"
}
for r in ${REPS:-1 2 3}; do
  run "base_r$r" NEXUS_X=0
  run "k3_r$r" NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3
  run "ch3_r$r" NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3 NEXUS_SPEC_POLICY=chance
  run "ch6_r$r" NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=6 NEXUS_SPEC_POLICY=chance
done
