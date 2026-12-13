#!/usr/bin/env bash
# Throwaway: MTP mode with drafting forced off (temporary BSL3_NEVER build) vs base, 3 interleaved reps.
set -euo pipefail
source <(sed -n '/^run()/,/^}/p' /tmp/bsl3/cli.sh)
bin=[REDACTED:hostname]/nexus-engine/target/release/nexus-runtime
model=[REDACTED:hostname]/models/qwen35-0.8b-gguf/Qwen3.5-0.8B-Q8_0.gguf
prompt="$(cat /tmp/bsl4/spec/p2.txt)"
out=/tmp/bsl3/out
for r in 1 2 3; do
  run "fbase_r$r" NEXUS_X=0
  run "never_r$r" NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3 NEXUS_SPEC_POLICY=chance BSL3_NEVER=1
  run "recur_r$r" NEXUS_SPEC_RECURRENT=1 NEXUS_SPECULATIVE=prompt-lookup NEXUS_SPEC_NGRAM=64
done
