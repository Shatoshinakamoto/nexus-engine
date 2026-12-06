#!/usr/bin/env bash
set -euo pipefail
L=/home/user/tgt-new/release/examples/latency_lab
S=/home/user/fitmodels/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf
Q=/home/user/fitmodels/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf
for r in 1 2 3 4 5; do
 for m in $S $Q; do tag=$(basename $m|cut -c1-5)
  for g in 0 1; do echo "dec $tag g$g $(NEXUS_GROUP_PROJECTIONS=$g LAT_ONLY=decode $L $m 3 2>/dev/null)"; done
 done
done
echo DONE
