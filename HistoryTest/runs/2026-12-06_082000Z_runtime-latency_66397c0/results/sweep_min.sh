#!/usr/bin/env bash
set -euo pipefail
L=/home/user/tgt-new/release/examples/latency_lab
for m in /home/user/fitmodels/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf /home/user/fitmodels/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf; do
 tag=$(basename "$m" .gguf | cut -c1-8)
 for r in 1 2 3 4 5; do
  for t in 524288 131072 32768; do
   echo "$tag $t $(NEXUS_MATVEC_PARALLEL_MIN_ELEMS=$t LAT_ONLY=decode $L "$m" 3 2>/dev/null)"
  done
 done
done
