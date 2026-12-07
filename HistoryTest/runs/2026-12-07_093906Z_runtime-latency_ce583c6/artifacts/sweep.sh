#!/usr/bin/env bash
# LC-39: interleaved sweep of NEXUS_PREFILL_SUBCHUNK on one build (prefill 1024 tokens).
set -euo pipefail
B=/home/user/nexus-engine/target/release/examples/latency_lab
S=/home/user/fitmodels/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf
Q=/home/user/fitmodels/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf
for round in 1 2 3; do
  for m in smol:"$S" qwen:"$Q"; do
    name="${m%%:*}"; path="${m#*:}"
    for sc in 16 32 64 128; do
      echo "round=$round model=$name subchunk=$sc $(NEXUS_PREFILL_SUBCHUNK=$sc LAT_ONLY=prefill LAT_TOKENS=1024 "$B" "$path" 2>/dev/null)"
    done
  done
done
