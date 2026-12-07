#!/usr/bin/env bash
# Interleaved PGO vs normal A/B for LC-72. Same source commit, two binaries.
set -euo pipefail
N=/home/user/nexus-engine/target/release/examples/latency_lab
P=/home/user/tgt-pgo-use/release/examples/latency_lab
S=/home/user/fitmodels/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf
Q=/home/user/fitmodels/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf
for round in 1 2 3; do
  for m in smol:"$S" qwen:"$Q"; do
    name="${m%%:*}"; path="${m#*:}"
    for b in normal:"$N" pgo:"$P"; do
      bn="${b%%:*}"; bp="${b#*:}"
      echo "round=$round model=$name bin=$bn mode=decode $(LAT_ONLY=decode "$bp" "$path" 5 2>/dev/null)"
      echo "round=$round model=$name bin=$bn mode=prefill1024 $(LAT_ONLY=prefill LAT_TOKENS=1024 "$bp" "$path" 2>/dev/null)"
    done
  done
done
