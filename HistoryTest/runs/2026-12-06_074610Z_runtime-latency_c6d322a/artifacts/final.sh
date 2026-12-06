#!/usr/bin/env bash
set -euo pipefail
M=/home/user/fitmodels/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf
S=/home/user/fitmodels/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf
for m in "$S" "$M"; do
  tag=$(basename "$m" .gguf)
  for b in base new lto; do
    "/home/user/tgt-$b/release/examples/latency_lab" "$m" 3 > "final-$b-$tag.json" 2> "final-$b-$tag.err"
  done
done
for b in base new lto; do LAT_ONLY=pool "/home/user/tgt-$b/release/examples/latency_lab" > "final-$b-pool.json" 2>&1 || true; done
echo done > final.done
