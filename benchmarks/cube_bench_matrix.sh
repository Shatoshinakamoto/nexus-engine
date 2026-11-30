#!/usr/bin/env bash
# Rubik's Cube benchmark matrix (RCR-2/RCR-14): serial vs whole batched pass vs sliced stage-parallel pipeline.
set -euo pipefail
B=./target/release/examples/cube_bench
M="$1"
for n in 4 8 16; do
  "$B" "$M" serial "$n" 16 2>/dev/null
  "$B" "$M" whole "$n" 16 2>/dev/null
  for s in 2 4; do
    for th in 1 2; do
      NEXUS_MATVEC_THREADS="$th" "$B" "$M" pipeline "$n" 16 "$s" 2>/dev/null
    done
  done
done
