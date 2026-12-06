#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/weightpack_bench_all.sh  (TEST TOOLING, not shipped)
# Purpose: one reproducible NXWP benchmark over the real models fetched by scripts/real/fetch_models.py:
#          ratio + in-memory encode/decode throughput, fast mode (--min-gain 1) and archival mode (--min-gain 0),
#          1 and 4 threads, plus a disk round trip (pack -> verify --expect-sha256 -> unpack -> cmp) per file.
# Inputs: $NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models), $WP (path to nexus-weightpack), $OUT (scratch
#         folder for .nxwp files, must be outside the repository; removed by the caller, not by this script).
# Output: JSON lines on stdout. Security: set -euo pipefail, quoted variables, mktemp scratch, read-only inputs.
# =============================================================================
set -euo pipefail
M="${NEXUS_REAL_MODELS:-$HOME/.cache/nexus-real-models}"
WP="${WP:-target/release/nexus-weightpack}"
OUT="$(mktemp -d)"
FILES=(
  "$M/qwen2.5-0.5b-instruct/model.safetensors"
  "$M/smollm2-135m-instruct/model.safetensors"
  "$M/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-f16.gguf"
  "$M/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf"
  "$M/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q4_K_M.gguf"
  "$M/tiny-llama-15m/stories15M.gguf"
  "$M/tiny-llama-15m/stories15M-q8_0.gguf"
  "$M/tiny-llama-15m/stories15M-q4_0.gguf"
)
for f in "${FILES[@]}"; do
  for g in 1 0; do
    for t in 1 4; do
      "$WP" bench "$f" --threads "$t" --repeat 3 --min-gain "$g"
    done
  done
  # Disk round trip in the default (fast) mode: hashes must match the source.
  sha="$(sha256sum "$f" | cut -d' ' -f1)"
  base="$(basename "$f")"
  "$WP" pack "$f" "$OUT/$base.nxwp" --threads 4
  "$WP" verify "$OUT/$base.nxwp" --expect-sha256 "$sha" --threads 4
  "$WP" unpack "$OUT/$base.nxwp" "$OUT/$base.restored" --threads 4
  cmp "$f" "$OUT/$base.restored"
  echo "{\"op\":\"disk_roundtrip\",\"source\":\"$base\",\"cmp\":\"identical\"}"
  rm -f -- "$OUT/$base.nxwp" "$OUT/$base.restored"
done
rmdir -- "$OUT"
