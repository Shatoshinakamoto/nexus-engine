#!/usr/bin/env bash
# tests/real/runtime/run_prequant_layer_check.sh -- NFL-4 layer check (TEST TOOLING, not a product feature).
# Purpose: for each pre-quantised checkpoint, range-fetch the matching BF16 tensors of the pinned original and run the
#          ignored Rust test `real_prequant_matches_bf16_original`, which decodes the packed groups natively and prints
#          the relative error per tensor. FP8 uses a range-fetched mini checkpoint (weights + block scales + pinned
#          config.json), so no full 1 GB download is needed.
# Inputs: $NEXUS_REAL_MODELS (fetched GPTQ / AWQ / MLX ids), network access to huggingface.co (pinned revisions).
# Security: set -euo pipefail; all paths quoted; scratch in mktemp -d, removed on exit; no secrets read.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
MODELS="${NEXUS_REAL_MODELS:-$HOME/.cache/nexus-real-models}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
REF="$ROOT/tests/real/runtime/prequant_layer_ref.py"
Q05="model.layers.0.self_attn.q_proj model.layers.0.self_attn.k_proj model.layers.0.self_attn.v_proj model.layers.0.self_attn.o_proj model.layers.0.mlp.gate_proj model.layers.0.mlp.up_proj model.layers.0.mlp.down_proj model.layers.12.mlp.down_proj model.layers.23.self_attn.q_proj model.layers.23.mlp.up_proj"
names=(); for p in $Q05; do names+=("$p.weight"); done
for i in $(seq 0 23); do names+=("model.layers.$i.self_attn.o_proj.weight"); done
python3 -I "$REF" --model qwen2.5-0.5b-instruct --out "$TMP/q05_ref.safetensors" "${names[@]}"
python3 -I "$REF" --model qwen2.5-0.5b-instruct --rows 20000 --out "$TMP/q05_embed_ref.safetensors" model.embed_tokens.weight
cd "$ROOT"
run() { # $1 = checkpoint dir, $2 = reference slice file
  NEXUS_PREQUANT_REAL="$1" NEXUS_PREQUANT_REF="$2" cargo test --release -p nexus-ollama --test prequant_formats \
    real_prequant -- --ignored --nocapture 2>&1 | grep -E '^\{|panicked|test result'
}
for id in qwen2.5-0.5b-instruct-gptq-int4 qwen2.5-0.5b-instruct-awq qwen2.5-0.5b-instruct-mlx-4bit; do
  if [ -f "$MODELS/$id/model.safetensors" ]; then run "$MODELS/$id" "$TMP/q05_ref.safetensors"; else echo "{\"skipped\":\"$id not fetched\"}"; fi
done
[ -f "$MODELS/qwen2.5-0.5b-instruct-mlx-4bit/model.safetensors" ] && run "$MODELS/qwen2.5-0.5b-instruct-mlx-4bit" "$TMP/q05_embed_ref.safetensors"
# FP8: mini checkpoint from the pinned FP8 repo, reference from the pinned BF16 original.
P3="model.layers.0.self_attn.q_proj model.layers.0.self_attn.k_proj model.layers.0.mlp.down_proj model.layers.14.mlp.gate_proj model.layers.27.self_attn.o_proj"
fp8=(); ref3=(); for p in $P3; do fp8+=("$p.weight" "$p.weight_scale_inv"); ref3+=("$p.weight"); done
mkdir -p "$TMP/fp8mini"
python3 -I "$REF" --model qwen3-0.6b-fp8 --config-out "$TMP/fp8mini/config.json" --out "$TMP/fp8mini/model.safetensors" "${fp8[@]}"
python3 -I "$REF" --model qwen3-0.6b --out "$TMP/q3_ref.safetensors" "${ref3[@]}"
run "$TMP/fp8mini" "$TMP/q3_ref.safetensors"
