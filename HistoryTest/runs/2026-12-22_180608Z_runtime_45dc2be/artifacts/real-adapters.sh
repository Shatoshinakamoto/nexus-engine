#!/usr/bin/env bash
# Runs the ignored test `real_adapter_equals_its_merged_model` (crates/nexus-runtime/tests/adapter_bind.rs) for every
# real public adapter that was downloaded for CSH-60, on every form of its base model.
# Usage: bash real-adapters.sh FOLDER [ONLY]      run from the nexus-engine repository root
#   ONLY                     run only the pairs whose line contains this text (for example `merged-bt`)
#   FOLDER/base05            Qwen2.5 0.5B Instruct (safetensors folder)      FOLDER/adapters/aN   its PEFT adapters
#   FOLDER/smol/base         SmolLM2 135M Instruct (safetensors folder)      FOLDER/smol/base-f16.gguf   the same, GGUF
#   FOLDER/smol/{taiwan,arabic} PEFT adapters, FOLDER/smol/bt/{f32,f16}.gguf the third one, published as GGUF files
#   FOLDER/merged/aN, FOLDER/smol/merged-*   the base with the adapter merged into it by merge.py / merge_gguf.py
# With a merged folder the test compares next-word scores: adapter in use against merged weights. Without one it only
# says how far the adapter moves the scores.
# Exit code: 0 when every pair passed. SECURITY: reads local files only; no network, no GPU (CWE-494: the test hashes
# what it loads).
set -uo pipefail
w="$1"; only="${2:-}"
opt=(--config 'profile.dev.package.nexus-runtime.opt-level=2' --config 'profile.dev.package.nexus-ollama.opt-level=2'
     --config 'profile.dev.package.nexus-ternary-kernels.opt-level=2')
bad=0; n=0
one() { # model adapter [merged]
  local line; line="$(basename "$(dirname "$1")")/$(basename "$1") + $(basename "$(dirname "$2")")/$(basename "$2")${3:+ against $(basename "$3")}"
  [[ "$line" == *"$only"* ]] || return 0
  n=$((n+1)); echo "== $n: $line"
  env NEXUS_BIND_MODEL="$1" NEXUS_BIND_ADAPTER="$2" ${3:+NEXUS_BIND_MERGED="$3"} \
    cargo test --locked -q -p nexus-runtime --test adapter_bind "${opt[@]}" -- --ignored --nocapture real_adapter 2>&1 \
    | grep -v '^warning\|^ *|\|^ *=\|^ *-->\|^help\|^[0-9 ]*|\|^$\|^running'
  [ "${PIPESTATUS[0]}" -eq 0 ] || { bad=$((bad+1)); echo "FAILED"; }
}
for a in a1 a3 a4 a5 a7 a8 a9 a12 a13 a14; do one "$w/base05" "$w/adapters/$a"; done
for a in a2 a15; do one "$w/base05" "$w/adapters/$a" "$w/merged/$a"; done
for m in "$w/smol/base" "$w/smol/base-f16.gguf"; do
  one "$m" "$w/smol/taiwan" "$w/smol/merged-taiwan"
  one "$m" "$w/smol/arabic" "$w/smol/merged-arabic"
  one "$m" "$w/smol/bt/f32.gguf" "$w/smol/merged-bt"
  one "$m" "$w/smol/bt/f16.gguf" "$w/smol/merged-bt"
done
echo "pairs $n, failed $bad"
[ "$bad" -eq 0 ] && [ "$n" -gt 0 ]
