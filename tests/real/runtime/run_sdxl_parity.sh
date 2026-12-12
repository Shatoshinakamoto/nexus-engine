#!/usr/bin/env bash
# =============================================================================
# File: tests/real/runtime/run_sdxl_parity.sh  (TEST TOOLING, not shipped)
# Purpose: PRC-20 parity checks of the native SDXL pipeline against diffusers float32, from the same noise.
#   tiny  : builds a reduced-size random SDXL folder (sdxl_ref.py make-tiny) and compares the WHOLE pipeline
#           (text, U-Net loop, VAE) for three requests: guided square, guided non-square with a negative prompt,
#           unguided tall. Seconds; any box.
#   stages: real SDXL base - both text encoders, then one guided U-Net pass at 512 x 512 (~10.5 GB RAM each side,
#           run one after the other).
#   full  : real SDXL base, 20 Euler steps at SIDE x SIDE (default 512), NEXUS low-memory mode, then diffusers
#           float32 with the text encoders freed first (--staged). SIDE=1024 is the PC check.
# Inputs: $1 = mode; env SDXL_DIR (real sdxl-base folder), PY (python with torch/diffusers), OUT (output folder),
#         SIDE, STEPS. Outputs: JSON metric lines on stdout, dumps + PNGs in $OUT.
# Security: set -euo pipefail, every variable quoted, mktemp for scratch, offline (HF_HUB_OFFLINE=1 in sdxl_ref.py),
#           no curl | bash. Runs as the normal user.
# Dependencies: target/release/examples/sdxl_probe (cargo build --release -p nexus-runtime --example sdxl_probe).
# =============================================================================
set -euo pipefail
MODE="${1:?usage: run_sdxl_parity.sh tiny|stages|full}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
PROBE="$ROOT/target/release/examples/sdxl_probe"
REF="$HERE/sdxl_ref.py"
PY="${PY:-python3}"
OUT="${OUT:-$(mktemp -d)}"
SIDE="${SIDE:-512}"
STEPS="${STEPS:-20}"
mkdir -p "$OUT"
case "$MODE" in
  tiny)
    TINY="$(mktemp -d)"
    "$PY" -I "$REF" make-tiny --src "${SDXL_DIR:?set SDXL_DIR (tokenizers + scheduler config are copied from it)}" --out "$TINY" 2>/dev/null
    "$PROBE" full "$TINY" "$OUT/t1.safetensors" width=128 height=128 steps=4 guidance=5
    "$PY" -I "$REF" compare --dir "$TINY" --nexus "$OUT/t1.safetensors" --stage full --width 128 --height 128 --steps 4 --guidance 5 2>/dev/null
    "$PROBE" full "$TINY" "$OUT/t2.safetensors" width=192 height=128 steps=6 guidance=7 "negative=blurry, low quality" "prompt=a lighthouse at dusk"
    "$PY" -I "$REF" compare --dir "$TINY" --nexus "$OUT/t2.safetensors" --stage full --width 192 --height 128 --steps 6 --guidance 7 \
      --negative "blurry, low quality" --prompt "a lighthouse at dusk" 2>/dev/null
    "$PROBE" full "$TINY" "$OUT/t3.safetensors" width=128 height=256 steps=3 guidance=1
    "$PY" -I "$REF" compare --dir "$TINY" --nexus "$OUT/t3.safetensors" --stage full --width 128 --height 256 --steps 3 --guidance 1 2>/dev/null
    rm -rf "$TINY"
    ;;
  stages)
    D="${SDXL_DIR:?set SDXL_DIR}"
    "$PROBE" text "$D" "$OUT/text.safetensors" width="$SIDE" height="$SIDE"
    "$PY" -I "$REF" compare --dir "$D" --nexus "$OUT/text.safetensors" --stage text --width "$SIDE" --height "$SIDE" 2>/dev/null
    "$PROBE" unet1 "$D" "$OUT/unet1.safetensors" cond="$OUT/text.safetensors" width="$SIDE" height="$SIDE" steps="$STEPS"
    "$PY" -I "$REF" compare --dir "$D" --nexus "$OUT/unet1.safetensors" --cond "$OUT/text.safetensors" --stage unet1 \
      --width "$SIDE" --height "$SIDE" --steps "$STEPS" 2>/dev/null
    ;;
  full)
    D="${SDXL_DIR:?set SDXL_DIR}"
    "$PROBE" full "$D" "$OUT/full.safetensors" width="$SIDE" height="$SIDE" steps="$STEPS" guidance=5
    "$PY" -I "$REF" compare --dir "$D" --nexus "$OUT/full.safetensors" --stage full --staged --width "$SIDE" --height "$SIDE" \
      --steps "$STEPS" --guidance 5 --ref-png "$OUT/full_diffusers.png" 2>/dev/null
    ;;
  *) echo "unknown mode" >&2; exit 2 ;;
esac
echo "{\"mode\":\"$MODE\",\"out\":\"$OUT\"}"
