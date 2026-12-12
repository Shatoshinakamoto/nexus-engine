#!/usr/bin/env bash
# =============================================================================
# File: tests/real/runtime/sdxl_speed_bench.sh  (TEST TOOLING, not shipped)
# Purpose: PRC-20 speed work. Times one guided SDXL U-Net pass (batch 2) and one VAE decode at SIDE x SIDE with
#          NEXUS's fast kernels on and off (NEXUS_SDXL_FAST_KERNELS=1/0), plus an optional pre-change build
#          (BASELINE_BIN = an sdxl_unet_profile binary built without gemm's x86-v4 feature; run with kernels off it
#          is the code path from before the speed work). Prints JSON lines per variant.
# Inputs: SDXL_DIR (local SDXL folder, read only), SIDE (default 512), REPS (default 2), BASELINE_BIN (optional).
# Security: local files only, no network; no shell evaluation of inputs (all variables quoted); fails on any error.
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BIN="$ROOT/target/release/examples/sdxl_unet_profile"
D="${SDXL_DIR:?set SDXL_DIR}"
SIDE="${SIDE:-512}"
REPS="${REPS:-2}"
run() { # label, binary, fast(0|1), extra k=v...
  local label="$1" bin="$2" fast="$3"; shift 3
  echo "== $label (NEXUS_SDXL_FAST_KERNELS=$fast)"
  NEXUS_SDXL_FAST_KERNELS="$fast" "$bin" "$D" "side=$SIDE" "reps=$REPS" "$@"
}
if [ -n "${BASELINE_BIN:-}" ]; then
  run "unet pre-change (no AVX-512 gemm, candle kernels)" "$BASELINE_BIN" 0 spans=1
  run "vae pre-change (no AVX-512 gemm, candle kernels)" "$BASELINE_BIN" 0 vae=1 spans=1
fi
run "unet now, kernels off (AVX-512 gemm only)" "$BIN" 0 spans=1
run "unet now, fast kernels" "$BIN" 1 spans=1
run "vae now, kernels off" "$BIN" 0 vae=1 spans=1
run "vae now, fast kernels" "$BIN" 1 vae=1 spans=1
