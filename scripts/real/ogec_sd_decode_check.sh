#!/usr/bin/env bash
# ogec_sd_decode_check.sh: OGEC-1b equality check (a development test, not shipped).
#
# Purpose: generate one real SD-Turbo picture twice, once with candle's full VAE
# decode (NEXUS_SD_DECODE=full) and once with NEXUS's banded decode (the
# default), and prove the two PNGs are byte-identical.
#
# Usage:   scripts/real/ogec_sd_decode_check.sh <sd-turbo-dir>
# Input:   <sd-turbo-dir>, a local folder with the SD-Turbo weights (trusted:
#          fetched and SHA-256-pinned by scripts/real/fetch_models.py).
# Output:  the two PNG SHA-256 sums and IDENTICAL, or a non-zero exit when the
#          files differ (cmp) or the test fails.
# Docs:    docs/commands/ogec-sd-decode-check.md
#
# SECURITY: set -euo pipefail stops on the first error and on unset variables;
# SECURITY: the temp folder comes from mktemp (no predictable path, CWE-377)
#           and is removed on every exit by the trap;
# SECURITY: the folder argument is quoted and only passed as an environment
#           value, never evaluated (CWE-78). No network access.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: $0 <sd-turbo-dir>" >&2
  exit 2
fi
sd_dir="$1"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

for m in full banded; do
  # Same seed, size and prompt as the ignored live test; only the decoder changes.
  NEXUS_SD_DECODE="$m" NEXUS_SD_DIR="$sd_dir" NEXUS_SD_SIZE=512 NEXUS_SD_OUT="$out/sd_$m.png" \
    cargo test --release -p nexus-runtime --lib -- --ignored live_generation_writes_a_png --nocapture 2>&1 \
    | grep -E "^(load|generate|pixel)|test result"
done
# Print sums without the random temp path.
sha256sum "$out/sd_full.png" "$out/sd_banded.png" | sed "s#$out/##"
cmp "$out/sd_full.png" "$out/sd_banded.png"
echo "IDENTICAL: banded decode gives the same PNG as the full decode"
