#!/usr/bin/env bash
# Gate on a real runtime for the fit check (CSH-44, CSH-59): split models, picture encoders, adapters.
# Usage: bash fit-gate.sh GGUF_HEAD WIDTH   (run from the nexus-engine repository root)
#   GGUF_HEAD  the first part of a real model file (metadata and tensor table are enough)
#   WIDTH      the model's hidden size, a whole number
# Loopback port 18437 only; a private temporary folder; no model is run; no GPU. See docs/commands/csh-fit-check.md.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
T="${CARGO_TARGET_DIR:-target}"
cargo build --locked -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
bash scripts/real/csh_fit_check.sh "$T/debug/nexus-runtime" "$T/debug/nexus-share" "$1" "$2"
