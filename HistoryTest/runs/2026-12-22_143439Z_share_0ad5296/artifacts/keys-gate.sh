#!/usr/bin/env bash
# Gate on a real runtime for key folders, swarm folders and the hub key (CSH-PC-3b, SWM-20): builds the two programs
# from the checked-out commit, then runs scripts/real/csh_keys_check.sh with them.
# Usage: bash keys-gate.sh          (run from the nexus-engine repository root; takes no arguments)
# Loopback port 18438 only; a private temporary folder; the swarm network is kept off; no GPU.
# See docs/commands/csh-keys-check.md.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
T="${CARGO_TARGET_DIR:-target}"
cargo build --locked -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
bash scripts/real/csh_keys_check.sh "$T/debug/nexus-runtime" "$T/debug/nexus-share"
