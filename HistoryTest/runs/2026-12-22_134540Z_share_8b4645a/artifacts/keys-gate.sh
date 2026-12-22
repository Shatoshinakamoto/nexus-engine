#!/usr/bin/env bash
# CSH-PC-3b gate on a real runtime: builds the two programs from the checked-out commit, then runs
# scripts/real/csh_keys_check.sh with them.
# Usage: bash keys-gate.sh          (run from the nexus-engine repository root; takes no arguments)
# Loopback port 18438 only; a private temporary folder; no GPU. See docs/commands/csh-keys-check.md.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo build -p nexus-runtime --bin nexus-runtime -p nexus-share --bin nexus-share
bash scripts/real/csh_keys_check.sh target/debug/nexus-runtime target/debug/nexus-share
