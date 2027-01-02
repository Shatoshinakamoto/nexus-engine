#!/usr/bin/env bash
# replay3.sh -- rebuild the release programs the E2E tiers start, then run replay2.sh on <worktree>.
# Usage: VENV_PYTHON=... replay3.sh <worktree>. Security: as replay.sh (locked dependencies only).
set -euo pipefail
cd "${1:?worktree path}"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=3 CARGO_TERM_COLOR=never
cargo build --locked --release -p nexus-runtime -p nexus-proxy -p nexus-ollama -p nexus-ternary-kernels -p nexus-ir
bash /tmp/shp-eng/replay2.sh "$1"
