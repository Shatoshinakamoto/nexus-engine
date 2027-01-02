#!/usr/bin/env bash
# rerun4.sh -- the one core test that failed, then the core clippy step. Usage: rerun4.sh <worktree>.
set -euo pipefail
cd "${1:?worktree path}/claude-rust"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=3 CARGO_TERM_COLOR=never
cargo test --locked -p claude-rust-core --lib pause_stops_a_run_on_its_way
cargo clippy --locked -p claude-rust-core --all-targets
