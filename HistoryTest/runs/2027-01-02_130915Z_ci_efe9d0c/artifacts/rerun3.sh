#!/usr/bin/env bash
# rerun3.sh -- rerun the three steps of replay.sh that failed on code: UI tests, core tests, core clippy.
# Usage: rerun3.sh <worktree>. Security: locked dependencies only; writes inside the worktree (CWE-829).
set -euo pipefail
cd "${1:?worktree path}"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=3 CARGO_TERM_COLOR=never
npm --prefix claude-ui run typecheck
npm --prefix claude-ui test
(cd claude-rust && cargo test --locked -p claude-rust-core)
(cd claude-rust && cargo clippy --locked -p claude-rust-core --all-targets)
