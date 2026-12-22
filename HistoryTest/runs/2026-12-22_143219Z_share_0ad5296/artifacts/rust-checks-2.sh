#!/usr/bin/env bash
# The three Rust checks that the run 2026-12-22_142259Z_share_0ad5296 did not finish: the Tauri app compiles, the
# whole-workspace format check, and clippy. That run stopped at the compile check because the web page the app embeds
# (claude-ui/dist) had not been built in this checkout; the desktop checks build it.
# Usage: bash rust-checks-2.sh        (run from the nexus-engine repository root; takes no arguments)
# Needs claude-ui/dist (npm --prefix claude-ui run build). Nothing is started, no network, no GPU.
# Nothing is written outside the cargo target folders.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
echo "== compiler: the release that rust-toolchain.toml pins"
python3 -I scripts/rust_toolchain.py check
echo "== the web page the app embeds is built"
test -f claude-ui/dist/index.html
echo "== the Tauri app itself compiles (cargo check, nothing is started)"
(cd claude-rust && cargo check --locked -p claude-rust)
echo "== whole-workspace format check, as in the GitHub checks"
cargo fmt -- --check
echo "== clippy for the changed crates and the two that use nexus-share; warnings are errors"
# CSH_CLIPPY_TARGET: a separate target folder, so that the test build cache is kept.
CT="${CSH_CLIPPY_TARGET:-target/clippy-ci}"
# The changed crates are cleaned in that folder first, so that they are really checked again in this run.
CARGO_TARGET_DIR="$CT" cargo clean -p nexus-share -p nexus-swarm -p nexus-runtime
CARGO_TARGET_DIR="$CT" cargo clippy --locked -p nexus-share -p nexus-redact -p nexus-swarm -p nexus-runtime -p nexus-bench -p nexus-distil --all-targets -- -D warnings
echo "RUST-CHECKS-2-END"
