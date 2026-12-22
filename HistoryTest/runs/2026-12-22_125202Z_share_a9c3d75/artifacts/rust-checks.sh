#!/usr/bin/env bash
# CSH-44 / CSH-45 Rust checks (fit grades and the full search in the desktop).
# Usage: bash rust-checks.sh        (run from the nexus-engine repository root; takes no arguments)
# Runs the unit tests of the crates this change touches and prints cargo's own output, then the format check and
# clippy with Rust 1.100.1 (install it with `rustup toolchain install 1.100.1 --profile minimal -c clippy -c rustfmt`).
# Nothing is written outside the cargo target folders. No network, no GPU.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
echo "== nexus-share: all unit tests and the Kubo vectors"
cargo test -p nexus-share
echo "== nexus-runtime: fit routes, search filters, management-token scope of the new route"
cargo test -p nexus-runtime --lib -- share_fit share_routes test_management_request_predicate_scope
echo "== nexus-runtime: egress surface audit (the new file has no network I/O)"
cargo test -p nexus-runtime --test egress_surface_audit
echo "== claude-rust core: bridge tables, and parity with the TypeScript tables"
(cd claude-rust && cargo test -p claude-rust-core)
echo "== fmt and clippy as the GitHub checks run them: Rust 1.100.1, whole-workspace fmt check, warnings are errors"
# CSH_CLIPPY_TARGET: a separate target folder for the other compiler version, so the normal build cache is kept.
CT="${CSH_CLIPPY_TARGET:-target/clippy-ci}"
cargo +1.100.1 --version
cargo +1.100.1 fmt -- --check
# The two changed crates are cleaned in that folder first, so that they are really checked again in this run.
CARGO_TARGET_DIR="$CT" cargo +1.100.1 clean -p nexus-share -p nexus-runtime
CARGO_TARGET_DIR="$CT" cargo +1.100.1 clippy -p nexus-share -p nexus-runtime --all-targets -- -D warnings
echo "RUST-CHECKS-END"
