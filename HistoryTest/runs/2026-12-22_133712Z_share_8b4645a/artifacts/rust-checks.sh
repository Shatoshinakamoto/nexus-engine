#!/usr/bin/env bash
# CSH-PC-3b Rust checks (skills with Windows line endings; a separate data folder keeps its own publisher key).
# Usage: bash rust-checks.sh        (run from the nexus-engine repository root; takes no arguments)
# Runs the unit tests of the crates this change touches and prints cargo's own output, checks that the Tauri app
# still compiles, then runs the format check and clippy with Rust 1.100.1 (install it with
# `rustup toolchain install 1.100.1 --profile minimal -c clippy -c rustfmt`).
# Nothing is written outside the cargo target folders. No network, no GPU.
# SECURITY: test keys are made in temporary folders by the tests themselves and removed; nothing here reads a real
# key folder.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
echo "== nexus-share and nexus-redact: all unit tests and the Kubo vectors (line endings, byte order mark, signed bytes)"
cargo test -p nexus-share -p nexus-redact
echo "== nexus-runtime: publish route (key folder, pack lock), fit routes, management-token scope"
cargo test -p nexus-runtime --lib -- share_routes share_fit test_management_request_predicate_scope
echo "== nexus-runtime: egress surface audit"
cargo test -p nexus-runtime --test egress_surface_audit
echo "== claude-rust core: launch plan (key folder of a separate data folder), supervisor, parity with TypeScript"
(cd claude-rust && cargo test --locked -p claude-rust-core)
echo "== the Tauri app itself compiles with the new option (cargo check, nothing is started)"
(cd claude-rust && cargo check --locked -p claude-rust)
echo "== fmt and clippy as the GitHub checks run them: Rust 1.100.1, whole-workspace fmt check, warnings are errors"
# CSH_CLIPPY_TARGET: a separate target folder for the other compiler version, so the normal build cache is kept.
CT="${CSH_CLIPPY_TARGET:-target/clippy-ci}"
cargo +1.100.1 --version
cargo +1.100.1 fmt -- --check
# The changed crates are cleaned in that folder first, so that they are really checked again in this run.
CARGO_TARGET_DIR="$CT" cargo +1.100.1 clean -p nexus-share -p nexus-redact -p nexus-runtime
CARGO_TARGET_DIR="$CT" cargo +1.100.1 clippy -p nexus-share -p nexus-redact -p nexus-runtime --all-targets -- -D warnings
echo "RUST-CHECKS-END"
