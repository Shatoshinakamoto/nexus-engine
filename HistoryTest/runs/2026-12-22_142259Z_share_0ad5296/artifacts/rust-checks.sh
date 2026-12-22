#!/usr/bin/env bash
# Rust checks for the second set of fixes from the PC check of the community hub (CSH-PC-3b fixes 3 to 5, CSH-59) and
# for the peer swarm folder of a desktop copy with its own data folder (SWM-20).
# Usage: bash rust-checks.sh        (run from the nexus-engine repository root; takes no arguments)
# Runs the unit tests of the crates this change touches and prints cargo's own output, checks that the Tauri app
# still compiles (nothing is started), then runs the format check and clippy. The compiler is the one that
# rust-toolchain.toml pins, the same as in the GitHub checks.
# Nothing is written outside the cargo target folders and the tests' own temporary folders. No network, no GPU.
# SECURITY: test keys are made in temporary folders by the tests themselves and removed; nothing here reads a real
# key folder or a real swarm folder.
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
echo "== compiler: the release that rust-toolchain.toml pins"
python3 -I scripts/rust_toolchain.py check
echo "== nexus-share and nexus-redact: all unit tests and the Kubo vectors (split models, encoders, fit reasons)"
cargo test --locked -p nexus-share -p nexus-redact
echo "== nexus-swarm: all unit tests (node key file, settings, swarm rules)"
cargo test --locked -p nexus-swarm
echo "== nexus-runtime: fit, publish, hub key and swarm routes, management-token scope"
cargo test --locked -p nexus-runtime --lib -- share_fit share_routes share_hub swarm_api swarm_node swarm_grants test_management_request_predicate_scope
echo "== nexus-runtime: egress surface audit"
cargo test --locked -p nexus-runtime --test egress_surface_audit
echo "== claude-rust core: launch plan, confirmations, supervisor, parity with TypeScript"
(cd claude-rust && cargo test --locked -p claude-rust-core)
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
echo "RUST-CHECKS-END"
