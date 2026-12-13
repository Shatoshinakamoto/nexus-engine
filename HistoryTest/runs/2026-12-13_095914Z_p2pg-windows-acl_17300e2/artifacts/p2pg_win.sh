#!/usr/bin/env bash
# Runs the nexus-p2pg checks for the Windows permission port: Windows-target clippy, Linux clippy, Linux tests.
set -euo pipefail
export CARGO_INCREMENTAL=0
echo "== clippy x86_64-pc-windows-gnu (nexus-p2pg, all targets, -D warnings)"
cargo clippy -q -p nexus-p2pg --target x86_64-pc-windows-gnu --all-targets -- -D warnings
echo "windows clippy: ok"
echo "== clippy linux"
cargo clippy -q -p nexus-p2pg --all-targets -- -D warnings
echo "linux clippy: ok"
echo "== tests"
cargo test -q -p nexus-p2pg 2>&1 | grep -E "test result|FAIL|panicked"
cargo test -q -p nexus-runtime --test p2pg_stage 2>&1 | grep -E "test result|FAIL|panicked"
