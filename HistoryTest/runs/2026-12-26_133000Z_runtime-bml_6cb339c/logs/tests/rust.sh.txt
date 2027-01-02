#!/usr/bin/env bash
# Throwaway: the Rust steps of the Actions job "rust" before the tests, on the merged tree.
set -uo pipefail
cd /home/user/wt-rustpin
export CARGO_TARGET_DIR=/home/user/nexus-engine/target CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
D=/tmp/bml13/replay2
step() { local n=$1; shift; local t=$SECONDS; "$@" > "$D/$n.log" 2>&1; echo "$n exit $? $((SECONDS-t))s" | tee -a "$D/rust.out"; }
: > "$D/rust.out"
step metadata cargo metadata --locked --format-version 1 --no-deps
step fmt cargo fmt -- --check
step clippy cargo clippy --workspace --all-targets --locked -- -D warnings
step release cargo build --release --workspace --locked
echo done >> "$D/rust.out"
