#!/usr/bin/env bash
# rest.sh -- the desktop core tests again (the one failed step of the replay), then the Rust job's steps for the changed
# workspace crate: format, clippy with warnings as errors, and its tests.
# Security: builds and tests only; writes to the worktree's target folders.
set -uo pipefail; cd "$(git rev-parse --show-toplevel)"; bad=0
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=3
step() { local n="$1"; shift; if "$@"; then echo "$n: 0"; else echo "$n: FAILED"; bad=1; fi; }
step core-test bash -c 'cd claude-rust && cargo test --locked -q -p claude-rust-core --no-fail-fast 2>&1 | grep -vE "^\s*(Compiling|Running)" | grep -E "test result|panicked|FAILED|^error"; exit ${PIPESTATUS[0]}'
step fmt cargo fmt -- --check
step clippy cargo clippy --locked -q --workspace --all-targets -- -D warnings
step proxy-test bash -c 'cargo test --locked -q -p nexus-proxy --no-fail-fast 2>&1 | grep -E "test result|panicked|FAILED|^error"; exit ${PIPESTATUS[0]}'
exit $bad
