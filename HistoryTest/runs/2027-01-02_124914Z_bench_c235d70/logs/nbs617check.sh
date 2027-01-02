#!/usr/bin/env bash
set -euo pipefail
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo metadata --locked --format-version 1 >/dev/null; echo "lock ok"
cargo fmt -- --check; echo "fmt ok"
cargo clippy -j2 -p nexus-bench -p nexus-distil -p nexus-runtime --all-targets -- -D warnings
cargo test -j2 -p nexus-bench -p nexus-distil --no-fail-fast
cargo test -j2 -p nexus-runtime --lib --test bench_swarm_lab
cargo build -j2 --release -p nexus-sheet -p nexus-bench
python3 -I scripts/cli_golden.py --bins target/release --only nexus-sheet --only nexus-bench
python3 -I scripts/mend_conflicts.py --check
python3 -I scripts/coverage-audit.py --check
python3 -I scripts/master-roadmap-inventory.py --check
python3 -I scripts/check_local_http.py
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/e2e/run_e2e.py --validate-suite
