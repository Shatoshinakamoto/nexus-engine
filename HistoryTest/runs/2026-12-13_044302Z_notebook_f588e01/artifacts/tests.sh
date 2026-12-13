#!/bin/bash
# NTI-107 tests: catdb notebook unit tests, runtime route test, claude-rust endpoint/parity, claude-ui catdb test.
set -euo pipefail
cargo test -j 4 -q -p nexus-catdb --lib notebook
cargo test -j 4 -q -p nexus-runtime --lib notebook_ops
cargo test -j 4 -q -p nexus-runtime --lib catdb_routes
( cd claude-rust && cargo test -j 4 -q -p claude-rust-core --test parity && cargo test -j 4 -q -p claude-rust-core --lib endpoints )
( cd claude-ui && npx tsx --test tests/catdb.test.ts && npx tsc --noEmit -p . )
