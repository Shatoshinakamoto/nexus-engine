#!/usr/bin/env bash
# CSH-10 checks: desktop helpers + bridge paths, runtime search/listing lab, desktop core parity.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
(cd claude-ui && npx tsx --import ./tests/support/register.mjs --test tests/community-share.test.ts tests/share-preview.test.ts)
cargo test -p nexus-runtime --test share_community_lab
cargo test -p nexus-runtime --lib -- share_routes
(cd claude-rust && cargo test -p claude-rust-core --test parity)
