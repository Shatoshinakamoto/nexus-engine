set -uo pipefail
rc=0
export CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
step() { echo "=== $*"; "$@" || { rc=1; echo "FAILED: $*"; }; }
cd claude-rust
step rustfmt --edition 2021 --check --config skip_children=true core/src/path_locks.rs core/src/task_budget.rs core/src/guards_cli.rs core/src/guards_bridge.rs core/tests/guard_rails_cli.rs
step cargo clippy --quiet --locked -p claude-rust-core --all-targets
step cargo test --locked -p claude-rust-core --no-fail-fast
cd ..
step python3 scripts/work_loop_e2e.py claude-rust/target/debug/nexus-develop
cd claude-ui
step npm run -s typecheck
step npm run -s check:i18n
step npm test
exit $rc
