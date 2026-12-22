#!/usr/bin/env bash
# Evidence run on the engine after merging main: planner unit tests, the live route test, clippy and format
# on the planner's targets, the script tests, the marker check, and end-to-end tiers 1 and 2.
# Needs the release binaries, the JavaScript build and the weight compiler's .venv, as the CI jobs prepare them.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
echo "== 1. planner unit tests (crates/nexus-runtime/src/media_plan.rs)"
cargo test --release -p nexus-runtime --lib media_plan 2>&1 | grep -E "^test |test result|^error"
echo "== 2. live HTTP test of POST /v1/nexus/media/plan"
cargo test --release -p nexus-runtime --test media_plan_route 2>&1 | grep -E "^test |test result|^error"
echo "== 3. clippy, warnings are errors (library, route test, probe example)"
cargo clippy -p nexus-runtime --lib --test media_plan_route --example media_plan_probe -- -D warnings -A unknown_lints 2>&1 | grep -E "^error|^warning|Finished"
echo "== 4. format check"
cargo fmt -- --check && echo "fmt: no differences"
echo "== 5. measuring and fit script tests, mender tests"
python3 -I -m unittest discover -s tests -p "test_media_plan_cells.py" 2>&1 | tail -3
python3 -I -m unittest discover -s tests -p "test_mend_conflicts.py" 2>&1 | tail -3
echo "== 6. no conflict markers in tracked files"
python3 -I scripts/mend_conflicts.py --check | tail -1
echo "== 7. docs coverage audit and roadmap census"
python3 -I scripts/coverage-audit.py --check | tail -1
python3 -I scripts/master-roadmap-inventory.py --check | tail -1
echo "== 8. end-to-end tiers 1 and 2"
export NEXUS_E2E_SCRATCH="${NEXUS_E2E_SCRATCH:-$(mktemp -d)}"
for tier in 1 2; do
  python3 tests/e2e/run_e2e.py --tier "${tier}" 2>&1 | grep -E "^\[FAIL\]|E2E Run Complete" | cut -c1-200
done
