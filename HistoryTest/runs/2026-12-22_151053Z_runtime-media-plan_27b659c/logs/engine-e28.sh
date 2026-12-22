#!/usr/bin/env bash
# Evidence run for LTX-E28..E30 on the engine after merging main: the crate's library tests, the live plan route,
# one real SD-Turbo request through the planner hook, format check, script tests, repository checks and
# end-to-end tiers 1 and 2. Needs the release binaries, the JavaScript build, the weight compiler's .venv and
# NEXUS_REAL_SD_TURBO_DIR (a folder made by scripts/real/fetch_models.py). CPU only, no network.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
: "${NEXUS_REAL_SD_TURBO_DIR:?folder of the SD-Turbo model}"
export CARGO_INCREMENTAL=0
echo "== 1. all library tests of nexus-runtime (release)"
env -u NEXUS_REAL_SD_TURBO_DIR cargo test --release --locked -p nexus-runtime --lib 2>&1 | grep -E "FAILED|panicked|test result|^error" || true
echo "== 2. planner, hook, loader and attention tests by name"
env -u NEXUS_REAL_SD_TURBO_DIR cargo test --release --locked -p nexus-runtime --lib -- media_plan sd_blocks image_diffusion_candle image_produce 2>&1 | grep -E "^test |test result|^error"
echo "== 3. one real SD-Turbo request, planner hook against the plain path"
cargo test --release --locked -p nexus-runtime --lib -- --nocapture real_turbo_request_runs_through_the_plan_hook 2>&1 | grep -vE "Compiling|Finished|Running" | tail -20
echo "== 4. live HTTP test of POST /v1/nexus/media/plan"
cargo test --release --locked -p nexus-runtime --test media_plan_route 2>&1 | grep -E "^test |test result|^error"
echo "== 5. format check and pinned toolchain"
cargo fmt -- --check && echo "fmt: no differences"
python3 -I scripts/rust_toolchain.py check | tail -1
echo "== 6. measuring and fit script tests, mender tests"
python3 -I tests/test_media_plan_cells.py 2>&1 | tail -3
python3 -I tests/test_mend_conflicts.py 2>&1 | tail -3
echo "== 7. conflict markers, coverage audit, roadmap census, documentation tests"
python3 -I scripts/mend_conflicts.py --check | tail -1
python3 -I scripts/coverage-audit.py --check | tail -1
python3 -I scripts/master-roadmap-check.py | tail -1
python3 -I scripts/docs-tests.py | tail -2
echo "== 8. end-to-end tiers 1 and 2"
export NEXUS_E2E_SCRATCH="${NEXUS_E2E_SCRATCH:-$(mktemp -d)}"
for tier in 1 2; do
  python3 tests/e2e/run_e2e.py --tier "${tier}" 2>&1 | grep -E "^\[FAIL\]|E2E Run Complete" | cut -c1-200
done
