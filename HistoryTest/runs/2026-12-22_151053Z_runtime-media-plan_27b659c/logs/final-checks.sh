#!/usr/bin/env bash
# Last checks on the merged tree before the push: format, pinned toolchain, script tests, repository checks and
# end-to-end tiers 1 and 2 (release programs built from this tree's Rust code). CPU only, no network.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git log -1 --format="tree under test: %H"
cargo fmt -- --check && echo "fmt: no differences"
python3 -I scripts/rust_toolchain.py check | tail -1
python3 -I tests/test_media_plan_cells.py 2>&1 | tail -3
python3 -I tests/test_mend_conflicts.py 2>&1 | tail -3
python3 -I scripts/mend_conflicts.py --check | tail -1
python3 -I scripts/coverage-audit.py --check | tail -1
python3 -I scripts/master-roadmap-check.py | tail -1
python3 -I scripts/docs-tests.py | tail -5
export NEXUS_E2E_SCRATCH="${NEXUS_E2E_SCRATCH:-$(mktemp -d)}"
rc=0
for tier in 1 2; do
  python3 tests/e2e/run_e2e.py --tier "${tier}" 2>&1 | grep -E "^\[FAIL\]|E2E Run Complete" | cut -c1-300 | tee "/tmp/tier-${tier}.txt"
  grep -q "failed=0" "/tmp/tier-${tier}.txt" || rc=1
done
exit "${rc}"
