#!/usr/bin/env bash
# The quick checks of .github/workflows/ci.yml, run on this computer. Usage: bash local-checks.sh (repository root).
set -euo pipefail
python3 -m compileall -q tests/e2e research/weight-compiler scripts
cargo fmt -- --check
cargo metadata --locked --format-version 1 > /dev/null
python3 -I scripts/verify-fourth-mode-checklist.py
python3 -I scripts/coverage-audit.py --check
python3 -I scripts/master-roadmap-check.py
python3 -I scripts/mend_conflicts.py --check
python3 -I scripts/docs-tests.py
python3 -m unittest discover -s tests
npm --prefix claude-rust test
