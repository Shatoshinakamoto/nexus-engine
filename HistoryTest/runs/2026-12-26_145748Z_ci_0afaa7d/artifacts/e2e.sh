#!/usr/bin/env bash
# End-to-end tiers 1 and 2 of the Actions workflow. Needs target/release programs, npm build and the Python packages of
# research/weight-compiler/requirements.lock.txt on PATH.
set -uo pipefail
r=0
for t in 1 2; do python3 tests/e2e/run_e2e.py --tier "$t" || r=1; done
exit "$r"
