#!/usr/bin/env bash
# Evidence run for LTX-E1..E5: planner unit tests, the live route test, and the fit script's tests.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
export CARGO_INCREMENTAL=0
echo "== 1. planner unit tests (crates/nexus-runtime/src/media_plan.rs)"
cargo test --release -p nexus-runtime --lib media_plan 2>&1 | grep -E "^test |test result|error|warning: unused" 
echo "== 2. live HTTP test of POST /v1/nexus/media/plan"
cargo test --release -p nexus-runtime --test media_plan_route 2>&1 | grep -E "^test |test result|error"
echo "== 3. measuring and fit script tests"
python3 -m unittest discover -s tests -p "test_media_plan_cells.py" 2>&1 | tail -4
