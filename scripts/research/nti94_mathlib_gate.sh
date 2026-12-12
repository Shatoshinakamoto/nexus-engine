#!/usr/bin/env bash
# =============================================================================
# File: scripts/research/nti94_mathlib_gate.sh
# Scope: NTI-94 gate (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): a Mathlib-based sample proof checked by
#        `nexus lean check --lake-project`, and the same refusals as without Mathlib (sorry, weaker statement).
# Inputs: NEXUS_BIN (nexus binary), LEAN (lean 4 binary matching the project), LAKE_PROJECT (absolute folder of a
#         built Lake project that requires Mathlib, e.g. after `lake exe cache get`). Fixtures: tests/fixtures/nti94.
# Security: runs only the nexus binary with fixed arguments; every solution compiles in the sandbox (default
#           --sandbox on); Lake is never run by this script or by nexus. set -euo pipefail, quoted variables.
# =============================================================================
set -euo pipefail
: "${NEXUS_BIN:?set NEXUS_BIN}" "${LEAN:?set LEAN}" "${LAKE_PROJECT:?set LAKE_PROJECT}"
F="$(cd "$(dirname "$0")/../../tests/fixtures/nti94" && pwd)"
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }
check() { "$NEXUS_BIN" lean check --challenge "$F/challenge.lean" --solution "$F/$1" --lean "$LEAN" \
  --lake-project "$LAKE_PROJECT" --no-evidence --timeout 1800 2>&1 || true; }
out="$(check solution.lean)"
grep -q '"passed": true' <<<"$out" && ok "Mathlib sample proof accepted ($(grep -o 'lnr_[0-9a-f]*' <<<"$out"))" || { bad "Mathlib sample proof"; echo "$out"; }
out="$(check solution-sorry.lean)"
grep -q 'nonstandard-axiom sq_nonneg'"'"' sorryAx' <<<"$out" && ok "sorry refused with Mathlib loaded" || { bad "sorry"; echo "$out"; }
out="$(check solution-weaker.lean)"
grep -q "statement-differs sq_nonneg'" <<<"$out" && ok "weaker statement refused" || { bad "weaker statement"; echo "$out"; }
out="$("$NEXUS_BIN" lean check --challenge "$F/challenge.lean" --solution "$F/solution.lean" --lean "$LEAN" --lake-project relative/dir 2>&1 || true)"
grep -q "absolute folder" <<<"$out" && ok "relative --lake-project refused" || { bad "relative project"; echo "$out"; }
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
