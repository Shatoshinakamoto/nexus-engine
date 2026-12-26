#!/usr/bin/env bash
# replay.sh -- local replay of the nexus-engine CI jobs that a change limited to claude-rust/, claude-ui/ and docs/
# can affect (.github/workflows/ci.yml, read 2026-12-22): `desktop` (complete), the two python steps of `js`,
# `e2e-validate` (without the converter venv unless VENV is given) and E2E tiers 1 and 2.
# Not replayed here, with the reason: `rust`, `fuzz`, `bridge-integration`, E2E tiers 3 and 4, `container-smoke`
# build the root workspace (crates/, packages/), which such a change does not touch; `windows-build` needs Windows.
#
# Usage: replay.sh <worktree of nexus-engine>. Each step's exit code is printed; the script exits 1 if any failed.
# Security: read-only on the network except npm ci (lock files with integrity hashes, --ignore-scripts, CWE-829);
# writes only inside the worktree and mktemp folders; no secrets are read or printed (CWE-532).
set -uo pipefail
cd "${1:?worktree path}" || exit 2
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_TERM_COLOR=never
NEXUS_E2E_SCRATCH="$(mktemp -d)"; export NEXUS_E2E_SCRATCH
declare -A rc
step() { # step <name> <command...>: runs one CI step, prints its output and remembers its exit code
  local name="$1"; shift
  echo "=== step: $name"
  local t0=$SECONDS
  "$@"; rc[$name]=$?
  echo "=== step: $name exit ${rc[$name]} after $((SECONDS - t0)) s"
}
changed_rust_format() { # rustfmt only on files this change touches (main has older unformatted files in this crate)
  local base files
  base="$(git merge-base HEAD origin/main)"
  files="$(git diff --name-only --diff-filter=AM "$base" -- 'claude-rust/*.rs'; git ls-files --others --exclude-standard -- 'claude-rust/*.rs')"
  [ -z "$files" ] && { echo "no Rust file changed"; return 0; }
  # shellcheck disable=SC2086 -- repository paths without spaces
  rustfmt --edition 2021 --check --config skip_children=true $files 2>/dev/null || rustfmt --edition 2021 --check $files
}
step npm-ci-ui      npm --prefix claude-ui ci --ignore-scripts --no-audit --no-fund
step npm-ci-rust    npm --prefix claude-rust ci --ignore-scripts --no-audit --no-fund
step ui-typecheck   npm --prefix claude-ui run typecheck
step ui-test        npm --prefix claude-ui test
step ui-i18n        npm --prefix claude-ui run check:i18n
step rust-scripts   npm --prefix claude-rust test
step core-test      bash -c 'cd claude-rust && cargo test --locked -p claude-rust-core'
step core-clippy    bash -c 'cd claude-rust && cargo clippy --locked -p claude-rust-core --all-targets'
step coverage-audit python3 scripts/coverage-audit.py --check
step fourth-mode    python3 scripts/verify-fourth-mode-checklist.py
step compileall     python3 -m compileall -q tests/e2e research/weight-compiler scripts
step e2e-structure  python3 tests/e2e/run_e2e.py --validate-suite
step py-unittest    "${VENV_PYTHON:-python3}" -m unittest discover -s tests -p 'test_*.py'
step no-markers     python3 -I scripts/mend_conflicts.py --check
step e2e-tier-1     "${VENV_PYTHON:-python3}" tests/e2e/run_e2e.py --tier 1
step e2e-tier-2     "${VENV_PYTHON:-python3}" tests/e2e/run_e2e.py --tier 2
step docs-tests     python3 scripts/docs-tests.py
rm -rf "$NEXUS_E2E_SCRATCH"
echo "=== summary"
bad=0
for k in "${!rc[@]}"; do echo "$k: ${rc[$k]}"; [ "${rc[$k]}" = 0 ] || bad=1; done | sort
for k in "${!rc[@]}"; do [ "${rc[$k]}" = 0 ] || bad=1; done
exit "$bad"
