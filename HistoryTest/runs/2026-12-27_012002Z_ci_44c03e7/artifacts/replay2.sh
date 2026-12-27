#!/usr/bin/env bash
# replay2.sh -- the steps of replay.sh in four groups that don't depend on each other, side by side.
# Usage: VENV_PYTHON=... replay2.sh <worktree>. Prints every group's log and each step's exit code; exits 1 if any failed.
# Security: as replay.sh (lock files, no install scripts, writes only to the worktree and mktemp folders).
set -uo pipefail
cd "${1:?worktree path}" || exit 2
L="$(mktemp -d)"; export L
sed -n '/^export CARGO_PROFILE/,/^step npm-ci-ui/p' /tmp/shp-eng/replay.sh | sed '$d' > "$L/head"
group() { # group <name> <pattern of step names>: runs these steps of replay.sh in order
  { echo 'set -uo pipefail'; cat "$L/head"; grep -E "^step ($2) " /tmp/shp-eng/replay.sh
    echo 'for k in "${!rc[@]}"; do echo "$k: ${rc[$k]}"; done > "$L/'"$1"'.rc"'; } > "$L/$1.sh"
  bash "$L/$1.sh" > "$L/$1.log" 2>&1
}
step_names="$(grep -oE '^step [a-z0-9-]+' /tmp/shp-eng/replay.sh | cut -d' ' -f2)"
npm --prefix claude-ui ci --ignore-scripts --no-audit --no-fund > "$L/npm-ui.log" 2>&1; echo "npm-ci-ui: $?" > "$L/a.rc"
npm --prefix claude-rust ci --ignore-scripts --no-audit --no-fund > "$L/npm-rust.log" 2>&1; echo "npm-ci-rust: $?" >> "$L/a.rc"
group rust 'core-test|core-clippy' & group ui 'ui-typecheck|ui-test|ui-i18n|rust-scripts' &
group py 'coverage-audit|fourth-mode|compileall|e2e-structure|py-unittest|no-markers|docs-tests' & wait
group e2e 'e2e-tier-1|e2e-tier-2'   # alone: these start servers and measure times
for f in "$L"/*.log; do echo "=== group $(basename "$f" .log)"; cat "$f"; done
echo "=== summary"; cat "$L"/*.rc | sort
bad=0; for s in $step_names; do grep -qx "$s: 0" "$L"/*.rc -h || { echo "NOT PASSED: $s"; bad=1; }; done
rm -rf "$L"; exit "$bad"
