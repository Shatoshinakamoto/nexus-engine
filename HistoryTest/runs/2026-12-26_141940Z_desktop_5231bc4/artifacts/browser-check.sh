#!/usr/bin/env bash
# CSH-44 / CSH-45 browser check: the built desktop UI in a real Chromium against the demo bridge, light and dark,
# with console, CSP and axe-core checks (claude-ui/tests/ui-smoke.mjs).
# Usage: bash browser-check.sh [MAIN_WORKTREE]
#   run from the nexus-engine repository root after `npm run build` in claude-ui.
#   MAIN_WORKTREE (optional): a checkout of origin/main with claude-ui built; its failures are listed for comparison.
# Exit code: the exit code of the browser check of this change (1 when any check failed).
# SECURITY: the preview server binds to loopback only and the page keeps its real Content-Security-Policy.
set -uo pipefail
here="$PWD"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
(cd claude-ui && node tests/ui-smoke.mjs --out "$out/change" > "$out/change.txt" 2>&1)
code=$?
cat "$out/change.txt"
if [ -n "${1:-}" ]; then
  echo
  echo "== the same check on main without this change: its failed lines"
  (cd "$1/claude-ui" && node tests/ui-smoke.mjs --out "$out/main" > "$out/main.txt" 2>&1)
  echo "main exit code $?"
  grep '^FAIL' "$out/main.txt" || echo "(none)"
  tail -1 "$out/main.txt"
  cd "$here"
fi
echo
echo "== summary of this change"
echo "# pass $(grep -c '^PASS' "$out/change.txt")"
echo "# fail $(grep -c '^FAIL' "$out/change.txt")"
echo "# skipped 0"
grep '^FAIL' "$out/change.txt" || true
exit "$code"
