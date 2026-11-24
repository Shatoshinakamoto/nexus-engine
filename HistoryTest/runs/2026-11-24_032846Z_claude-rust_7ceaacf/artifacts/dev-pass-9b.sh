#!/usr/bin/env bash
# Scratch script (not committed): development pass over the slow suites (builds and the three end-to-end tests) on
# the uncommitted fix. Logs and exit codes are kept for archiving. Argument lists only (CWE-78).
set -uo pipefail
S=/tmp/claude-0/-home-user/9bc49937-4c08-533c-a037-a59f4fa58757/scratchpad
D="$S/devruns-9b"
R=/home/user/nexus-engine
mkdir -p "$D"
step() { # name, folder, command...
  local name="$1" dir="$2"; shift 2
  local t0; t0=$(date -u +%FT%TZ)
  ( cd "$dir" && "$@" ) >"$D/$name.log" 2>&1
  local code=$?
  printf '%s %s start=%s end=%s exit=%s\n' "$name" "$dir" "$t0" "$(date -u +%FT%TZ)" "$code" >>"$D/status.txt"
}
: >"$D/status.txt"
UIOUT=$(mktemp -d "$S/ui-smoke-9b.XXXXXX")
step ui-contrast "$R/claude-ui" npm run contrast
step ui-smoke    "$R/claude-ui" node tests/ui-smoke.mjs --out "$UIOUT" --shots
step el-build    "$R/claude-electron" node scripts/build.mjs
ELOUT=$(su claude -s /bin/bash -c 'mktemp -d /tmp/nexus-smoke-out.XXXXXX')
step el-smoke    "$R" su claude -s /bin/bash -c "cd /home/user/nexus-engine/claude-electron && env -u NODE_OPTIONS xvfb-run -a node test/electron-smoke.mjs --out '$ELOUT'"
step rust-release "$R/claude-rust" cargo build -p claude-rust --release
for n in 1 2; do
  TOUT=$(su claude -s /bin/bash -c 'mktemp -d /tmp/nexus-tauri-e2e.XXXXXX')
  step "tauri-e2e-$n" "$R" su claude -s /bin/bash -c "cd /home/user/nexus-engine/claude-rust && xvfb-run -a -s '-screen 0 1440x900x24' dbus-run-session -- node tests/e2e/tauri-smoke.mjs --app target/release/claude-rust --out '$TOUT'"
done
echo done >>"$D/status.txt"
