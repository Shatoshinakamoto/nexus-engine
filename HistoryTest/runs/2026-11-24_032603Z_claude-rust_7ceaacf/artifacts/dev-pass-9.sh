#!/usr/bin/env bash
# Scratch script (not committed): one development pass over the quick suites on the uncommitted fix, each with its
# own log and exit code, so the runs can be archived afterwards. No shell is built from data (CWE-78).
set -uo pipefail
S=/tmp/claude-0/-home-user/9bc49937-4c08-533c-a037-a59f4fa58757/scratchpad
D="$S/devruns-9"
R=/home/user/nexus-engine
step() { # name, folder, command...
  local name="$1" dir="$2"; shift 2
  local t0; t0=$(date -u +%FT%TZ)
  ( cd "$dir" && "$@" ) >"$D/$name.log" 2>&1
  local code=$?
  printf '%s %s start=%s end=%s exit=%s\n' "$name" "$dir" "$t0" "$(date -u +%FT%TZ)" "$code" >>"$D/status.txt"
}
: >"$D/status.txt"
step ui-unit        "$R/claude-ui"       npm test
step ui-build       "$R/claude-ui"       npm run build
step el-typecheck   "$R/claude-electron" npm run typecheck
step el-unit        "$R/claude-electron" npm test
step rust-fmt       "$R/claude-rust"     cargo fmt --all --check
step rust-clippy    "$R/claude-rust"     cargo clippy --workspace --all-targets -- -D warnings
step rust-core      "$R/claude-rust"     cargo test -p claude-rust-core --lib
step rust-parity    "$R/claude-rust"     cargo test -p claude-rust-core --test parity
step rust-fixtures  "$R"                 claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check
step rust-app       "$R/claude-rust"     cargo test -p claude-rust
echo done >>"$D/status.txt"
