#!/bin/bash
# =============================================================================
# File: scripts/research/nti78_cli_smoke.sh
# Purpose: NTI-78 smoke check of the `nexus-browse --approval-pipe` flag surface, without starting a browser:
#          the flag is listed, it cannot be combined with --deny-all, and a task given as --task=VALUE that starts
#          with "-" stays a value (the desktop passes every value as --flag=value).
# Inputs:  $1 = absolute path of a built nexus-browse. Outputs: PASS/FAIL lines; exit 0 only when all pass.
# Security: runs only the given binary with fixed arguments; Chromium is a path that does not exist, so no
#           browser and no network are used (CWE-88 argument-injection check). Scratch files go to a mktemp dir.
# Dependencies: bash, grep.
# =============================================================================
set -euo pipefail
B="${1:?usage: nti78_cli_smoke.sh /abs/path/nexus-browse}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0
check() {
  if eval "$2"; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1"; fail=$((fail + 1)); fi
}
"$B" --help >"$tmp/help.txt" 2>&1 || true
check "help lists --approval-pipe" "grep -q -- '--approval-pipe' '$tmp/help.txt'"
rc=0
"$B" --approval-pipe --deny-all --task x --allow a.example --model m --chromium /nonexistent >/dev/null 2>&1 || rc=$?
check "--approval-pipe with --deny-all is refused (exit 2)" "[ $rc -eq 2 ]"
rc=0
"$B" --approval-pipe --task=--deny-all --allow=a.example --model=m --chromium=/nonexistent --max-steps=1 \
  >"$tmp/value.txt" 2>&1 || rc=$?
check "--task=--deny-all is a value, not a flag" "! grep -q 'unexpected argument' '$tmp/value.txt' && [ $rc -ne 2 ]"
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
