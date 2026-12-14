#!/usr/bin/env bash
# =============================================================================
# prc41_verify_pc_cards.sh — RTM-4 / PRC-41: fit cards made on another machine verify here
# =============================================================================
# Purpose: runs `nexus-fit --verify-card` on every *.json card in CARD_DIR (made and signed on the owner's PC),
#          checks the signer key id is the expected one, and checks that a copy with one changed number is refused.
# Usage:   tests/real/runtime/prc41_verify_pc_cards.sh CARD_DIR EXPECTED_KEY_ID [BIN_DIR]
# Exit:    0 all cards valid + signed by the expected key + tampered copies refused; 1 otherwise.
# Security: read-only on CARD_DIR; tampered copies go to a mktemp folder removed on exit; cards are data (never run).
# =============================================================================
set -euo pipefail

DIR="$1"
KEY="$2"
BIN="${3:-target/release}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
n=0
for card in "$DIR"/*.json; do
  name="$(basename "$card")"
  out="$("$BIN/nexus-fit" --verify-card "$card")"
  echo "$name: $out"
  case "$out" in
    *"signed by key $KEY"*) ;;
    *) echo "FAIL: $name not signed by $KEY"; exit 1 ;;
  esac
  # Change one digit of created_at; the signature must no longer verify.
  python3 -I - "$card" "$WORK/$name" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
c["created_at"] += 1
json.dump(c, open(sys.argv[2], "w"))
PY
  if "$BIN/nexus-fit" --verify-card "$WORK/$name" 2>"$WORK/err.txt"; then
    echo "FAIL: tampered $name verified"; exit 1
  fi
  echo "tampered $name: refused ($(cat "$WORK/err.txt"))"
  n=$((n + 1))
done
test "$n" -gt 0
echo "PASS: $n PC-made cards verify in the cloud; $n tampered copies refused"
