#!/usr/bin/env bash
# =============================================================================
# rtm4_nxm_card_cli.sh — RTM-4 / PRC-42 command-line check: model card embedded in a .nxm
# =============================================================================
# Purpose: runs the real binaries end to end on a synthetic model:
#   nexus-ollama synth -> nexus-fit --card model -> nexus-ollama compile-nxm --fit-card
#   -> nexus-fit --verify-card <file.nxm>; also checks that a .nxm without a card is reported as such.
# Usage:   tests/real/runtime/rtm4_nxm_card_cli.sh [BIN_DIR]   (default target/release)
# Exit:    0 all checks passed, 1 a check failed.
# Security: works only in a mktemp scratch folder that is removed on exit; no network; no secrets.
# =============================================================================
set -euo pipefail

BIN="${1:-target/release}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

"$BIN/nexus-ollama" synth --arch transformer --output "$WORK/m.gguf" >/dev/null
"$BIN/nexus-fit" --card model --model "$WORK/m.gguf" --out "$WORK/card.json"
echo "card: $(wc -c <"$WORK/card.json") bytes"

"$BIN/nexus-ollama" compile-nxm "$WORK/m.gguf" -o "$WORK/with.nxm" --policy q8_0 --fit-card "$WORK/card.json" >/dev/null
"$BIN/nexus-ollama" compile-nxm "$WORK/m.gguf" -o "$WORK/without.nxm" --policy q8_0 >/dev/null

echo "verify with card:"
"$BIN/nexus-fit" --verify-card "$WORK/with.nxm"

echo "verify without card (must fail):"
if "$BIN/nexus-fit" --verify-card "$WORK/without.nxm"; then
  echo "FAIL: a .nxm without a card verified"
  exit 1
fi

# A non-card JSON file must be refused by compile-nxm before anything is written.
echo '{"format":"other"}' >"$WORK/bad.json"
if "$BIN/nexus-ollama" compile-nxm "$WORK/m.gguf" -o "$WORK/bad.nxm" --policy q8_0 --fit-card "$WORK/bad.json" 2>/dev/null; then
  echo "FAIL: compile-nxm accepted a non-card"
  exit 1
fi
test ! -e "$WORK/bad.nxm"
echo "PASS: rtm4 nxm card cli (3 checks)"
