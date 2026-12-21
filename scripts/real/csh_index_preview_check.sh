#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/csh_index_preview_check.sh
# Purpose: local gate for community sharing hub rows CSH-8 (listing index, search, signed snapshots), CSH-9 (README
#          preview + desktop card helpers) and the CSH-11 search commands: fmt, clippy, unit tests, the claude-ui
#          helper tests and typecheck, then a real end-to-end CLI run (pack with a hybrid signature, index, search,
#          snapshot, merge into a second index, install, preview, hostile filter refused).
# Usage: run from the repository root: bash scripts/real/csh_index_preview_check.sh (needs `npm --prefix claude-ui
#          ci --ignore-scripts` once). Exit 0 = pass.
# Security: CWE-89/74 (hostile search text and filters must be refused or inert), CWE-276 (index file must be
#          0600), CWE-345/347 (only verified manifests and pages are stored; --require-pq). Temp files in mktemp,
#          removed on exit; set -euo pipefail; no network access.
# =============================================================================
set -euo pipefail
cargo fmt -p nexus-share -- --check
cargo clippy -p nexus-share --all-targets -- -D warnings
cargo test -p nexus-share
npx --prefix claude-ui tsx --import ./claude-ui/tests/support/register.mjs --test claude-ui/tests/share-preview.test.ts
(cd claude-ui && npm run typecheck)
B=target/debug/nexus-share; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/src"; printf '# SQL persona\n\n![x](https://t.example/p.png) <script>x</script>\n' > "$W/src/README.md"; printf 'You write careful SQL.\n' > "$W/src/prompt.md"
$B pack "$W/src" --out "$W/pkg" --kind prompt --name sql-persona --version 1.0.0 --title "SQL persona" --summary "Writes careful SQL." --licence Apache-2.0 --key-dir "$W/key" --category prompts/coding --tag sql --readme README.md --pq
$B index-add "$W/pkg/manifest.json" --index "$W/ix.sqlite" --require-pq
$B search "careful sq" --index "$W/ix.sqlite" --kind prompt --pq-only | grep -q sql-persona
test "$(stat -c %a "$W/ix.sqlite")" = 600
$B snapshot --index "$W/ix.sqlite" --key-dir "$W/key2" --out "$W/snap"
$B index-merge "$W/snap/page-0001.json" --index "$W/ix2.sqlite" | grep -q '"added": 1'
$B search --index "$W/ix2.sqlite" --category prompts | grep -q sql-persona
$B install "$W/pkg" --to "$W/inst" >/dev/null
$B preview --manifest "$W/pkg/manifest.json" --content "$W/inst" | grep -q '<script>'
if $B search '" OR 1=1 --' --index "$W/ix.sqlite" --category 'prompts/%' 2>/dev/null; then echo "bad category accepted"; exit 1; fi
echo "CLI end-to-end: PASS"
