#!/usr/bin/env bash
# Desktop checks for the second set of hub fixes: launch plan in TypeScript, parity fixtures, the shared screens.
# Usage: bash desktop-checks.sh     (run from the nexus-engine repository root; takes no arguments)
# Needs the installed packages of claude-ui (npm ci). No network, no GPU.
set -euo pipefail
cd claude-ui
echo "== the Rust parity fixtures match what the TypeScript tables build now"
node_modules/.bin/tsx ../claude-rust/parity/generate-fixtures.ts --check
echo "== type check and production build"
npm run build
echo "== translation keys"
npm run check:i18n
echo "== unit tests"
npm test
