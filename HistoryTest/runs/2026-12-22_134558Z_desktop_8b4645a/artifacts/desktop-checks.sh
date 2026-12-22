#!/usr/bin/env bash
# CSH-PC-3b desktop checks (the launch plan in TypeScript and its parity fixtures).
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
