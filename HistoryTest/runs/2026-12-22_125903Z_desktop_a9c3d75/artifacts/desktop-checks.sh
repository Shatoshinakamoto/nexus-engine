#!/usr/bin/env bash
# CSH-44 / CSH-45 desktop checks.
# Usage: bash desktop-checks.sh     (run from the nexus-engine repository root; takes no arguments)
# Needs the installed packages of claude-ui (npm ci). No network, no GPU.
set -euo pipefail
cd claude-ui
echo "== the Rust parity fixtures match what the TypeScript tables build now"
node_modules/.bin/tsx ../claude-rust/parity/generate-fixtures.ts --check
echo "== type check and production build"
npm run build
echo "== unit tests"
npm test
