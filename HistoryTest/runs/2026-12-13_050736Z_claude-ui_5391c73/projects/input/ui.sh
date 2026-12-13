#!/bin/bash
# NTI-108 prove: claude-ui type check, unit tests and the browser smoke (built preview).
set -euo pipefail
cd /home/user/nexus-engine/claude-ui
export NODE_PATH=/opt/node-tools/node_modules
npx tsc --noEmit -p .
echo "tsc clean"
npm test 2>&1 | grep -E "^# (tests|pass|fail|skipped)"
npm run -s build >/dev/null
OUT=$(mktemp -d)
node tests/ui-smoke.mjs --out "$OUT" | tail -2
