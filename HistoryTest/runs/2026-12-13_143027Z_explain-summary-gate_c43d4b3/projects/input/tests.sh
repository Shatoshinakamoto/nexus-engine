#!/bin/bash
# NTI-136: nexus-codescan (explain_view), claude-rust explain/summary/bridge tests, claude-ui tsc + tests + ui-smoke.
set -uo pipefail
cd /home/user/nexus-engine || exit 1
cargo test -q -p nexus-codescan 2>&1 | grep -E "test result" | head -1
(cd claude-rust && cargo test -q -p claude-rust-core --lib -- explain develop_checks develop_explain 2>&1 | grep -E "test result|FAILED")
cd claude-ui && export NODE_PATH=/opt/node-tools/node_modules
npx tsc --noEmit -p . && echo "tsc clean"
npm test 2>&1 | grep -E "^# (tests|pass|fail|skipped)"
npm run -s build >/dev/null && OUT=$(mktemp -d) && node tests/ui-smoke.mjs --out "$OUT" | tail -1
