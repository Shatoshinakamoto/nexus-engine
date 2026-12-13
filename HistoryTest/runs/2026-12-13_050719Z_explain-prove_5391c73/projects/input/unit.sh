#!/bin/bash
# NTI-108 prove: claude-rust tests (explain_prove, explain_diff, the Develop bridge test with explainProve).
set -uo pipefail
cd /home/user/nexus-engine/claude-rust || exit 1
cargo test -p claude-rust-core --lib -- explain develop_checks 2>&1 | grep -E "^test |test result"
