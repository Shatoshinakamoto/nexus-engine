#!/usr/bin/env bash
# Child-safety false-flag census: every child-safety text layer and the gate (broad screen on/off) over a benign
# corpus (SQuAD, HotpotQA, repository code/docs, the Gemini CLI system prompt). Writes counts and flagged row ids
# (never text) to $1/census.json.
set -euo pipefail
cd /home/user/nexus-engine
export NEXUS_CS_CORPUS=/tmp/ntiwork/cs/corpus.jsonl
export NEXUS_CS_REPORT="$1/census.json"
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -q -p nexus-runtime --lib -- --ignored --nocapture --test-threads=1 child_safety_false_flag_census
