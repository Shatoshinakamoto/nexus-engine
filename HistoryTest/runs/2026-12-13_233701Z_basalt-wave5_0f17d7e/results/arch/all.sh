#!/usr/bin/env bash
# Throwaway: rebuild, CLI matrix (3 reps), then LCB smoke-8 base vs MTP + chance on Qwen3.5-0.8B.
set -euo pipefail
cd [REDACTED:hostname]/nexus-engine
cargo build --release -p nexus-runtime --bin nexus-runtime > /tmp/bsl3_build.log 2>&1
/tmp/bsl3/cli.sh
m=[REDACTED:hostname]/models/qwen35-0.8b-gguf
/tmp/bslbench/run.sh bsl3-q35-base "$m" Qwen3.5-0.8B-Q8_0 [REDACTED:hostname]/lcb/smoke8.jsonl NEXUS_X=0
/tmp/bslbench/run.sh bsl3-q35-chance "$m" Qwen3.5-0.8B-Q8_0 [REDACTED:hostname]/lcb/smoke8.jsonl NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3 NEXUS_SPEC_POLICY=chance
/tmp/bslbench/run.sh bsl3-q35-k3 "$m" Qwen3.5-0.8B-Q8_0 [REDACTED:hostname]/lcb/smoke8.jsonl NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3
echo ALLDONE
