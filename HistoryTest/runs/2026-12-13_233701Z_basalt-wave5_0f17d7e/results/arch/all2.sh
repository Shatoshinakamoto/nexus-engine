#!/usr/bin/env bash
# Throwaway: rebuild (bin + BSL-17 example), CLI matrix, LCB MTP+chance rerun, then BSL-17 SmolVLM study.
set -euo pipefail
cd [REDACTED:hostname]/nexus-engine
cargo build --release -p nexus-runtime --bin nexus-runtime --example bsl17_media_reuse > /tmp/bsl3_build.log 2>&1
/tmp/bsl3/cli.sh
/tmp/bslbench/run.sh bsl3-q35-chance2 [REDACTED:hostname]/models/qwen35-0.8b-gguf Qwen3.5-0.8B-Q8_0 [REDACTED:hostname]/lcb/smoke8.jsonl NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3 NEXUS_SPEC_POLICY=chance
target/release/examples/bsl17_media_reuse [REDACTED:hostname]/models/smolvlm-256m-gguf/SmolVLM-256M-Instruct-Q8_0.gguf /tmp/bsl17/red_circle.png /tmp/bsl17/green_square.png 3 > /tmp/bsl17/study.txt 2> /tmp/bsl17/study.err
echo ALLDONE
