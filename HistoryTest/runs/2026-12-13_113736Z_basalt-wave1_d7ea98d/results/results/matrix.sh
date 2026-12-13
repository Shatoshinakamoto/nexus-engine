#!/usr/bin/env bash
set -euo pipefail
M=[REDACTED:hostname]/models/qwen2.5-coder-1.5b-instruct-gguf; N=qwen2.5-coder-1.5b-instruct-q8_0; P=[REDACTED:hostname]/lcb/smoke8.jsonl
for r in 1 2 3; do
  /tmp/bslbench/run.sh base_r$r $M $N $P NEXUS_MATVEC_POOL=spin
  /tmp/bslbench/run.sh lookup_r$r $M $N $P NEXUS_SPECULATIVE=prompt-lookup
  /tmp/bslbench/run.sh suffix_r$r $M $N $P NEXUS_SPECULATIVE=suffix
  /tmp/bslbench/run.sh suffixpol_r$r $M $N $P NEXUS_SPECULATIVE=suffix NEXUS_SPEC_POLICY=bucket
  /tmp/bslbench/run.sh epoch_r$r $M $N $P NEXUS_MATVEC_POOL=epoch
done
echo MATRIX_DONE
