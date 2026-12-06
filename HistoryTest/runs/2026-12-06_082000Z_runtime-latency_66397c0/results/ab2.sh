#!/usr/bin/env bash
set -euo pipefail
L=/home/user/tgt-new/release/examples/latency_lab
S=/home/user/fitmodels/smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf
Q=/home/user/fitmodels/qwen2.5-0.5b-instruct-gguf/qwen2.5-0.5b-instruct-q8_0.gguf
for r in 1 2 3 4; do
 for m in $S $Q; do tag=$(basename $m|cut -c1-5)
  echo "dec $tag old $(NEXUS_MATVEC_PARALLEL_MIN_ELEMS=524288 LAT_ONLY=decode $L $m 3 2>/dev/null)"
  echo "dec $tag new $(LAT_ONLY=decode $L $m 3 2>/dev/null)"
 done
done
# attention threshold on long-context decode: full lab rows decode_long
for r in 1 2; do for a in 262144 65536 16384; do for m in $S $Q; do tag=$(basename $m|cut -c1-5)
  echo "full $tag attn$a $(NEXUS_ATTN_PARALLEL_MIN_WORK=$a $L $m 1 2>/dev/null | python3 -c 'import sys,json;d=json.load(sys.stdin);print(json.dumps({k:v for k,v in d.items() if "token_ids" not in k}))')"
done; done; done
echo DONE
