#!/usr/bin/env bash
# Shared-prefix attention tiles A/B (arena NX-15): prompt processing time of one long prompt (Qwen2.5-0.5B and
# SmolLM2-135M) and an 8-request batch sharing a ~1K-token system prompt (64 new tokens each), with
# NEXUS_ATTN_SHARED_TILES on (default) and 0, alternating, two rounds.
# Usage: scripts/real/shared_tiles_ab.sh MODELS_DIR
# Security: repo-built binaries, argument lists, local loopback server only (see the probe scripts); set -euo pipefail.
set -euo pipefail
models="$1"
prompt="$(head -c 6000 docs/features/serving-runtime.md) Summarise the text above in one sentence."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for m in qwen2.5-0.5b-instruct smollm2-135m-instruct; do
  target/release/nexus-ollama compile "$models/$m" --output "$tmp/$m.nexus" --policy f16 >/dev/null
done
for round in 1 2; do
  for tiles in 1 0; do
    for m in qwen2.5-0.5b-instruct smollm2-135m-instruct; do
      NEXUS_ATTN_SHARED_TILES="$tiles" target/release/nexus-runtime run "$tmp/$m.nexus" --prompt "$prompt" \
        --max-tokens 1 --temp 0 --json \
        | python3 -c "import json,sys;d=json.load(sys.stdin);print(json.dumps({'test':'prefill','model':'$m','tiles':$tiles,'round':$round,'prompt_tokens':d['prompt_tokens'],'ttft_ms':round(d['ttft_ms'])}))"
    done
    NEXUS_ATTN_SHARED_TILES="$tiles" AR06_MAX_TOKENS=64 python3 scripts/real/ar06_budget_probe.py \
      "$models/smollm2-135m-instruct" 8 65536 | python3 -c "import json,sys;d=json.loads(sys.stdin.read());print(json.dumps({'test':'batch8','tiles':$tiles,'round':$round,'wall_s':d['wall_s']}))"
  done
done
