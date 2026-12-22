#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_adapters_real.sh
# Purpose: real gate for plan row NBS-4 (text benchmark adapters, wave 1). Unit tests of the adapters, then for
#          GSM8K, MATH-500, BBH and IFEval: download the pinned sources, build items, build and verify a signed pack, run a
#          seeded subset against a real model on the native runtime, sign the result record and score it.
# Usage: from the repository root, with a model served by `nexus-runtime serve`:
#          NBS_ENDPOINT=http://127.0.0.1:11520 NBS_MODEL=<model id> NBS_MODEL_FILE=<path to the .gguf> \
#          [NBS_LIMIT=10] [NBS_ADAPTERS="gsm8k math-500 bbh ifeval mmlu-pro"] bash scripts/real/nbs_adapters_real.sh
#        Needs network access for the pinned downloads. Exit 0 = pass.
# Security: CWE-494 (pinned SHA-256 for every source file), CWE-347 (packs and results signed and verified),
#          CWE-532 (no API keys: the native runtime needs none). Temp files in mktemp, removed on exit;
#          set -euo pipefail; downloaded data parsed with python3 -I only.
# =============================================================================
set -euo pipefail
: "${NBS_ENDPOINT:?set NBS_ENDPOINT}" "${NBS_MODEL:?set NBS_MODEL}" "${NBS_MODEL_FILE:?set NBS_MODEL_FILE}"
LIMIT=${NBS_LIMIT:-10}
# MMLU-Pro is left out by default: its download is 121 rate-limited API pages. Add it with NBS_ADAPTERS.
ADAPTERS=${NBS_ADAPTERS:-gsm8k math-500 bbh ifeval}
python3 -I -m unittest discover -s scripts/bench
cargo build -q -p nexus-bench -p nexus-share
B=target/debug/nexus-bench; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
CID=$(target/debug/nexus-share cid "$NBS_MODEL_FILE" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["cid"])')
for ad in $ADAPTERS; do
  python3 -I scripts/bench/nbs_adapters.py fetch "$ad" --out-dir "$W/src/$ad" >/dev/null
  python3 -I scripts/bench/nbs_adapters.py items "$ad" --src "$W/src/$ad" --out-dir "$W/items/$ad" >/dev/null
  mkdir -p "$W/pack"
  $B pack build "$W/items/$ad/spec.json" --items "$W/items/$ad/items.jsonl" --out-dir "$W/pack/$ad" \
    --key-dir "$W/packkey" --pq >/dev/null
  python3 -I scripts/bench/nbs_adapters.py run --adapter "$ad" --pack "$W/pack/$ad" --endpoint "$NBS_ENDPOINT" \
    --model "$NBS_MODEL" --model-cid "$CID" --out-dir "$W/run/$ad" --limit "$LIMIT" --seed 1 \
    --hardware cpu-cloud --nexus-bench "$B" 2>/dev/null
  mkdir -p "$W/rec"
  $B sign-result "$W/run/$ad/result.unsigned.json" --key-dir "$W/provkey" --out "$W/rec/$ad.json" --pq >/dev/null
done
# A pack edited after signing must stop the run before any model call.
cp -r "$W/pack/gsm8k" "$W/bad"; sed -i '1s/"answer":"/"answer":"9/' "$W/bad/items.jsonl"
if python3 -I scripts/bench/nbs_adapters.py run --adapter gsm8k --pack "$W/bad" --endpoint "$NBS_ENDPOINT" \
  --model "$NBS_MODEL" --model-cid "$CID" --out-dir "$W/run/bad" --limit 1 --nexus-bench "$B" 2>/dev/null; then
  echo "run accepted a tampered pack"; exit 1
fi
test ! -e "$W/run/bad/samples.jsonl"
$B verify "$W/rec" --require-pq >/dev/null
$B score "$W/rec" --rounds 200 > "$W/score.json"
$B block "$W/rec" --model "$CID" > "$W/block.md"  # a file: `grep -q` would close a pipe while the tool still writes
grep -q "Speed and usage" "$W/block.md" || { echo "block lacks usage table"; exit 1; }
python3 -I - "$W/score.json" "$CID" "$LIMIT" "$ADAPTERS" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); cid = sys.argv[2]; n = int(sys.argv[3])
assert not s["refused"], s["refused"]
(r,) = s["reports"]
assert r["model"] == cid, r["model"]
by = {b["benchmark"]: b for b in r["benchmarks"]}
assert set(by) == set(sys.argv[4].split()), by.keys()
for b in by.values():
    assert b["provenance"] == "N1", b
    # NBS-12: every network result carries signed speed and usage facts, shown beside the score.
    u = b["usage"]
    assert u["hardware"] == "cpu-cloud" and u["wall_seconds"] > 0 and u["tokens_per_item"] > 0, u
t = {x["signature"]: x for x in r["types"]}["t2t"]
print("adapters gate:", {k: v.get("value_micro", v.get("value")) for k, v in by.items()}, "t2t", t["score"],
      "coverage", t["coverage_milli"], "provisional", t["provisional"])
PY
echo "Benchmark adapters real gate: PASS"
