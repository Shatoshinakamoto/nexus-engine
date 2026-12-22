#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_value_real.sh
# Purpose: gate for the NBS-12 value view. Scores the signed result records of the real Qwen2.5-0.5B-Instruct
#          Q4_K_M run archived on 2026-12-21 (HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8: GSM8K, MATH-500,
#          BBH, IFEval, MMLU-Pro, each with signed usage facts) and checks that the report carries a value view
#          (median tokens per second, tokens per solved item, hardware class) whose score is the model's type score,
#          that no per-GiB figure is invented when the runs did not measure memory, and that the Markdown block shows
#          the value line. Reads the archive only as test input (development record; product code never does).
# Usage: from the repository root: bash scripts/real/nbs_value_real.sh
# Security: records are verified before scoring (CWE-347); temp folder from mktemp removed on exit; set -euo
#          pipefail. CWE-369 (no division without measured memory).
# Dependencies: bash, python3, target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
RUN="HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8/results"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
cp "$RUN"/record-*.json "$W/"
"$B" verify "$W"/record-*.json > /dev/null
"$B" score "$W" --rounds 0 > "$W/score.json"
MODEL="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["reports"][0]["model"])' "$W/score.json")"
"$B" block "$W" --model "$MODEL" --rounds 0 > "$W/block.md"
python3 -I - "$W" <<'PY'
import json, sys
w = sys.argv[1]
r = json.load(open(f"{w}/score.json"))["reports"]
assert len(r) == 1, len(r)
r = r[0]
v = r["value"]
best = max(r["types"], key=lambda t: t["score"])
assert v["score"] == best["score"] and v["signature"] == best["signature"], (v, best)
assert v["hardware"] == ["cpu-cloud"], v
assert 1 < v["tokens_per_second"] < 1000, v
assert v["tokens_per_solved"] and v["tokens_per_solved"] > 0, v
assert "score_per_gib" not in v and "peak_memory_mib" not in v, "memory was not measured in these runs"
md = open(f"{w}/block.md").read()
assert "Value: type score" in md and "tokens per second on cpu" in md, md
print(f"value view: {v['signature']} {v['score']}, {v['tokens_per_second']:.1f} tok/s, "
      f"{v['tokens_per_solved']:.0f} tokens per solved item, hardware {v['hardware']}")
PY
echo "NBS-12 value view gate: PASS"
