#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_export_real.sh
# Purpose: gate for the NBS-26 scores export (`nexus-bench export` -> `nexus-bench-scores-v1`). Imports live Epoch AI
#          data and the reviewed DeepSeek-R1 vendor card, adds the signed records of the real 2026-12-21
#          Qwen2.5-0.5B network run (archived evidence, test input only), exports, and checks that:
#            - every scored model is in the export (the strict reader is unit-tested in export.rs);
#            - the export's numbers equal `nexus-bench score` for a sample of models (all-evidence view);
#            - the network-only Universal Score is never present for a model with imports only;
#            - the Qwen run (network evidence) carries tokens per second from its usage facts;
#            - export refuses to overwrite an existing file.
# Usage: from the repository root: [NBS_SRC_DIR=DIR] bash scripts/real/nbs_export_real.sh (network access to epoch.ai, huggingface.co).
# Security: downloads via the fixed/reviewed-URL fetchers (size caps); mktemp folder removed on exit;
#          set -euo pipefail. CWE-20 (strict read-back), CWE-345 (only verified records are scored).
# Dependencies: bash, python3, target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
MAP="$PWD/crates/nexus-bench/data/vendor-maps/deepseek-r1-readme.json"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
# NBS_SRC_DIR (optional): reuse an earlier real download (folder epoch/ from nbs_fetch_sources.py). Several gates in a
# row otherwise fetch the same file each time and the site answers 429.
if [ -n "${NBS_SRC_DIR:-}" ] && [ -d "$NBS_SRC_DIR/epoch" ]; then
  mkdir -p "$W/src"; cp -r "$NBS_SRC_DIR/epoch" "$W/src/epoch"; echo "source epoch: reused from NBS_SRC_DIR"
else
  python3 -I scripts/research/nbs_fetch_sources.py --out "$W/src" --source epoch >/dev/null
fi
python3 -I scripts/research/nbs_fetch_vendor.py --map "$MAP" --out "$W/page" >/dev/null
"$B" import epoch "$W/src/epoch" --key-dir "$W/key" --out-dir "$W/rec/epoch" >/dev/null
"$B" import vendor "$W/page/deepseek-r1-readme.page" --map "$MAP" --key-dir "$W/key" --out-dir "$W/rec/vendor" >/dev/null
mkdir -p "$W/rec/net"; cp HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8/results/record-*.json "$W/rec/net/"
"$B" export "$W/rec/epoch" "$W/rec/vendor" "$W/rec/net" --out "$W/scores.json" > "$W/export.json"
if "$B" export "$W/rec/net" --out "$W/scores.json" 2>/dev/null; then echo "overwrote an existing file"; exit 1; fi
"$B" score "$W/rec/epoch" "$W/rec/vendor" "$W/rec/net" --rounds 0 > "$W/score.json"
python3 -I - "$W" <<'PY'
import json, sys
w = sys.argv[1]
ex = json.load(open(f"{w}/scores.json"))
assert ex["format"] == "nexus-bench-scores-v1"
sc = {r["model"]: r for r in json.load(open(f"{w}/score.json"))["reports"]}
em = {m["model"]: m for m in ex["models"]}
assert set(em) == set(sc), (len(em), len(sc))
for k in sorted(sc)[:200]:
    a, b = em[k], sc[k]
    assert (a.get("universal"), a.get("peak"), a["quality_milli"], a["imported_milli"]) == \
           (b["universal"], b["peak"], b["quality_milli"], b["imported_milli"]), k
    assert [t["score"] for t in a["types"]] == [t["score"] for t in b["types"]], k
imports_only = [m for m in ex["models"] if m["imported_milli"] == 1000]
assert imports_only and all("universal_network" not in m for m in imports_only)
net = [m for m in ex["models"] if m["model"].startswith("baf")]
assert len(net) == 1 and net[0]["tokens_per_second"] > 1, net
r1 = em["name:deepseekr1"]
print(f"export: {len(em)} models; DeepSeek-R1 types {[(t['signature'], t['score']) for t in r1['types']]}, "
      f"imported {r1['imported_milli']}/1000; Qwen run {net[0]['types'][0]['score']} at "
      f"{net[0]['tokens_per_second']:.1f} tok/s")
PY
echo "NBS-26 scores export gate: PASS"
