#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_quality_real.sh
# Purpose: gate for NBS-28 (benchmark quality review: saturation, discrimination, sealed and dated contamination
#          signals, proposed q_b per scoring version).
#          Part A (real data): download the live Epoch AI benchmark data, import it as signed records, run
#          `nexus-bench quality` and check that benchmarks with enough models are judged, that no proposal raises
#          q_b, and that the review is identical when run twice.
#          Part B (CLI path, synthetic TEST data): build a signed pack whose items carry dates and a 30 % sealed
#          share, make records for a model that does much better on public than sealed items, one that does much
#          better on items dated before its release, and an honest one, and check that `quality --packs
#          --model-dates` flags exactly the first two.
# Usage: from the repository root: [NBS_SRC_DIR=DIR] bash scripts/real/nbs_quality_real.sh. Part A needs network access to epoch.ai.
# Security: downloads go through scripts/research/nbs_fetch_sources.py (fixed URLs, size caps, safe unzip);
#          throw-away keys in a mktemp folder removed on exit; set -euo pipefail; TEST records never leave it.
# Dependencies: bash, python3, target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# ---- Part A: real Epoch AI data ----
# NBS_SRC_DIR (optional): reuse an earlier real download (folder epoch/ from nbs_fetch_sources.py). Several gates in a
# row otherwise fetch the same file each time and the site answers 429.
if [ -n "${NBS_SRC_DIR:-}" ] && [ -d "$NBS_SRC_DIR/epoch" ]; then
  mkdir -p "$W/src"; cp -r "$NBS_SRC_DIR/epoch" "$W/src/epoch"; echo "source epoch: reused from NBS_SRC_DIR"
else
  python3 -I scripts/research/nbs_fetch_sources.py --out "$W/src" --source epoch >/dev/null
fi
"$B" import epoch "$W/src/epoch" --key-dir "$W/key" --out-dir "$W/rec" > "$W/epoch.json"
"$B" quality "$W/rec" > "$W/q1.json"
"$B" quality "$W/rec" > "$W/q2.json"
cmp "$W/q1.json" "$W/q2.json" || { echo "review is not deterministic"; exit 1; }
python3 -I - "$W/q1.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["review"]
judged = [b for b in r["benchmarks"] if b["top_decile_min_g"] is not None]
assert len(judged) >= 8, len(judged)
assert all(b["proposed_quality_milli"] <= b["current_quality_milli"] for b in r["benchmarks"])
print("Part A (Epoch AI, real): benchmark, models, top-10% lowest g, spread, saturated, q now -> proposed")
for b in sorted(judged, key=lambda b: -b["top_decile_min_g"]):
    print(f"  {b['benchmark']:<16} {b['scored_models']:>4} {b['top_decile_min_g']:.3f} {b['g_spread']:.3f} "
          f"{str(b['saturated']):<5} {b['current_quality_milli']} -> {b['proposed_quality_milli']}")
PY

# ---- Part B: CLI path with a dated, sealed pack (synthetic TEST data) ----
python3 -I - "$W" <<'PY'
import json, sys
w = sys.argv[1]
with open(f"{w}/items.jsonl", "w") as f:
    for i in range(400):
        f.write(json.dumps({"id": f"q{i:04d}", "question": f"TEST {i}", "answer": str(i),
                            "date": "2025-03-01" if i % 2 == 0 else "2026-09-01"}) + "\n")
json.dump({"benchmark": "gsm8k", "benchmark_version": "1", "title": "TEST dated pack",
           "dataset": {"source_url": "https://example.org/test", "revision": "1", "sha256": "ab" * 32,
                       "licence": "Apache-2.0", "licence_url": "https://www.apache.org/licenses/LICENSE-2.0"},
           "harness": {"name": "lm-evaluation-harness", "version": "1", "source_url": "https://example.org/h",
                       "commit": "cd" * 20, "licence": "MIT"},
           "scorer": {"kind": "metric", "params": {"metric": "exact_match"}}}, open(f"{w}/spec.json", "w"))
PY
mkdir -p "$W/packs"
"$B" pack build "$W/spec.json" --items "$W/items.jsonl" --out-dir "$W/packs/test" --key-dir "$W/key" \
  --sealed-permille 300 >/dev/null
python3 -I - "$W" <<'PY'
import json, sys, hashlib, base64
w = sys.argv[1]
m = json.load(open(f"{w}/packs/test/pack.json"))
pub = [json.loads(l) for l in open(f"{w}/packs/test/items.jsonl")]
sealed_n = m["sealed"]["count"]
def cid(name):
    raw = bytes([1, 0x55, 0x12, 0x20]) + hashlib.sha256(name.encode()).digest()
    return "b" + base64.b32encode(raw).decode().lower().rstrip("=")
def rec(model, data, ys):
    micro = [int(y) * 1_000_000 for y in ys]
    return {"format": "nexus-bench-result-v1", "model_cid": cid(model), "model_name": "TEST " + model,
            "benchmark": "gsm8k", "benchmark_version": "1", "data_sha256": data,
            "config": {"shots": 0, "chain_of_thought": True, "tools": False, "thinking": "off",
                       "temperature_milli": 0, "seed": 0, "harness": "nexus-bench-adapters", "harness_version": "1"},
            "value_micro": sum(micro) // len(micro), "n_items": len(micro), "item_scores_micro": micro,
            "hardware": "cpu", "created_at": ""}
out = []
pubd, seald = m["items"]["sha256"], m["sealed"]["sha256"]
# contaminated: 90 % public, 40 % sealed; honest: 70 % both; dated: 95 % on items dated before 2026-01-01, 50 % after.
out.append(("bad-pub", rec("contaminated", pubd, [i % 10 != 0 for i in range(len(pub))])))
out.append(("bad-sealed", rec("contaminated", seald, [i % 5 < 2 for i in range(sealed_n)])))
out.append(("ok-pub", rec("honest", pubd, [i % 10 < 7 for i in range(len(pub))])))
out.append(("ok-sealed", rec("honest", seald, [i % 10 < 7 for i in range(sealed_n)])))
out.append(("dated", rec("dated", pubd, [(i % 20 != 0) if it["date"] < "2026" else (i % 2 == 0)
                                         for i, it in enumerate(pub)])))
for n, r in out:
    json.dump(r, open(f"{w}/u-{n}.json", "w"))
json.dump({"format": "nexus-bench-model-dates-v1", "models": {cid("dated"): "2026-01-01",
                                                              cid("honest"): "2026-01-01"}},
          open(f"{w}/dates.json", "w"))
json.dump({"contaminated": cid("contaminated"), "honest": cid("honest"), "dated": cid("dated")},
          open(f"{w}/names.json", "w"))
PY
mkdir -p "$W/trec"
for f in "$W"/u-*.json; do
  n="$(basename "$f")"; "$B" sign-result "$f" --key-dir "$W/key" --out "$W/trec/${n#u-}" >/dev/null
done
"$B" quality "$W/trec" --packs "$W/packs" --model-dates "$W/dates.json" > "$W/qb.json"
python3 -I - "$W/qb.json" "$W/names.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["review"]; names = json.load(open(sys.argv[2]))
flags = {(g["model"], g["kind"]) for g in r["gaps"] if g["flagged"]}
want = {(names["contaminated"], "sealed_gap"), (names["dated"], "dated_gap")}
assert flags == want, (flags, want)
checked = {(g["model"], g["kind"]) for g in r["gaps"]}
assert (names["honest"], "sealed_gap") in checked and (names["honest"], "dated_gap") in checked, checked
print(f"Part B (CLI, TEST pack): flagged {sorted(k for _, k in flags)}; honest model checked twice, not flagged")
PY
echo "Benchmark quality gate: PASS"
