#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_import_real.sh
# Purpose: real-data gate for plan rows NBS-21 / NBS-24 (published-score importers): download the live Epoch AI
#          Benchmarking Hub data, the LMArena leaderboard dataset (both CC BY 4.0) and Hugging Face eval results, import them into signed
#          `nexus-bench-import-v1` records, verify every record, score them, and print a summary. Artificial
#          Analysis is not fetched (terms not checked yet).
# Usage: run from the repository root: bash scripts/real/nbs_import_real.sh. Needs network access to epoch.ai and
#          datasets-server.huggingface.co. Exit 0 = pass.
# Security: downloads go through scripts/research/nbs_fetch_sources.py (fixed URLs, size caps, safe unzip:
#          CWE-918/CWE-22/CWE-409); every record must verify (CWE-347, NIST SI-7); no I3 claim may be scored;
#          temp files in mktemp, removed on exit; set -euo pipefail.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B=target/debug/nexus-bench; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
python3 -I scripts/research/nbs_fetch_sources.py --out "$W/src"
T=$(date -u +%Y-%m-%dT%H:%M:%SZ)
$B import epoch "$W/src/epoch" --key-dir "$W/key" --out-dir "$W/rec" --retrieved-at "$T" --pq > "$W/epoch.json"
$B import lmarena "$W/src/lmarena" --key-dir "$W/key" --out-dir "$W/rec" --retrieved-at "$T" --pq > "$W/arena.json"
$B import huggingface "$W/src/huggingface" --key-dir "$W/key" --out-dir "$W/rec" --retrieved-at "$T" --pq > "$W/hf.json"
# Re-running the same import writes nothing new (idempotent file names).
$B import epoch "$W/src/epoch" --key-dir "$W/key" --out-dir "$W/rec" --retrieved-at "$T" | grep -q '"written": 0'
$B verify "$W/rec" --require-pq > "$W/verify.json"
$B score "$W/rec" --rounds 0 > "$W/score.json"
python3 -I - "$W" <<'PY'
import collections, glob, json, os, sys
w = sys.argv[1]
e = json.load(open(os.path.join(w, "epoch.json"))); a = json.load(open(os.path.join(w, "arena.json")))
h = json.load(open(os.path.join(w, "hf.json")))
v = json.load(open(os.path.join(w, "verify.json"))); s = json.load(open(os.path.join(w, "score.json")))
assert e["written"] > 500 and a["written"] > 100, (e, a)
assert all(x["ok"] for x in v), "a record failed verification"
tiers = collections.Counter(json.load(open(f))["tier"] for f in glob.glob(os.path.join(w, "rec", "*.json")))
bench = collections.Counter(json.load(open(f))["benchmark"] for f in glob.glob(os.path.join(w, "rec", "*.json")))
assert h["written"] > 10, h
assert not s["refused"]
# Community claims (I3, open pull requests) are listed but never counted.
assert all(b["provenance"] != "I3" for r in s["reports"] for b in r["benchmarks"])
reps = s["reports"]
typed = [r for r in reps if r["types"]]
best = sorted(typed, key=lambda r: -r["types"][0]["score"])[:5]
print(f"epoch written {e['written']} skipped {e['skipped']}")
print(f"lmarena written {a['written']} skipped {a['skipped']}")
print(f"huggingface written {h['written']} skipped {h['skipped']}")
print(f"records {sum(tiers.values())} tiers {dict(tiers)}")
print(f"benchmarks {dict(sorted(bench.items()))}")
print(f"models {len(reps)}, with a type score {len(typed)}, with a Universal Score {sum(r['universal'] is not None for r in reps)}")
for r in best:
    t = r["types"][0]
    print(f"  {r['model'][:50]}: {t['signature']} {t['score']} coverage {t['coverage_milli']/10:.0f} % "
          f"({t['benchmarks']} benchmarks, provisional {t['provisional']})")
PY
echo "real import: PASS"
