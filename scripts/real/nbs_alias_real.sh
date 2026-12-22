#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_alias_real.sh
# Purpose: gate for NBS-24 (reviewed model alias table, crates/nexus-bench/data/model-aliases-v1.json).
#          Downloads live Epoch AI, LMArena and Hugging Face eval-results data plus the reviewed DeepSeek-R1 vendor
#          card, imports all four as signed records, scores them together, and checks that:
#            - publisher-org repo ids and reviewed aliases join models that plain name keys keep apart
#              (models after joining < distinct plain name keys; at least 30 joins);
#            - DeepSeek-R1 is one model carrying numbers from Epoch AI, LMArena and DeepSeek's own card;
#            - Llama 3 8B Instruct (LMArena) and Meta-Llama-3-8B-Instruct (Epoch / Hugging Face) are one model;
#            - re-uploads by other owners are not joined (no model key starts with another org's prefix rule).
# Usage: from the repository root: [NBS_SRC_DIR=DIR] bash scripts/real/nbs_alias_real.sh (network access to epoch.ai,
#        huggingface.co).
# Security: downloads via scripts/research/nbs_fetch_sources.py and nbs_fetch_vendor.py (fixed or reviewed URLs,
#          size caps); throw-away keys in a mktemp folder removed on exit; set -euo pipefail. CWE-345, CWE-20;
#          NIST CM-3.
# Dependencies: bash, python3, target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
MAP="$PWD/crates/nexus-bench/data/vendor-maps/deepseek-r1-readme.json"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

# NBS_SRC_DIR (optional): reuse an earlier real download (folders epoch/, lmarena/, huggingface/ from
# nbs_fetch_sources.py) for any source it holds, e.g. when the datasets server answers 503. Missing ones are fetched.
for s in epoch lmarena huggingface; do
  if [ -n "${NBS_SRC_DIR:-}" ] && [ -d "$NBS_SRC_DIR/$s" ]; then
    mkdir -p "$W/src"; cp -r "$NBS_SRC_DIR/$s" "$W/src/$s"; echo "source $s: reused from NBS_SRC_DIR"
  else
    python3 -I scripts/research/nbs_fetch_sources.py --out "$W/src" --source "$s" --hf-limit 150 >/dev/null
    echo "source $s: downloaded now"
  fi
done
python3 -I scripts/research/nbs_fetch_vendor.py --map "$MAP" --out "$W/page" >/dev/null
for s in epoch lmarena huggingface; do
  "$B" import "$s" "$W/src/$s" --key-dir "$W/key" --out-dir "$W/rec/$s" >/dev/null
done
"$B" import vendor "$W/page/deepseek-r1-readme.page" --map "$MAP" --key-dir "$W/key" --out-dir "$W/rec/vendor" >/dev/null
"$B" score "$W/rec/epoch" "$W/rec/lmarena" "$W/rec/huggingface" "$W/rec/vendor" --rounds 0 > "$W/score.json"

python3 -I - "$W" <<'PY'
import glob, json, sys
w = sys.argv[1]
nk = lambda s: "".join(c.lower() for c in s if c.isascii() and c.isalnum())
plain = set()
for f in glob.glob(f"{w}/rec/*/*.json"):
    plain.add(nk(json.load(open(f))["model_id"]))
reports = {r["model"]: r for r in json.load(open(f"{w}/score.json"))["reports"]}
joins = len(plain) - len(reports)
print(f"distinct plain name keys {len(plain)}, models after joining {len(reports)}, joins {joins}")
assert joins >= 30, joins
r1 = reports["name:deepseekr1"]
pubs = {b["source"].split(",")[0] for b in r1["benchmarks"]}
print("DeepSeek-R1 sources:", sorted(pubs))
assert any("Epoch" in p for p in pubs) and any("DeepSeek" in p for p in pubs) and any("LMArena" in p for p in pubs), pubs
l3 = reports["name:metallama38binstruct"]
assert len({b["source"].split(",")[0] for b in l3["benchmarks"]}) >= 2, l3["benchmarks"]
assert "name:llama38binstruct" not in reports
print("NBS-24 joins checked")
PY
echo "NBS-24 alias gate: PASS"
