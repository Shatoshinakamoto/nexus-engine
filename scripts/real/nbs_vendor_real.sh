#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_vendor_real.sh
# Purpose: gate for NBS-22 (vendor-page importer). Downloads the real DeepSeek-R1 model card named by the reviewed
#          mapping crates/nexus-bench/data/vendor-maps/deepseek-r1-readme.json (pinned to a Hugging Face commit),
#          checks it still matches the reviewed page digest, imports it as signed I2 records and checks:
#            - exactly the expected cells became records (45) and the spot values equal the page;
#            - every record verifies and cites the page digest and its table cell;
#            - every benchmark row the mapping does not cover is in the review queue (10), nothing is guessed;
#            - a page with one changed byte is refused (page_changed);
#            - re-running writes nothing new (same content = same file name).
# Usage: from the repository root: bash scripts/real/nbs_vendor_real.sh (needs network access to huggingface.co).
# Security: download via scripts/research/nbs_fetch_vendor.py (URL only from the reviewed mapping, https, size cap,
#          same-host redirects); throw-away keys in a mktemp folder removed on exit; set -euo pipefail.
#          CWE-918, CWE-345, CWE-400; NIST SI-10, CM-3.
# Dependencies: bash, python3, target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
MAP="$PWD/crates/nexus-bench/data/vendor-maps/deepseek-r1-readme.json"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT

python3 -I scripts/research/nbs_fetch_vendor.py --map "$MAP" --out "$W/page"
PAGE="$W/page/deepseek-r1-readme.page"
"$B" vendor tables "$PAGE" > "$W/tables.json"
"$B" import vendor "$PAGE" --map "$MAP" --key-dir "$W/key" --out-dir "$W/rec" --review "$W/review.json" \
  --retrieved-at 2026-12-22T05:10:00Z > "$W/run1.json"
"$B" import vendor "$PAGE" --map "$MAP" --key-dir "$W/key" --out-dir "$W/rec" \
  --retrieved-at 2026-12-22T05:10:00Z > "$W/run2.json"
"$B" verify "$W"/rec/*.json > "$W/verify.json"
# One changed byte: refused.
sed 's/| \*\*97.3\*\* |/| **99.3** |/' "$PAGE" > "$W/changed.page"
cmp -s "$PAGE" "$W/changed.page" && { echo "test edit did not apply"; exit 1; }
if "$B" import vendor "$W/changed.page" --map "$MAP" --key-dir "$W/key" --out-dir "$W/rec2" 2> "$W/changed.err"; then
  echo "changed page was accepted"; exit 1
fi
grep -q "page_changed" "$W/changed.err"

python3 -I - "$W" <<'PY'
import glob, json, sys
w = sys.argv[1]
run1, run2 = (json.load(open(f"{w}/run{i}.json")) for i in (1, 2))
assert run1["written"] == 45 and run1["skipped"] == {"no_value": 1}, run1
assert run2["written"] == 0 and run2["already_present"] == 45, run2
queue = json.load(open(f"{w}/review.json"))
assert [q["kind"] for q in queue] == ["unmapped_benchmark"] * 10, queue
assert {q["text"] for q in queue} >= {"DROP (3-shot F1)", "ArenaHard (GPT-4-1106)", "C-Eval (EM)"}
pin = json.load(open(f"{w}/tables.json"))["sha256"]
recs = {}
for f in glob.glob(f"{w}/rec/*.json"):
    r = json.load(open(f))
    assert r["tier"] == "I2" and r["source"]["sha256"] == pin and r["sig"], f
    assert r["source"]["locator"].startswith("table "), r["source"]["locator"]
    recs[(r["model_id"].split("/")[1], r["benchmark"])] = r["value_micro"]
# Spot values, read by eye from the page.
want = {("DeepSeek-R1", "math-500"): 973000, ("DeepSeek-R1", "mmlu"): 908000,
        ("DeepSeek-R1", "aime"): 798000, ("DeepSeek-V3", "gpqa-diamond"): 591000,
        ("DeepSeek-R1-Distill-Llama-70B", "aime"): 700000,
        ("DeepSeek-R1-Distill-Qwen-1.5B", "livecodebench"): 169000}
for k, v in want.items():
    assert recs[k] == v, (k, recs[k], v)
assert ("DeepSeek-V3", "livecodebench") not in recs  # "-" on the page
v = json.load(open(f"{w}/verify.json"))
assert len(v) == 45 and all(x["ok"] and x["kind"] == "import" for x in v), v
print(f"records 45 (all verify), {len(recs)} model/benchmark pairs, review queue 10, changed page refused")
PY
echo "NBS-22 vendor importer gate: PASS"
