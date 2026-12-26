#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_irt_real.sh
# Purpose: real-data gate for NBS-14 (IRT fitter, Quick-tier item selection, full-score estimate): LiveBench's
#          public per-question judgments (dataset livebench/model_judgment, pinned commit + SHA-256) become signed
#          TEST records (throw-away key, temp folder); `nexus-bench irt fit` fits the training models,
#          `irt select` picks Quick items, held-out models' Quick records are made with the selection's seed, and
#          `irt estimate` must predict their real full scores better than the plain mean of the same number of
#          random items (tinyBenchmarks-style check). Also checks that a record without the selection seed is
#          refused and that fitting twice gives byte-identical files.
# Usage: from the repository root: bash scripts/real/nbs_irt_real.sh [CATEGORY] [K]  (defaults: coding 32).
#        Needs network access to huggingface.co and PyPI (pyarrow into a temp virtual environment).
# Security: downloads checked against a pinned SHA-256 before use (CWE-494); parquet read with pyarrow only (no
#          pickle, CWE-502); temp folders from mktemp, removed on exit; set -euo pipefail; the signing key is a
#          throw-away key in the temp folder; no record leaves the temp folder.
# Dependencies: bash, curl, python3 (venv), pyarrow 27.0.0 (pinned), target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
CATEGORY="${1:-coding}"
K="${2:-32}"
DATASET_COMMIT=9704e5da7bfbefe75ac1482a13de827127295993
PARQUET_SHA256=35ad896970151776145c96b31c5ddb3a2749ea9a1d91e6b7f1a4c4c04735182a
case "$CATEGORY" in
  coding) BENCH=livecodebench ;;            # placeholder registry id on the coding axis (TEST records only)
  instruction_following) BENCH=ifeval ;;    # placeholder registry id on the instruction axis (TEST records only)
  *) echo "unknown category"; exit 2 ;;
esac
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
mkdir -p "$W/dl"
curl -fsSL -m 120 -o "$W/dl/lb.parquet" \
  "https://huggingface.co/datasets/livebench/model_judgment/resolve/$DATASET_COMMIT/data/leaderboard-00000-of-00001.parquet"
echo "$PARQUET_SHA256  $W/dl/lb.parquet" | sha256sum -c --quiet
python3 -m venv "$W/venv"
"$W/venv/bin/pip" install -q --disable-pip-version-check pyarrow==27.0.0
H="$PWD/scripts/research/nbs_irt_livebench.py"
"$W/venv/bin/python" -I "$H" convert "$W/dl/lb.parquet" "$W/d" --category "$CATEGORY" --benchmark "$BENCH" --train 100
mkdir -p "$W/signed/train" "$W/signed/quick" "$W/est"
for f in "$W"/d/train/*.json; do
  "$B" sign-result "$f" --key-dir "$W/key" --out "$W/signed/train/$(basename "$f")" >/dev/null
done
"$B" irt fit "$W/signed/train" --out "$W/irt.json" | tee "$W/fit.out"
"$B" irt fit "$W/signed/train" --out "$W/irt2.json" >/dev/null
cmp "$W/irt.json" "$W/irt2.json" || { echo "fit is not deterministic"; exit 1; }
"$B" irt select --irt "$W/irt.json" --benchmark "$BENCH" --k "$K" --out "$W/sel.json"
"$W/venv/bin/python" -I "$H" quick "$W/sel.json" "$W/d"
for f in "$W"/d/quick/*.json; do
  "$B" sign-result "$f" --key-dir "$W/key" --out "$W/signed/quick/$(basename "$f")" >/dev/null
  "$B" irt estimate "$W/signed/quick/$(basename "$f")" --irt "$W/irt.json" --selection "$W/sel.json" \
    > "$W/est/$(basename "$f")"
done
# A full-set record is not a run of the selection: refused.
if "$B" irt estimate "$(ls "$W"/signed/train/*.json | head -n1)" --irt "$W/irt.json" --selection "$W/sel.json" \
     >/dev/null 2>"$W/err"; then echo "a record of another item set was accepted"; exit 1; fi
grep -q record_is_not_this_selection "$W/err"
"$W/venv/bin/python" -I "$H" report "$W/est" "$W/d" "$W/sel.json" | tee "$W/report.json"
python3 -I - "$W/report.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
irt, rnd = r["irt"]["mean_abs_error"], r["random_items"]["mean_abs_error"]
assert r["models"] >= 20, r
assert irt < rnd, f"IRT {irt} not better than random items {rnd}"
print(f"Quick-tier estimate check: {r['models']} held-out models, {r['items_quick']}/{r['items_full']} items, "
      f"IRT error {irt} vs random items {rnd}: PASS")
PY
