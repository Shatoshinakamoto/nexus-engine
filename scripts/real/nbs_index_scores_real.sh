#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_index_scores_real.sh
# Purpose: gate for NBS-26 on the catalog side: benchmark scores loaded into the nexus-share listing index and
#          used by search (`nexus-share index-scores`, `search --min-score/--type/--bench-verified/--sort`).
#          Real inputs: live Epoch AI data and the reviewed DeepSeek-R1 vendor card (imports), the signed records of
#          the real 2026-12-21 Qwen2.5-0.5B network run (archived evidence, test input only), and the real
#          Qwen2.5-0.5B-Instruct Q4_K_M GGUF (SHA-256 pinned) packed and signed as a model listing.
#          Checks that:
#            - the one-file model listing picks up the scores its GGUF was benchmarked under (file CID key);
#            - the listing's scores equal the `nexus-bench export` row for that model;
#            - score filters and sorts work, and an unscored listing still appears without score filters;
#            - hostile filter values are refused (fail closed) and a malformed scores file is refused.
# Usage: from the repository root: [NBS_SRC_DIR=DIR] bash scripts/real/nbs_index_scores_real.sh
#        NBS_GGUF=PATH points at the GGUF (default /tmp/nbs4/models/qwen2.5-0.5b-instruct-q4_k_m.gguf).
# Security: CWE-89 (score filters are bound parameters; a quote-bearing type is refused), CWE-20 (strict scores
#          reader), CWE-345 (only verified records are scored; only verified manifests are listed). mktemp folder
#          removed on exit; set -euo pipefail; downloads go through the fixed/reviewed-URL fetchers.
# Dependencies: bash, python3, sha256sum, target/debug/nexus-bench, target/debug/nexus-share.
# =============================================================================
set -euo pipefail
GGUF="${NBS_GGUF:-/tmp/nbs4/models/qwen2.5-0.5b-instruct-q4_k_m.gguf}"
# SECURITY: the model file is pinned by SHA-256 (the file the archived run benchmarked).
WANT=74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db
test "$(sha256sum "$GGUF" | cut -d' ' -f1)" = "$WANT" || { echo "GGUF digest mismatch"; exit 1; }
cargo build -q -p nexus-bench -p nexus-share
B="$PWD/target/debug/nexus-bench"; S="$PWD/target/debug/nexus-share"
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
"$B" import epoch "$W/src/epoch" --key-dir "$W/bkey" --out-dir "$W/rec/epoch" >/dev/null
"$B" import vendor "$W/page/deepseek-r1-readme.page" --map "$MAP" --key-dir "$W/bkey" --out-dir "$W/rec/vendor" >/dev/null
mkdir -p "$W/rec/net"; cp HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8/results/record-*.json "$W/rec/net/"
"$B" export "$W/rec/epoch" "$W/rec/vendor" "$W/rec/net" --out "$W/scores.json" >/dev/null
# Two listings: the real model (one GGUF file) and an unscored settings pack.
# A hard link (same file system) or a copy: pack refuses symbolic links.
mkdir -p "$W/m" "$W/st"; ln "$GGUF" "$W/m/" 2>/dev/null || cp "$GGUF" "$W/m/"
# The catalog takes a full copy of an Apache-2.0 model only with its licence text beside it (CSH-22).
cp LICENSE-APACHE "$W/m/LICENSE"
printf '{"format": "nexus-settings/1", "profile": "redacted", "settings": {"temperature": 0.2}}\n' > "$W/st/settings.json"
"$S" pack "$W/m" --out "$W/pm" --kind model --name qwen25-05b-instruct-q4km --version 1.0.0 \
  --title "Qwen2.5 0.5B Instruct Q4_K_M" --summary "Small instruct model, GGUF Q4_K_M." --licence Apache-2.0 \
  --key-dir "$W/skey" > "$W/pm.json"
"$S" pack "$W/st" --out "$W/ps" --kind settings --name calm-sampler --version 1.0.0 --title "Calm sampler" \
  --summary "Low temperature." --licence MIT --key-dir "$W/skey" > "$W/ps.json"
IX="$W/index.sqlite"
"$S" index-add "$W/pm/manifest.json" "$W/ps/manifest.json" --index "$IX" > "$W/added.json"
"$S" index-scores "$W/scores.json" --index "$IX" > "$W/loaded.json"
"$S" search --index "$IX" > "$W/all.json"
"$S" search --index "$IX" --sort score > "$W/by-score.json"
"$S" search --index "$IX" --type t2t --min-type-score 1 > "$W/t2t.json"
"$S" search --index "$IX" --min-score 999 > "$W/high.json"
"$S" search --index "$IX" --bench-verified > "$W/verified.json"
"$S" search --index "$IX" --sort value > "$W/value.json"
for bad in "--min-score 1001" "--type t2t'--" "--min-type-score 5" "--sort type" "--sort bogus"; do
  # shellcheck disable=SC2086 # word splitting of the flag pair is intended
  if "$S" search --index "$IX" $bad >/dev/null 2>&1; then echo "accepted bad filter: $bad"; exit 1; fi
done
printf '{"format":"nexus-bench-scores-v1","scoring_version":"x","created_at":"2026-12-22T00:00:00Z","models":[],"x":1}' > "$W/bad.json"
if "$S" index-scores "$W/bad.json" --index "$IX" >/dev/null 2>&1; then echo "accepted a bad scores file"; exit 1; fi
python3 -I - "$W" <<'PY'
import json, sys
w = sys.argv[1]
j = lambda n: json.load(open(f"{w}/{n}"))
loaded, pm = j("loaded.json"), j("pm.json")
model_cid = pm["manifest_cid"]
manifest = j("pm/manifest.json")
weights = [f for f in manifest["files"] if f["path"].endswith(".gguf")]
assert len(weights) == 1 and len(manifest["files"]) == 2
file_cid = weights[0]["cid"]
ex = {m["model"]: m for m in j("scores.json")["models"]}
assert file_cid in ex, "the archived run's model CID is the GGUF file CID"
row = ex[file_cid]
assert loaded["listed"] == 1 and loaded["models"] == len(ex), loaded
allr = j("all.json"); assert len(allr) == 2
lm = next(l for l in allr if l["cid"] == model_cid)
st = next(l for l in allr if l["cid"] != model_cid)
assert "scores" not in st, "the settings pack has no scores"
sc = lm["scores"]
assert sc["imported_milli"] == row["imported_milli"] == 0
assert sc.get("universal") == row.get("universal") and sc.get("universal_network") == row.get("universal_network")
best = max((t for t in row["types"] if not t["provisional"]), key=lambda t: t["score"], default=None) or \
       max(row["types"], key=lambda t: t["score"])
assert (sc["best_type"], sc["best_type_score"]) == (best["signature"], best["score"]), (sc, best)
assert [l["cid"] for l in j("by-score.json")][0] == (model_cid if sc.get("universal") is not None else st["cid"])
t2t = j("t2t.json"); assert [l["cid"] for l in t2t] == [model_cid], t2t
assert j("high.json") == []
ver = j("verified.json")
assert [l["cid"] for l in ver] == ([model_cid] if row.get("universal_network") is not None else []), ver
print(f"index: {loaded['models']} scored models loaded, {loaded['listed']} listed; Qwen listing best type "
      f"{sc['best_type']} {sc['best_type_score']}, universal {sc.get('universal')}, "
      f"network-only {sc.get('universal_network')}, value {sc.get('score_per_gib')}")
PY
echo "NBS-26 index scores gate: PASS"
