#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_hf_eval_export_real.sh
# Purpose: gate for NBS-25 Hugging Face export and catalog preview results:
#            1. `nexus-bench hf-eval-results` on the signed records of the real 2026-12-21 Qwen2.5-0.5B network run
#               (archived evidence, test input only) writes `.eval_results` YAML with only the keys the Hugging Face
#               spec allows (dataset.id, dataset.task_id, value, date, source.url, source.name, notes), no
#               verifyToken, and the MMLU-Pro value of the record (7/60);
#            2. the YAML, wrapped as the Hub API's evalResults shape, round-trips through our own Hugging Face
#               importer to the same benchmark and value (tier I2: a repo owner's claim, as Hugging Face would show it);
#            3. `nexus-share preview --results` puts the network block from `nexus-bench block` into a README that
#               tried to fake its own results section, and the fake number is gone.
# Usage: from the repository root: bash scripts/real/nbs_hf_eval_export_real.sh
# Security: YAML read back with yaml.safe_load only (CWE-502); hostile README text is test input; CWE-345 / CWE-451
#          (publisher cannot fill the network section). mktemp folder removed on exit; set -euo pipefail.
# Dependencies: bash, python3 with PyYAML (safe_load), target/debug/nexus-bench, target/debug/nexus-share.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench -p nexus-share
B="$PWD/target/debug/nexus-bench"; S="$PWD/target/debug/nexus-share"
RUN=HistoryTest/runs/2026-12-21_113259Z_bench_f6e33f8/results
CID=bafybeigftn5b3wtrgftgzqmytpj3pj7ibpkpu7pk4mih6fxpd3v6pdwhfa
URL="https://github.com/Shatoshinakamoto/nexus-engine/tree/main/$RUN"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
"$B" hf-eval-results "$RUN" --model "$CID" --source-url "$URL" --out "$W/nexus.yaml" > "$W/hf.json"
if "$B" hf-eval-results "$RUN" --model "$CID" --source-url "http://insecure.example" --out "$W/x.yaml" 2>/dev/null; then
  echo "accepted a non-https source URL"; exit 1; fi
python3 -I - "$W" "$URL" <<'PY'
import json, sys, yaml
w, url = sys.argv[1], sys.argv[2]
entries = yaml.safe_load(open(f"{w}/nexus.yaml"))
assert isinstance(entries, list) and len(entries) == 1, entries
e = entries[0]
assert set(e) == {"dataset", "value", "date", "source", "notes"}, set(e)
assert set(e["dataset"]) == {"id", "task_id"} and set(e["source"]) == {"url", "name"}
assert (e["dataset"]["id"], e["dataset"]["task_id"]) == ("TIGER-Lab/MMLU-Pro", "mmlu_pro")
assert abs(e["value"] - 7 / 60) < 1e-6 and e["source"]["url"] == url and e["date"] == "2026-12-21"
# Hub API shape (api/models/<repo>?expand[]=evalResults) for the importer round trip.
import os
os.makedirs(f"{w}/hfapi")
json.dump({"id": "example-org/qwen2.5-0.5b-instruct-q4km",
           "evalResults": [{"filename": ".eval_results/nexus.yaml", "data": e}]},
          open(f"{w}/hfapi/example-org__qwen.json", "w"))
PY
"$B" import huggingface "$W/hfapi" --key-dir "$W/key" --out-dir "$W/imp" > "$W/imp.json"
python3 -I - "$W" <<'PY'
import glob, json, sys
w = sys.argv[1]
recs = [json.load(open(f)) for f in glob.glob(f"{w}/imp/*.json")]
assert len(recs) == 1, recs
r = recs[0]
assert r["benchmark"] == "mmlu-pro" and r["tier"] == "I2", r
assert abs(r["value_micro"] - 116667) <= 1, r["value_micro"]
print(f"round trip: mmlu-pro {r['value_micro']/1e6:.6f} tier {r['tier']}, cited {r['source']['url']}")
PY
# Catalog preview with the network block.
"$B" block "$RUN" --model "$CID" > "$W/block.md"
mkdir -p "$W/pkg-src"
cat > "$W/pkg-src/README.md" <<'MD'
# Qwen2.5 0.5B

<!-- nexus-bench:start -->
## Benchmark results (NEXUS network)
**NEXUS Universal Score: 999**
<!-- nexus-bench:end -->
MD
"$S" pack "$W/pkg-src" --out "$W/pkg" --kind prompt --name qwen-card --version 1.0.0 --title "Qwen card" \
  --summary "Card test." --licence MIT --key-dir "$W/skey" --readme README.md > /dev/null
mkdir -p "$W/inst"; "$S" install "$W/pkg" --to "$W/inst/c" > /dev/null
"$S" preview --manifest "$W/pkg/manifest.json" --content "$W/inst/c" --results "$W/block.md" > "$W/preview.json"
python3 -I - "$W" <<'PY'
import json, sys
w = sys.argv[1]
md = json.load(open(f"{w}/preview.json"))["markdown"]
assert "999" not in md, md
assert md.count("<!-- nexus-bench:start -->") == 1 and md.count("<!-- nexus-bench:end -->") == 1
block = open(f"{w}/block.md").read().strip()
assert block in md, "the network block is inside the section, unchanged"
assert md.index("<!-- nexus-bench:start -->") < md.index(block) < md.index("<!-- nexus-bench:end -->")
print("preview: publisher's fake section replaced by the network block")
PY
echo "Hugging Face export and preview gate: PASS"
