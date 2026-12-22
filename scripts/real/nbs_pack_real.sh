#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_pack_real.sh
# Purpose: real gate for plan row NBS-2 (benchmark pack format + licence gate). Downloads the real IFEval input
#          data (google/IFEval, Apache-2.0) at a pinned revision, checks its SHA-256, turns it into pack items,
#          builds a signed pack (hybrid Ed25519 + ML-DSA-65) with a 10 % sealed share, verifies it, and checks that
#          tampered items, an unknown licence, packing or sealing non-commercial data, an existing output folder and
#          duplicate item ids are all refused, and that non-commercial data builds as a pointer-only pack.
# Usage: run from the repository root: bash scripts/real/nbs_pack_real.sh. Needs network access to huggingface.co
#          for the one download. Exit 0 = pass.
# Security: CWE-347 (signed manifest, digests and CID re-checked), CWE-494 (download pinned by revision and SHA-256
#          before use), NIST SA-9 (licence gate fails closed), CWE-732 (sealed share owner-only). Temp files in
#          mktemp, removed on exit; set -euo pipefail; downloaded data is parsed with python3 -I only.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B=target/debug/nexus-bench; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
REV=966cd89545d6b6acfd7638bc708b98261ca58e84
SHA=6a85310ca8ce15eff755aa08a3a4ff931c7e273e7515ebb3c492ea85fd8288f2
HARNESS_COMMIT=ddd67220430a2470529f25fd5c05a576ca1057a0   # EleutherAI/lm-evaluation-harness tag v0.4.13

# 1. Download at a pinned revision and refuse anything but the pinned bytes (CWE-494).
mkdir -p "$W/dl"
curl -sS --fail --proto '=https' -m 120 -L -o "$W/dl/ifeval.jsonl" \
  "https://huggingface.co/datasets/google/IFEval/resolve/$REV/ifeval_input_data.jsonl"
echo "$SHA  $W/dl/ifeval.jsonl" | sha256sum -c --quiet

# 2. Items: one JSON object per line with a string id (the dataset's numeric key).
python3 -I - "$W/dl/ifeval.jsonl" "$W/items.jsonl" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f, open(sys.argv[2], "w", encoding="utf-8") as o:
    for line in f:
        if line.strip():
            r = json.loads(line)
            o.write(json.dumps({"id": str(r["key"]), "prompt": r["prompt"],
                                "instruction_id_list": r["instruction_id_list"], "kwargs": r["kwargs"]}) + "\n")
PY

# spec LICENCE -> pack spec JSON on stdout
spec() {
  cat <<JSON
{"benchmark":"ifeval","benchmark_version":"1","title":"IFEval (google/IFEval input data)",
 "dataset":{"source_url":"https://huggingface.co/datasets/google/IFEval","revision":"$REV","sha256":"$SHA",
            "licence":"$1","licence_url":"https://www.apache.org/licenses/LICENSE-2.0"},
 "harness":{"name":"lm-evaluation-harness","version":"0.4.13",
            "source_url":"https://github.com/EleutherAI/lm-evaluation-harness","commit":"$HARNESS_COMMIT","licence":"MIT"},
 "scorer":{"kind":"metric","params":{"metric":"prompt_level_loose_acc"}}}
JSON
}
spec Apache-2.0 > "$W/spec.json"

# 3. Build with a 10 % sealed share, then verify (also with PQ required).
$B pack build "$W/spec.json" --items "$W/items.jsonl" --out-dir "$W/pack" --key-dir "$W/key" \
  --sealed-permille 100 --pq > "$W/build.json"
test "$(stat -c %a "$W/pack/sealed.jsonl")" = 600
$B pack verify "$W/pack" --require-pq > "$W/verify.json"
python3 -I - "$W/build.json" "$W/verify.json" <<'PY'
import json, sys
b = json.load(open(sys.argv[1])); v = json.load(open(sys.argv[2]))
assert v["ok"] and v["items_checked"] and v["sealed_checked"], v
it, se = v["items"], v["sealed"]
assert it["mode"] == "included" and it["cid"].startswith("baf"), it
assert it["count"] + se["count"] == 541, (it["count"], se["count"])
assert 25 <= se["count"] <= 90, se
print(f"IFEval pack: {it['count']} public items ({it['bytes']} bytes, {it['cid']}), {se['count']} sealed")
PY

# 4. Tampering and the licence gate.
refused() { if "$@" >/dev/null 2>"$W/err"; then echo "accepted: $*"; exit 1; fi; cat "$W/err"; }
cp -r "$W/pack" "$W/t1"; sed -i '1s/"prompt":"/"prompt":"X/' "$W/t1/items.jsonl"
refused $B pack verify "$W/t1" | grep -q items_digest_mismatch
cp -r "$W/pack" "$W/t2"; sed -i 's/"count":[0-9]*/"count":1/' "$W/t2/pack.json"
refused $B pack verify "$W/t2" | grep -q bad_signature
refused $B pack build "$W/spec.json" --items "$W/items.jsonl" --out-dir "$W/pack" --key-dir "$W/key" \
  | grep -q out_exists_or_unwritable
spec LicenseRef-unknown > "$W/spec-unknown.json"
refused $B pack build "$W/spec-unknown.json" --items "$W/items.jsonl" --out-dir "$W/u" --key-dir "$W/key" \
  | grep -q licence_not_allowed
test ! -e "$W/u"
spec CC-BY-NC-4.0 > "$W/spec-nc.json"
refused $B pack build "$W/spec-nc.json" --items "$W/items.jsonl" --out-dir "$W/nc1" --key-dir "$W/key" \
  --sealed-permille 100 | grep -q licence_forbids_packing
$B pack build "$W/spec-nc.json" --items "$W/items.jsonl" --out-dir "$W/nc" --key-dir "$W/key" >/dev/null
test ! -e "$W/nc/items.jsonl"
# Through a file: `grep -q` closes a pipe at the first match, and the tool then stops with "Broken pipe".
$B pack verify "$W/nc" > "$W/nc.json"
grep -q '"mode": *"pointer"' "$W/nc.json"
head -2 "$W/items.jsonl" > "$W/dup.jsonl"; head -1 "$W/items.jsonl" >> "$W/dup.jsonl"
refused $B pack build "$W/spec.json" --items "$W/dup.jsonl" --out-dir "$W/d" --key-dir "$W/key" \
  | grep -q duplicate_item_id
test ! -e "$W/d"
echo "Benchmark pack real gate: PASS"
