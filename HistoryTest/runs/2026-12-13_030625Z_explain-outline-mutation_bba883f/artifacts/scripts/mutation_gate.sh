#!/usr/bin/env bash
# NTI-108 held-out mutation gate: one panic mutant per changed function of crate nexus-pq-sign in commit 80506193
# (NTI-106 part 1, written after the NTI-53 study and never used to tune the marks), marks from
# `nexus explain 80506193^..80506193 --json`. winacl.rs is left out: it is compiled only on Windows, so its mutants
# can never be caught by a Linux test run. Runs cargo only on our own repository in a throw-away worktree.
set -euo pipefail
OUT="${1:?output folder}"
mkdir -p "$OUT"
cp /tmp/ntiwork/nti108/80506193-cli.json "$OUT/marks.json"
nice -n 19 python3 -I /home/user/nexus-engine/scripts/research/nti53_mutation_check.py \
  --marks "$OUT/marks.json" --tree /tmp/ntiwork/nti108/tree-80506193 --crates nexus-pq-sign --all \
  --skip-path winacl.rs --target /tmp/ntiwork/nti108/target-pq --out "$OUT/mutation.json"
python3 -I - "$OUT/mutation.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
s = d["summary"]
cr = [r for r in d["rows"] if r["mark"] in ("checked", "reached") and r["result"] in ("caught", "survived")]
caught = sum(r["result"] == "caught" for r in cr)
share = caught / len(cr) if cr else 0.0
print(json.dumps(s))
print(f"checked+reached: {caught}/{len(cr)} caught = {share:.1%}; gate >= 90%: {'PASS' if share >= 0.9 else 'FAIL'}")
for r in d["rows"]:
    if r["result"] not in ("caught",):
        print("not caught:", r["mark"], r["handle"], r["result"])
sys.exit(0 if share >= 0.9 else 1)
PY
