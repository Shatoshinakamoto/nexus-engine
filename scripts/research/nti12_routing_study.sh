#!/usr/bin/env bash
# NTI-12 routing study: how well do the role pickers choose a specialist's division for a task?
#
# Purpose
#   Imports the pinned agency-agents roster (third_party/agency-agents) into a fresh category database and scores
#   every picker on the 50-task labelled set crates/nexus-catdb/tests/fixtures/nti12_role_tasks.jsonl (written from
#   division names before any routing result). Pre-declared pickers: tree, search k=1, search k=5. Exploratory
#   (labelled as such in the output): search k=3 and k=10. Optional: the embedding picker
#   (scripts/research/nti12_embed_picker.py) against a loopback OpenAI-compatible /v1/embeddings endpoint.
# Usage
#   scripts/research/nti12_routing_study.sh OUT_DIR [EMBED_ENDPOINT EMBED_MODEL PYTHON]
#     OUT_DIR         new or empty folder for the JSON results (created 0700)
#     EMBED_ENDPOINT  e.g. http://127.0.0.1:11511 (loopback only; the picker script refuses anything else)
#     EMBED_MODEL     model id served there, e.g. nomic-embed-text-v1.5.Q8_0
#     PYTHON          interpreter for the embedding picker (default python3)
# Inputs / outputs
#   Reads the vendored roster and the labelled set; writes OUT_DIR/{import,eval-*,embed}.json and summary.tsv.
#   Needs the nexus-catdb binary (target/debug/nexus-catdb, built if missing).
# Security
#   set -euo pipefail, quoted variables, mktemp for the scratch database (CWE-377); no network except the optional
#   loopback endpoint; the roster is text read as data, nothing from it is executed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:?usage: nti12_routing_study.sh OUT_DIR [EMBED_ENDPOINT EMBED_MODEL PYTHON]}"
EMBED_ENDPOINT="${2:-}"
EMBED_MODEL="${3:-}"
PY="${4:-python3}"
TASKS="$ROOT/crates/nexus-catdb/tests/fixtures/nti12_role_tasks.jsonl"
BIN="$ROOT/target/debug/nexus-catdb"

mkdir -p -m 0700 "$OUT"
if [ ! -x "$BIN" ]; then
  (cd "$ROOT" && cargo build -q -p nexus-catdb --bin nexus-catdb)
fi
SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "$SCRATCH"' EXIT
DB="$SCRATCH/roles.catdb"

# The labelled set and roster are pinned: record their hashes next to the results.
sha256sum "$TASKS" "$ROOT/third_party/agency-agents.UPSTREAM.json" | sed "s#$ROOT/##" > "$OUT/inputs.sha256"
python3 -I "$ROOT/scripts/vendor/agency_agents_sync.py" verify > "$OUT/verify.txt"

"$BIN" --db "$DB" roles import --from "$ROOT/third_party/agency-agents" \
  --upstream msitarzewski/agency-agents@dca2ec4 --out "$SCRATCH/roster.json" > "$OUT/import.json"

printf 'picker\tdeclared\tcorrect\tn\ttop1\tin_suggestions\n' > "$OUT/summary.tsv"
for spec in "tree 5 yes" "search 1 yes" "search 5 yes" "search 3 exploratory" "search 10 exploratory"; do
  read -r mode k declared <<< "$spec"
  out="$OUT/eval-$mode-k$k.json"
  "$BIN" --db "$DB" roles eval --tasks "$TASKS" --mode "$mode" --k "$k" > "$out"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\t".join([sys.argv[2], sys.argv[3], str(d["correct"]), str(d["n"]), "%.2f" % d["accuracy"], "%.2f" % d["in_suggestions_rate"]]))' \
    "$out" "$mode-k$k" "$declared" >> "$OUT/summary.tsv"
done

if [ -n "$EMBED_ENDPOINT" ] && [ -n "$EMBED_MODEL" ]; then
  "$PY" -I "$ROOT/scripts/research/nti12_embed_picker.py" --roster "$SCRATCH/roster.json" --tasks "$TASKS" \
    --endpoint "$EMBED_ENDPOINT" --model "$EMBED_MODEL" > "$OUT/embed.json"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); n=d["n"]; p=d["pickers"]; print("embed-top1\tyes\t%d\t%d\t%.2f\t-" % (p["top1"]["correct"], n, p["top1"]["correct"]/n)); print("embed-vote5\tyes\t%d\t%d\t%.2f\t%.2f" % (p["vote5"]["correct"], n, p["vote5"]["correct"]/n, d["in_suggestions_top5"]/n))' \
    "$OUT/embed.json" >> "$OUT/summary.tsv"
fi
cat "$OUT/summary.tsv"
# Pass/fail for the recorder: the study "passes" when it ran; the gate result is in summary.tsv (80% top-1 = not met).
