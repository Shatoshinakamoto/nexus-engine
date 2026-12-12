#!/usr/bin/env bash
# NTI-26 import gate: every SKILL.md in four real skill collections imports (no per-file errors).
#
# Purpose
#   Clones each collection at a pinned commit into a scratch folder (never vendored: some skills carry their own
#   licences), runs `nexus-catdb skills import` on it and records the summary JSON. Gate: imported == files_seen and
#   errors == [] for every collection.
# Usage
#   scripts/research/nti26_skill_import_gate.sh OUT_DIR
# Inputs / outputs
#   Network: git clone over https from github.com (pinned commits below). Writes OUT_DIR/<collection>.json and
#   OUT_DIR/summary.tsv. Needs target/debug/nexus-catdb (built if missing).
# Security
#   set -euo pipefail, quoted variables, mktemp scratch (CWE-377), git as an argument vector with `--` before the URL
#   (CWE-88), GIT_TERMINAL_PROMPT=0; the cloned files are read as data by the importer, nothing in them is run.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:?usage: nti26_skill_import_gate.sh OUT_DIR}"
BIN="$ROOT/target/debug/nexus-catdb"
mkdir -p -m 0700 "$OUT"
[ -x "$BIN" ] || (cd "$ROOT" && cargo build -q -p nexus-catdb --bin nexus-catdb)
SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "$SCRATCH"' EXIT
export GIT_TERMINAL_PROMPT=0

# collection-slug  repository  pinned-commit
COLLECTIONS=(
  "anthropics https://github.com/anthropics/skills.git c82f95bc9d46711013adb11f692bcd915f559ce0"
  "vercel https://github.com/vercel-labs/agent-skills.git 18e8440f8e9eebe072fe1617bf19af957e942a97"
  "obsidian https://github.com/kepano/obsidian-skills.git 9c9560a"
  "scientific https://github.com/K-Dense-AI/claude-scientific-skills.git 06ce43d"
)
printf 'collection\tcommit\tfiles_seen\timported\terrors\tflagged\twith_scripts\n' > "$OUT/summary.tsv"
fail=0
for row in "${COLLECTIONS[@]}"; do
  read -r col url commit <<< "$row"
  dir="$SCRATCH/$col"
  git clone --quiet --filter=blob:none -- "$url" "$dir"
  git -C "$dir" checkout --quiet --detach "$commit"
  full="$(git -C "$dir" rev-parse HEAD)"
  "$BIN" --db "$SCRATCH/$col.catdb" skills import --from "$dir" --collection "$col" \
    --upstream "${url#https://github.com/}@${full:0:7}" > "$OUT/$col.json"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\t".join([sys.argv[2], sys.argv[3], str(d["files_seen"]), str(d["imported"]), str(len(d["errors"])), str(len(d["flagged"])), str(d["with_scripts"])])); sys.exit(0 if d["imported"] == d["files_seen"] and not d["errors"] else 1)' \
    "$OUT/$col.json" "$col" "$full" >> "$OUT/summary.tsv" || fail=1
done
cat "$OUT/summary.tsv"
exit "$fail"
