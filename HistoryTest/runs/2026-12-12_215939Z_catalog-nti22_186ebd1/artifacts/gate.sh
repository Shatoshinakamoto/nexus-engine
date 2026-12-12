#!/usr/bin/env bash
# NTI-22/61 gate: unit tests, fresh import from the pinned list clones, byte-compare with the shipped catalog, stats.
set -euo pipefail
cd /home/user/nexus-engine
cargo test -q -p nexus-detect --lib catalog
cargo build -q -p nexus-detect --bin nexus-catalog
B="$PWD/target/debug/nexus-catalog"
T="$(mktemp -d)"
cd /tmp/nti22
"$B" import-selfhosted awesome-selfhosted-data --commit 6b8f3f302661cbaa530150a5dc0f49a4d59e6d70 --out "$T/selfhosted-apps.jsonl"
"$B" import-markdown awesome-mcp-servers/README.md --list punkpeye/awesome-mcp-servers --list-licence MIT --commit d0271aac34931b10ce8c839f3fefbd74e09b9f11 --path README.md --kind mcp-server --licences lic-cache --out "$T/mcp-servers.jsonl"
"$B" import-markdown awesome/readme.md --list sindresorhus/awesome --list-licence CC0-1.0 --commit bc98e517ddca672f55f9857d714fc3ea3c3540b2 --path readme.md --kind list --licences lic-cache --out "$T/awesome-lists.jsonl"
echo "== ND list must be refused:"
if "$B" import-markdown awesome-claude-code/README.md --list hesreallyhim/awesome-claude-code --list-licence CC-BY-NC-ND-4.0 --commit 3b0e42c6b98fe51a1e8b5de10c5731b761d8b623 --path README.md --kind tool --out "$T/x.jsonl"; then echo "FAIL: ND list imported"; exit 1; else echo "refused as expected"; fi
for f in selfhosted-apps mcp-servers awesome-lists; do
  cmp "$T/$f.jsonl" "/home/user/nexus-engine/registry/catalog/$f.jsonl" && echo "$f: identical to shipped file"
  "$B" stats "$T/$f.jsonl"
done
python3 -I - "$T" <<'PY'
import json, sys, os
t = sys.argv[1]
bad = 0; n = 0
for f in os.listdir(t):
    if not f.endswith(".jsonl") or f == "x.jsonl": continue
    for line in open(os.path.join(t, f)):
        e = json.loads(line); n += 1
        if not e["licence"] or not e["licence_evidence"] or not e["source"]["list"] or not e["source"]["commit"] or not e["source"]["path"]:
            bad += 1
print(f"GATE entries={n} missing_licence_or_source={bad}")
sys.exit(1 if bad else 0)
PY
