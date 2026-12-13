#!/usr/bin/env bash
# NTI-108 parity run: the NTI-53 prototype (the example source as of 5473750, built before this change and kept as proto_explain), the
# library example (lib_explain, this commit) and `nexus explain BASE..HEAD` (git objects) must give the same marks
# on the study's two diffs: fa5f6c72 (NTI-84, in sample) and 8439687e (NTI-58, held out). Read-only on our own repo.
set -euo pipefail
W=/tmp/ntiwork/nti108
REPO=/home/user/nexus-engine
NEXUS=$REPO/claude-rust/target/debug/nexus
OUT="${1:?output folder}"
mkdir -p "$OUT"
for c in fa5f6c72 8439687e; do
  test -d "$W/tree-$c"
  git -C "$REPO" diff --unified=0 "$c^" "$c" > "$OUT/$c.patch"
  git -C "$REPO" log -1 --format=%B "$c" > "$OUT/$c.msg"
  "$W/proto_explain" --diff "$OUT/$c.patch" --root "$W/tree-$c" --message "$OUT/$c.msg" --json "$OUT/$c-proto.json" > "$OUT/$c-proto.md"
  "$W/lib_explain" --diff "$OUT/$c.patch" --root "$W/tree-$c" --message "$OUT/$c.msg" --json "$OUT/$c-lib.json" > "$OUT/$c-lib.md"
  (cd "$REPO" && "$NEXUS" explain "$c^..$c" --json -o "$OUT/$c-cli.json")
  (cd "$REPO" && "$NEXUS" explain "$c^..$c" -o "$OUT/$c-cli.md")
done
cd "$OUT"
python3 -I "$W/scripts/parity.py" fa5f6c72 8439687e
python3 -I "$W/scripts/parity_cli.py" fa5f6c72 8439687e
