#!/usr/bin/env bash
# Evidence run for LTX-X1: the mender's unit tests, a real two-sided merge of this repository's own logs in a
# throw-away worktree, and the marker check over the whole tree. Changes nothing in the main checkout.
set -euo pipefail
REPO="$(git rev-parse --show-toplevel)"
cd "$REPO"

echo "== 1. unit tests (real Git merges in temporary repositories)"
python3 -m unittest discover -s tests -p "test_mend_conflicts.py" 2>&1 | tail -4

echo "== 2. real two-sided merge of this repository's logs in a throw-away worktree"
WT="$(mktemp -d /tmp/wt-mend.XXXXXX)"
A="mendtest-a-$$"; B="mendtest-b-$$"
cleanup() { cd "$REPO"; git worktree remove --force "$WT" >/dev/null 2>&1 || true; git branch -D "$A" "$B" >/dev/null 2>&1 || true; }
trap cleanup EXIT
git worktree add -q -b "$A" "$WT" HEAD
cd "$WT"
side() {  # $1 = side name: one changelog entry, one security entry and one recorded test run
  python3 - "$1" <<'PY'
import sys
side = sys.argv[1]
for path, dash in (("docs/CHANGELOG.md", "-"), ("docs/SECURITY-LOG.md", "\u2014")):
    text = open(path, encoding="utf-8").read()
    entry = f"## 2026-12-22 {dash} mender evidence, side {side}\n\n- entry added on side {side}\n\n"
    cut = text.index("## ")
    open(path, "w", encoding="utf-8").write(text[:cut] + entry + text[cut:])
PY
  python3 scripts/history_test.py run --area "mendtest-$1" --kind manual --machine cloud \
      --title "mender evidence side $1" --what "throw-away run for the merge" -- true >/dev/null
  git add -A && git -c user.name=t -c user.email=[REDACTED:email] commit -q -m "side $1"
}
side a
git checkout -q -b "$B" HEAD~1
sleep 1   # the two recorded runs must not share a second in their folder name
side b
git checkout -q "$A"
set +e
git -c user.name=t -c user.email=[REDACTED:email] merge -q --no-edit "$B" >/dev/null 2>&1
echo "git merge exit code: $? (1 = stopped with conflicts)"
set -e
echo "conflicted files: $(git diff --name-only --diff-filter=U | wc -l)"
git diff --name-only --diff-filter=U | sed 's/^/  /'
for f in docs/CHANGELOG.md docs/SECURITY-LOG.md; do
  echo "$f: $(wc -c < "$f") bytes, $(git show ":2:$f" | grep -c '^## ') entries on our side"
done
T0=$(date +%s.%N)
python3 -I scripts/mend_conflicts.py
T1=$(date +%s.%N)
echo "mend wall time: $(python3 -c "print(f'{$T1 - $T0:.2f}')") s"
python3 -I scripts/mend_conflicts.py --check
for f in docs/CHANGELOG.md docs/SECURITY-LOG.md; do
  echo "$f: side a entry $(grep -c 'mender evidence, side a' "$f"), side b entry $(grep -c 'mender evidence, side b' "$f"), entries now $(grep -c '^## ' "$f")"
done
git -c user.name=t -c user.email=[REDACTED:email] commit -q --no-edit
echo "merge committed; unmerged files left: $(git diff --name-only --diff-filter=U | wc -l)"
echo "recorder verify (the two new runs):"
python3 scripts/history_test.py verify 2>&1 | grep -E "mendtest|problem|FAIL" | cut -c1-160 | head -8 || true
cd "$REPO"

echo "== 3. marker check over the whole tree"
T0=$(date +%s.%N)
python3 -I scripts/mend_conflicts.py --check
T1=$(date +%s.%N)
echo "check wall time: $(python3 -c "print(f'{$T1 - $T0:.2f}')") s over $(git ls-files | wc -l) tracked files"
