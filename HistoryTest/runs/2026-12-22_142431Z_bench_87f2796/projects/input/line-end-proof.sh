#!/usr/bin/env bash
# Throwaway check, stored in the test history through its command line: does the new test find the old fault, and do
# the digests of the real GSM8K question set match on both systems?
# Arguments: 1 = repository checkout, 2 = commit with the old scripts, 3 = folder with the pinned GSM8K source,
#            4 = nexus-bench binary.
set -euo pipefail
repo=$1 old_commit=$2 src=$3 bench=$4
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
mkdir "$w/old" && git -C "$repo" archive "$old_commit" scripts/bench scripts/lcb scripts/decision scripts/research | tar -x -C "$w/old"
mkdir "$w/old/tests" && cp "$repo/tests/test_bench_line_endings.py" "$w/old/tests/"
echo "1. The new tests on the scripts of $old_commit (they must fail):"
if (cd "$w/old" && python3.11 -I -m unittest discover -s tests -p "test_bench_line_endings.py") >"$w/red.log" 2>&1; then
  echo "WRONG: the tests pass on the old scripts"; exit 1
fi
grep -E "^(FAIL|ERROR|Ran|FAILED)" "$w/red.log" | sed 's/^/   old scripts | /'
echo "2. The real GSM8K question set (1,319 items):"
cat >"$w/items.py" <<'PY'
import importlib.util, pathlib, sys
repo, tree, src, out, windows = sys.argv[1:]
sys.path.insert(0, repo + "/tests")
import test_bench_line_endings as t
spec = importlib.util.spec_from_file_location("adapters", pathlib.Path(tree) / "scripts/bench/nbs_adapters.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
import contextlib
with t.windows_text_defaults() if windows == "windows" else contextlib.nullcontext():
    m.main(["items", "gsm8k", "--src", src, "--out-dir", out])
PY
for tree in old new; do for system in linux windows; do
  dir=$repo; [[ $tree == old ]] && dir=$w/old
  python3.11 -I "$w/items.py" "$repo" "$dir" "$src" "$w/$tree-$system" "$system" >/dev/null
  "$bench" pack build "$w/$tree-$system/spec.json" --items "$w/$tree-$system/items.jsonl" --out-dir "$w/pack-$tree-$system" \
    --key-dir "$w/key" >/dev/null
  printf '   %s scripts, %-7s defaults: items.jsonl %s  pack %s\n' "$tree" "$system" \
    "$(sha256sum "$w/$tree-$system/items.jsonl" | cut -c1-16)" "$(sha256sum "$w/pack-$tree-$system/items.jsonl" | cut -c1-16)"
done; done
a=$(sha256sum <"$w/new-linux/items.jsonl"); b=$(sha256sum <"$w/new-windows/items.jsonl"); c=$(sha256sum <"$w/old-windows/items.jsonl")
[[ $a == "$b" && $a != "$c" ]] || { echo "WRONG: digests"; exit 1; }
[[ $a == 65ec5cf44b3b1752* && $c == eb03d298aa5ca8b1* ]] || { echo "WRONG: not the digests seen on the two computers"; exit 1; }
for p in old-linux old-windows new-windows; do cmp "$w/pack-$p/items.jsonl" "$w/pack-new-linux/items.jsonl"; done
echo "PASS: the test finds the old fault; the fixed script gives one digest; packs were the same all along"
