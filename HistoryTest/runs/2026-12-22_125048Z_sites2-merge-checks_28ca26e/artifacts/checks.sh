#!/usr/bin/env bash
# Scratch runner (not committed): runs each check of the sites2 branch from the repository root,
# prints its output, then a line "exit <n>: <command>". Never stops at a failure, so every exit
# code is on record. Prints the real counts at the end.
set -uo pipefail
cd /home/user/nexus-engine || exit 3
pass=0; fail=0
run() {
  "$@"; local rc=$?
  echo "exit ${rc}: $*"
  if [ "${rc}" -eq 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); fi
}
# The preview server must not serve the new source file (or any build file).
served() {
  local port=18097 out rc=0
  node sites2/tools/serve.mjs --port "${port}" >/dev/null 2>&1 &
  local pid=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null "http://127.0.0.1:${port}/" && break; sleep 0.3; done
  for path in /src/facts.mjs /src/media.json /tools/check.mjs /README.md /.generated.json; do
    out=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}${path}")
    echo "GET ${path} -> ${out}"
    [ "${out}" = "404" ] || rc=1
  done
  out=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/")
  echo "GET / -> ${out}"
  [ "${out}" = "200" ] || rc=1
  kill "${pid}" 2>/dev/null; wait "${pid}" 2>/dev/null
  return "${rc}"
}
echo "commit: $(git rev-parse HEAD)"
echo "tree clean: $(git status --porcelain | wc -l) changed or untracked file(s)"
echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
run python3 -I sites2/tools/media.py --check
run node sites2/tools/build.mjs --check
run node sites2/tools/check.mjs
run node sites2/tools/test-check.mjs
run served
run python3 scripts/docs-tests.py
run python3 tests/e2e/run_e2e.py --validate-suite
run python3 -I scripts/master-roadmap-inventory.py --check
run python3 -m unittest discover -s tests -p "test_*.py"
run python3 scripts/coverage-audit.py --check
run python3 scripts/verify-fourth-mode-checklist.py
run python3 -m compileall -q tests/e2e research/weight-compiler scripts
run python3 -I scripts/mend_conflicts.py --check
echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "commands passed: ${pass}; failed: ${fail}"
[ "${fail}" -eq 0 ]
