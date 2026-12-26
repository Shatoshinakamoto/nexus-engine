#!/usr/bin/env bash
# Scratch runner (not committed): checks of the sites2 branch, in groups that do not depend on each other, so they
# can run at the same time. Usage: checks.sh site|docs|unit|venv|browser
# Every command is run from the repository root; after each one it prints "exit <n> (<seconds> s): <command>". It
# never stops at a failure, so every exit code is on record, and it prints the counts at the end.
set -uo pipefail
cd /home/user/nexus-engine || exit 3
group="${1:?group}"
pass=0; fail=0
run() {
  local start end rc
  start=$(date +%s); "$@"; rc=$?; end=$(date +%s)
  echo "exit ${rc} ($((end-start)) s): $*"
  if [ "${rc}" -eq 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); fi
}
# The preview server must not serve source files, tools or build records.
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
echo "group: ${group}; commit: $(git rev-parse HEAD); changed or untracked files: $(git status --porcelain | wc -l)"
echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
case "${group}" in
  site)
    run python3 -I sites2/tools/media.py --check
    run node sites2/tools/build.mjs --check
    run node sites2/tools/check.mjs
    run node sites2/tools/test-check.mjs
    run served ;;
  docs)
    run python3 scripts/docs-tests.py
    run python3 tests/e2e/run_e2e.py --validate-suite
    run python3 -I scripts/master-roadmap-inventory.py --check
    run python3 scripts/coverage-audit.py --check
    run python3 scripts/verify-fourth-mode-checklist.py
    run python3 -I scripts/mend_conflicts.py --check
    run python3 -I scripts/check_local_http.py
    run python3 -m unittest tests.test_check_local_http
    run python3 -m compileall -q tests/e2e research/weight-compiler scripts ;;
  unit)
    run python3 -m unittest discover -s tests -p "test_*.py" ;;
  venv)
    # The CI step "Test Track 2 converter and weight compiler", with a virtual environment outside the repository.
    PY=/tmp/s2venv/bin/python
    echo "python: $("${PY}" --version)"; "${PY}" -m pip list 2>/dev/null | grep -i '^numpy\|^scipy\|^safetensors\|^scikit-learn\|^jsonschema '
    run "${PY}" research/converter/test_gguf_reader.py
    run "${PY}" research/weight-compiler/test_compile_weights.py
    # The CI job "Workflow-v1 JSON Schema and fixtures" (new on main on 2026-12-26), jsonschema 4.25.1 as pinned there.
    run "${PY}" -I scripts/check_workflow_v1_schema.py ;;
  browser)
    run node sites2/tools/test-browser.cjs --json /tmp/s2run4/browser.json ;;
  *) echo "unknown group" >&2; exit 2 ;;
esac
echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "group ${group}: commands passed: ${pass}; failed: ${fail}"
[ "${fail}" -eq 0 ]
