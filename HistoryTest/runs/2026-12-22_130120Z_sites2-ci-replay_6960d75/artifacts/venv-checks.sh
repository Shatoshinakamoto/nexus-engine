#!/usr/bin/env bash
# Scratch runner (not committed): the three test commands of the CI step "Test Track 2 converter and
# weight compiler" (job e2e-validate), with a virtual environment made outside the repository from
# research/weight-compiler/requirements.txt. Prints "exit <n>: <command>" after each; never stops early.
set -uo pipefail
cd /home/user/nexus-engine || exit 3
PY=/tmp/s2venv/bin/python
pass=0; fail=0
run() {
  "$@"; local rc=$?
  echo "exit ${rc}: $*"
  if [ "${rc}" -eq 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); fi
}
echo "commit: $(git rev-parse HEAD)"
echo "tree clean before: $(git status --porcelain | wc -l) changed or untracked file(s)"
echo "python: $("${PY}" --version)"
"${PY}" -m pip list 2>/dev/null | grep -i '^numpy\|^scipy\|^safetensors\|^scikit-learn'
echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
run "${PY}" research/converter/test_gguf_reader.py
run "${PY}" research/weight-compiler/test_compile_weights.py
run "${PY}" -m unittest discover -s tests -p "test_*.py"
echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "tree clean after: $(git status --porcelain | wc -l) changed or untracked file(s)"
echo "commands passed: ${pass}; failed: ${fail}"
[ "${fail}" -eq 0 ]
