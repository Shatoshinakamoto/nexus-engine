#!/bin/bash
# Throwaway: the js, desktop (without Rust) and e2e-validate jobs of ci.yml, step by step, each with its own log.
set -u
cd /home/user/wt-rustpin
R=/tmp/bml13/replay2/js
step() { local n="$1"; shift; local s=$SECONDS; if "$@" > "$R/$n.log" 2>&1; then r=ok; else r="FAILED ($?)"; fi; echo "$n: $r, $((SECONDS - s)) s"; }
step js-build npm run build
step js-test npm test
step js-electron bash -c 'node --test deprecated/desktop-electron/test/*.test.js'
step js-coverage python3 scripts/coverage-audit.py --check
step js-fourth-mode python3 scripts/verify-fourth-mode-checklist.py
step js-http bash -c 'python3 -I scripts/check_local_http.py && python3 -m unittest tests.test_check_local_http'
step js-cli bash -c 'node packages/nexus-cli/dist/index.js --help && node benchmarks/baseline-runner/dist/index.js --help'
step ui-types npm --prefix claude-ui run typecheck
step ui-test npm --prefix claude-ui test
step ui-i18n npm --prefix claude-ui run check:i18n
step rust-scripts npm --prefix claude-rust test
step e2e-compileall python3 -m compileall -q tests/e2e research/weight-compiler scripts
step e2e-validate python3 tests/e2e/run_e2e.py --validate-suite
step e2e-gguf /tmp/bml13/venv/bin/python research/converter/test_gguf_reader.py
step e2e-weights /tmp/bml13/venv/bin/python research/weight-compiler/test_compile_weights.py
step e2e-markers python3 -I scripts/mend_conflicts.py --check
echo DONE
