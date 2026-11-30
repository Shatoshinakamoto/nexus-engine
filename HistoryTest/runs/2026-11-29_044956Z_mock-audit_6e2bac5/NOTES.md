# Notes for 2026-11-29_044956Z_mock-audit_6e2bac5

## 2026-11-29 04:50 UTC

The script ma1.sh that command.txt names ran these steps from the repository root, stopping on the first failure:
echo "== verify-fourth-mode-checklist"; python3 scripts/verify-fourth-mode-checklist.py
echo "== master-roadmap-inventory --check"; python3 scripts/master-roadmap-inventory.py --check
echo "== master-roadmap-check"; python3 scripts/master-roadmap-check.py
echo "== docs-tests"; python3 scripts/docs-tests.py | tail -3
echo "== parity fixtures --check"; claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts --check
echo "== claude-ui npm test"; (cd claude-ui && npm test 2>&1 | tail -9)
echo "== cargo test -p claude-rust-core"; (cd claude-rust && cargo test -p claude-rust-core 2>&1 | grep -E '^test result|FAILED|panicked')
