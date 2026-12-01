# 2026-12-01_090935Z_claude-ui_babcc61 — NNS-13 desktop Speed tab: claude-ui tests, type-check, parity fixtures and claude-rust core

- **Date (UTC) / duration:** 2026-12-01T09:09:35Z / not recorded
- **Requested by / task or thread:** NNS-13 desktop settings
- **Commit / branch / PR:** babcc61d406d68321015351a203a6a175188145b (plus uncommitted changes) / claude/project-thread-d4u7oq
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Speed tab (RuntimeNeuro.tsx, lib/neuro.ts), neuroGet/neuroSet in both shells' endpoint tables, neuroSet sensitive with a native confirmation text, honest mock preview.

## How it was run

cd claude-ui && npm ci --ignore-scripts && npm test && npx tsc --noEmit -p .; tsx claude-rust/parity/generate-fixtures.ts then --check; cd claude-rust/core && cargo test --release.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 209 passed, 1 skipped, 0 failed (new tests/neuro.test.ts 4 passed); tsc clean; parity fixtures regenerated and up to date; claude-rust core 171 + 13 passed.

passed 393, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `babcc61d406d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ui-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_090935Z_claude-ui_babcc61`
