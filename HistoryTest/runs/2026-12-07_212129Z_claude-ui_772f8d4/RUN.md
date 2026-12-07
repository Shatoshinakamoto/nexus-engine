# 2026-12-07_212129Z_claude-ui_772f8d4 — Desktop UI tests after sweep extras, model defaults card and Answer from a document

- **Date (UTC) / duration:** 2026-12-07T21:21:29Z / 15.8 s
- **Requested by / task or thread:** Thread: Finish sweep modes roadmap
- **Commit / branch / PR:** 772f8d40077545c3fd322681fdfb4d309218b6cf (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui unit tests, including the new retrieval.test.ts cases: extras form ranges, model-defaults body, endpoint allow-lists for sweepRun (source, extras) and retrievalModelDefaultsSet, sensitive-action list, document-answer labelling (SWP-C6, C7, C8).

## How it was run

npm test in claude-ui (tsx --test tests/*.test.ts) after npm ci; typecheck tsc --noEmit passed before the run; check-i18n OK.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 361, failed 0, skipped 1 (tests); exit code 0; duration 15.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-ui && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_212129Z_claude-ui_772f8d4`
