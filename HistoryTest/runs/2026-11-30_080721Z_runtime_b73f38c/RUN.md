# 2026-11-30_080721Z_runtime_b73f38c — Sweep evidence cleaning fix: full nexus-runtime + nexus-ollama suite

- **Date (UTC) / duration:** 2026-11-30T08:07:21Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b73f38caff263577211338b3bfd07d1bd6cfc672 (plus uncommitted changes) / claude/project-thread-xinnfz
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Regression tests for quoted evidence with a trailing citation (found by the first real benchmark row) plus the full suite

## How it was run

cargo test -q -p nexus-runtime -p nexus-ollama

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

929 passed, 0 failed, 6 ignored (2 new sweep_exec tests)

passed 929, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

Phi-4-mini replied with an exact quote wrapped in quotes plus '(s03)'; the old check rejected it

## How to reproduce

cargo test -p nexus-runtime --lib sweep_exec

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fix-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_080721Z_runtime_b73f38c`
