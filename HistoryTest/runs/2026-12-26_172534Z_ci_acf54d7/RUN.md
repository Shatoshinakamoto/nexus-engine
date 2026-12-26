# 2026-12-26_172534Z_ci_acf54d7 — End-to-end tiers 1 and 2 of the Actions workflow, run locally

- **Date (UTC) / duration:** 2026-12-26T17:25:34Z / 61.9 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** acf54d76ff893257d4a69b0559a55fddac168bac / claude/project-thread-1v2ag8
- **Area / components under test:** ci (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole branch after the merge with #602

## How it was run

debug programs in target/release

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 61.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 tests/e2e/run_e2e.py --tier 1; python3 tests/e2e/run_e2e.py --tier 2

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_172534Z_ci_acf54d7`
