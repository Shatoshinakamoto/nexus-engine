# 2026-12-26_145748Z_ci_0afaa7d — End-to-end tiers 1 and 2 of the Actions workflow, run locally

- **Date (UTC) / duration:** 2026-12-26T14:57:48Z / 56.0 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 0afaa7db9a192d5214f7374efdb747364bd32fe4 / claude/project-thread-1v2ag8
- **Area / components under test:** ci (e2e test)
- **Machine:** cloud container

## What was tested and why

The 200 tests of tiers 1 and 2.

## How it was run

Debug builds of the five programs in target/release instead of release builds; Python packages from the hash-locked list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the two summary lines in the log.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 56.0 s.

## Failures and analysis

An earlier unrecorded pass found one real fault of this branch: a test in nexus-share put a table name into an SQL text (T2-F20-01). It was fixed before this run.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash e2e.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/e2e.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_145748Z_ci_0afaa7d`
