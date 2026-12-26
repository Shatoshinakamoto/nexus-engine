# 2026-12-26_173316Z_ci_0941190 — Clippy over the whole workspace, warnings are errors

- **Date (UTC) / duration:** 2026-12-26T17:33:16Z / 1.3 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 0941190ea603585ff61b6ce1072e065b52ef4500 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** ci (other test)
- **Machine:** cloud container

## What was tested and why

The whole branch

## How it was run

the clippy command of ci.yml

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo clippy --locked --workspace --all-targets -- -D warnings

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_173316Z_ci_0941190`
