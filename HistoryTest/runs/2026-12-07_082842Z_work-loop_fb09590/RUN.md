# 2026-12-07_082842Z_work-loop_fb09590 — CWF-15 work loop: unit tests + scripted e2e after --warm and plan merge

- **Date (UTC) / duration:** 2026-12-07T08:28:42Z / 5.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fb0959082e9fe432df404180a759ed5e14ffd7a0 / not recorded
- **Area / components under test:** work-loop (e2e test)
- **Machine:** cloud container

## What was tested and why

work_loop unit tests (plan merge, paths, blocks) and the scripted 3-thread e2e

## How it was run

cargo test work_loop; scripts/work_loop_e2e.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 5.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fb0959082e9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_082842Z_work-loop_fb09590`
