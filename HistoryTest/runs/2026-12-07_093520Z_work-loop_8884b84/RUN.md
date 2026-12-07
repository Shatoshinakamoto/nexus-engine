# 2026-12-07_093520Z_work-loop_8884b84 — DEV-10 work loop: unit tests (project map, plan merge) + scripted e2e

- **Date (UTC) / duration:** 2026-12-07T09:35:20Z / 1.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8884b8432e7c303623fd07006270d6982ec2a5f4 / not recorded
- **Area / components under test:** work-loop (e2e test)
- **Machine:** cloud container

## What was tested and why

work_loop unit tests incl. project_map ranking/budget/skip/links; scripted 3-thread e2e

## How it was run

cargo test work_loop; scripts/work_loop_e2e.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8884b8432e7c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_093520Z_work-loop_8884b84`
