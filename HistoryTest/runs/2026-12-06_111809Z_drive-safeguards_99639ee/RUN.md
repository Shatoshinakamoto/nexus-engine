# 2026-12-06_111809Z_drive-safeguards_99639ee — DRV-15 follow-up: job server tests no longer depend on 16 GiB free

- **Date (UTC) / duration:** 2026-12-06T11:18:09Z / 235.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 99639ee5c87ff3b145136a91eefee9cc6f9c87a9 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

The three job tests turn the free-space floor off for their temp output; reported by the native runtime thread (run 2026-12-06_111141Z_runtime_555e0bb)

## How it was run

cargo test -p nexus-runtime --lib test_jobs_; df of the build volume recorded

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 235.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `99639ee5c87f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_111809Z_drive-safeguards_99639ee`
