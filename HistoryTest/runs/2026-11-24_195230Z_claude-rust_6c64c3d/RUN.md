# 2026-11-24_195230Z_claude-rust_6c64c3d — Desktop script tests after merging main into PR #21

- **Date (UTC) / duration:** 2026-11-24T19:52:30Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6c64c3dab2d025c36d7cdc2a690076ec03667cdf / PR #21
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run of the claude-rust script tests after origin/main (a356a9d, docs only) was merged into the PR branch, before merging PR #21.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6c64c3dab2d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_195230Z_claude-rust_6c64c3d`
