# 2026-12-09_062220Z_fourth-mode-caps_849276a — Domain XIV batch 6 proxy layer grid

- **Date (UTC) / duration:** 2026-12-09T06:22:20Z / 115.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 849276a7ef3de235f52740da71a976e3d65f149c / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Quality layer on nexus-proxy routes plus runtime layer after handler refactor

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 115.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `849276a7ef3d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_062220Z_fourth-mode-caps_849276a`
