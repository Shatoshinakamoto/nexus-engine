# 2026-12-26_155509Z_claude-ui_a53affe — NEXUS Desktop browser test on the merged tree

- **Date (UTC) / duration:** 2026-12-26T15:55:09Z / 44.5 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** a53affedafdb60e3ec8ede02aa5d23890c5e5e2f (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Every screen in light and dark after merging main

## How it was run

production build, then the four parts of ui-smoke side by side in headless Chromium

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 44.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a53affedafdb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_155509Z_claude-ui_a53affe`
