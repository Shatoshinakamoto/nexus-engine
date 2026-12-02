# 2026-12-02_005849Z_desktop-network-training_4cbb871 — NT-09 UI typecheck and unit tests after merging main

- **Date (UTC) / duration:** 2026-12-02T00:58:49Z / 9.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4cbb871 / claude/project-thread-ys5ujq
- **Area / components under test:** desktop-network-training (unit test)
- **Machine:** cloud container

## What was tested and why

claude-ui typecheck and all unit tests on the merged branch

## How it was run

npm run typecheck && npm test in claude-ui

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 235, failed 0, skipped 0 (tests); exit code 0; duration 9.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4cbb871` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_005849Z_desktop-network-training_4cbb871`
