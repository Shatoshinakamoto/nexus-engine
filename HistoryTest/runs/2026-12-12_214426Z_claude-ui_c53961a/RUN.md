# 2026-12-12_214426Z_claude-ui_c53961a — claude-ui suite after NTI-41 Speed up card

- **Date (UTC) / duration:** 2026-12-12T21:44:26Z / 16.7 s
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** c53961a97e11561a391c8fc9ce3730954e341921 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Whole claude-ui suite incl. tests/fast-card.test.ts (command split without shell, pipeline, preview rules).

## How it was run

npm ci --ignore-scripts; npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 482, failed 0, skipped 2 (tests); exit code 0; duration 16.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c53961a97e11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_214426Z_claude-ui_c53961a`
