# 2026-12-06_202540Z_claude-ui_9dd0c17 — Local connector UI tests after licence label change (DEV-36)

- **Date (UTC) / duration:** 2026-12-06T20:25:40Z / 3.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 9dd0c17efd945d843dbd9596d4c2d4704a8fab22 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

tsc and tests/local-connectors.test.ts after the preset licence labels changed to MIT / Apache-2.0 (data only).

## How it was run

npx tsc --noEmit -p . && tsx --test tests/local-connectors.test.ts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0 (tests); exit code 0; duration 3.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9dd0c17efd94` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202540Z_claude-ui_9dd0c17`
