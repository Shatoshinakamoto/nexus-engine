# 2026-12-01_145211Z_claude-ui_dd9be6f — claude-ui tests after the Speed tab hint change

- **Date (UTC) / duration:** 2026-12-01T14:52:11Z / not recorded
- **Requested by / task or thread:** NNS-3 longer-text expert mass
- **Commit / branch / PR:** dd9be6fcadf7e8a4240b7d804f5782fd4adffcb0 / 426
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

The expert-mass hint text in RuntimeNeuro.tsx now quotes the longer-text measurements.

## How it was run

cd claude-ui && npm test

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

209 passed, 1 skipped, 0 failed.

passed 209, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `dd9be6fcadf7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ui426.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_145211Z_claude-ui_dd9be6f`
