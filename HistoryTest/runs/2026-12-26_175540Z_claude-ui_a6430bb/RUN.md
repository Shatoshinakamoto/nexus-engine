# 2026-12-26_175540Z_claude-ui_a6430bb — Browser test, four parts

- **Date (UTC) / duration:** 2026-12-26T17:55:40Z / 67.5 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** a6430bb76db4a9d813401f492e1becf0f66c94db / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

Screens and flows in light and dark, axe-core, real Content-Security-Policy, with My agents

## How it was run

ui-smoke.mjs, four parts side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 67.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a6430bb76db4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_175540Z_claude-ui_a6430bb`
