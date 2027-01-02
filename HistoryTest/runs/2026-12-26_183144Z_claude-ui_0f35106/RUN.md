# 2026-12-26_183144Z_claude-ui_0f35106 — Interface tests

- **Date (UTC) / duration:** 2026-12-26T18:31:44Z / 32.4 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 0f35106d4ff73aec85017bacc99904022618e4ee / not recorded
- **Area / components under test:** claude-ui (other test)
- **Machine:** cloud container

## What was tested and why

All unit tests of the interface, with the new add-on and quality limit tests

## How it was run

npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 872, failed 0, skipped 2 (tests); exit code 0; duration 32.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0f35106d4ff7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183144Z_claude-ui_0f35106`
